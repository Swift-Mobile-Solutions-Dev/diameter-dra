package e2e

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/peer"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
)

// Documentation identities (RFC 5737 addresses, test PLMNs).
const (
	draHost  = "dra01.ipx.example.org"
	draRealm = "ipx.example.org"

	mmeHost  = "mme01.epc.mnc099.mcc999.3gppnetwork.org"
	mmeRealm = "epc.mnc099.mcc999.3gppnetwork.org"

	hssAHost  = "hss-a.epc.mnc001.mcc001.3gppnetwork.org"
	hssARealm = "epc.mnc001.mcc001.3gppnetwork.org"
	hssBHost  = "hss-b.epc.mnc002.mcc001.3gppnetwork.org"
	hssBRealm = "epc.mnc002.mcc001.3gppnetwork.org"

	imsiA = "001010000000001" // served by HSS-A
	imsiB = "001020000000001" // served by HSS-B
)

// simPeer is a minimal Diameter node: it performs the CER/CEA handshake,
// answers watchdogs, and either answers application requests via handler
// (HSS role) or matches answers to requests it sent (MME role).
type simPeer struct {
	t     *testing.T
	Host  string
	Realm string
	conn  *transport.Conn

	// handler, when set, answers inbound application requests (nil = no answer).
	handler func(*diameter.Message) *diameter.Message

	mu       sync.Mutex
	waiting  map[uint32]chan *diameter.Message
	received []*diameter.Message // application requests seen, oldest first
	hbh      atomic.Uint32
	closed   chan struct{}
}

// dialPeer connects to addr and runs the capabilities exchange. It returns the
// peer and the CEA Result-Code; the peer is nil when the exchange was refused.
func dialPeer(t *testing.T, addr, host, realm string) (*simPeer, uint32, error) {
	t.Helper()
	c, err := transport.DialTCP(context.Background(), addr)
	if err != nil {
		return nil, 0, err
	}
	caps := peer.S6aCapabilities(host, realm, netip.MustParseAddr("127.0.0.1"))
	if err := c.Write(peer.NewCER(caps, 1, 1)); err != nil {
		_ = c.Close()
		return nil, 0, err
	}
	cea, err := readTimeout(c, 3*time.Second)
	if err != nil {
		_ = c.Close()
		return nil, 0, fmt.Errorf("read CEA: %w", err)
	}
	rc := resultOf(cea)
	if rc != diameter.ResultSuccess {
		_ = c.Close()
		return nil, rc, nil
	}
	p := &simPeer{t: t, Host: host, Realm: realm, conn: c,
		waiting: map[uint32]chan *diameter.Message{}, closed: make(chan struct{})}
	p.hbh.Store(1000)
	go p.readLoop()
	t.Cleanup(p.Close)
	return p, rc, nil
}

func readTimeout(c *transport.Conn, d time.Duration) (*diameter.Message, error) {
	_ = c.NetConn().SetReadDeadline(time.Now().Add(d))
	defer func() { _ = c.NetConn().SetReadDeadline(time.Time{}) }()
	return c.Read()
}

func (p *simPeer) readLoop() {
	defer close(p.closed)
	for {
		m, err := p.conn.Read()
		if err != nil {
			return
		}
		h := m.Header
		switch {
		case h.AppID == diameter.AppIDBase && h.Code == diameter.CmdDeviceWatchdog && h.IsRequest():
			_ = p.conn.Write(diameter.NewAnswer(m, diameter.ResultSuccess, p.Host, p.Realm))
		case h.AppID == diameter.AppIDBase && h.Code == diameter.CmdDisconnectPeer && h.IsRequest():
			_ = p.conn.Write(diameter.NewAnswer(m, diameter.ResultSuccess, p.Host, p.Realm))
			return
		case h.IsRequest():
			p.mu.Lock()
			p.received = append(p.received, m)
			p.mu.Unlock()
			if p.handler != nil {
				if ans := p.handler(m); ans != nil {
					_ = p.conn.Write(ans)
				}
			}
		default:
			p.mu.Lock()
			ch := p.waiting[h.HopByHop]
			delete(p.waiting, h.HopByHop)
			p.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		}
	}
}

// Close drops the TCP connection abruptly (simulating a node failure).
func (p *simPeer) Close() { _ = p.conn.Close() }

// Alive reports whether the connection is still being read.
func (p *simPeer) Alive() bool {
	select {
	case <-p.closed:
		return false
	default:
		return true
	}
}

// Request sends m (assigning a Hop-by-Hop id) and waits for its answer.
func (p *simPeer) Request(m *diameter.Message) (*diameter.Message, error) {
	id := p.hbh.Add(1)
	m.Header.HopByHop = id
	ch := make(chan *diameter.Message, 1)
	p.mu.Lock()
	p.waiting[id] = ch
	p.mu.Unlock()
	if err := p.conn.Write(m); err != nil {
		return nil, err
	}
	select {
	case ans := <-ch:
		return ans, nil
	case <-time.After(3 * time.Second):
		return nil, errors.New("timeout waiting for answer")
	case <-p.closed:
		return nil, errors.New("connection closed")
	}
}

// Received returns the application requests seen so far.
func (p *simPeer) Received() []*diameter.Message {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*diameter.Message(nil), p.received...)
}

// hssHandler answers every request with Result-Code 2001 from the given identity.
func hssHandler(host, realm string) func(*diameter.Message) *diameter.Message {
	return func(req *diameter.Message) *diameter.Message {
		return diameter.NewAnswer(req, diameter.ResultSuccess, host, realm)
	}
}

// --- message builders -------------------------------------------------------

var e2eID atomic.Uint32

func s6aRequest(code uint32, origHost, origRealm, destRealm, destHost, imsi string) *diameter.Message {
	const m = diameter.AVPFlagMandatory
	id := e2eID.Add(1)
	avps := []diameter.AVP{
		diameter.NewUTF8String(diameter.AVPSessionID, m, 0, fmt.Sprintf("%s;%d;1", origHost, id)),
		diameter.NewUnsigned32(diameter.AVPAuthSessionState, m, 0, 1),
		diameter.NewDiameterIdentity(diameter.AVPOriginHost, m, 0, origHost),
		diameter.NewDiameterIdentity(diameter.AVPOriginRealm, m, 0, origRealm),
		diameter.NewDiameterIdentity(diameter.AVPDestinationRealm, m, 0, destRealm),
	}
	if destHost != "" {
		avps = append(avps, diameter.NewDiameterIdentity(diameter.AVPDestinationHost, m, 0, destHost))
	}
	avps = append(avps, diameter.NewUTF8String(diameter.AVPUserName, m, 0, imsi))
	return &diameter.Message{
		Header: diameter.Header{Version: diameter.Version, Flags: diameter.FlagRequest | diameter.FlagProxiable,
			Code: code, AppID: diameter.AppIDS6a, EndToEnd: 0xE2E00000 + id},
		AVPs: avps,
	}
}

// mmeRequest builds an MME-originated request (AIR/ULR/PUR/NOR).
func mmeRequest(code uint32, imsi string) *diameter.Message {
	return s6aRequest(code, mmeHost, mmeRealm, hssARealm, "", imsi)
}

// hssRequest builds an HSS-originated request (CLR/IDR) toward the MME.
// When toHost is empty the DRA must use its learned IMSI binding.
func hssRequest(code uint32, host, realm, imsi string, toHost bool) *diameter.Message {
	dest := ""
	if toHost {
		dest = mmeHost
	}
	return s6aRequest(code, host, realm, mmeRealm, dest, imsi)
}

func resultOf(m *diameter.Message) uint32 {
	a, ok := m.Find(diameter.AVPResultCode, 0)
	if !ok {
		return 0
	}
	v, _ := a.Unsigned32()
	return v
}

func avpString(m *diameter.Message, code uint32) string {
	a, ok := m.Find(code, 0)
	if !ok {
		return ""
	}
	s, _ := a.UTF8String()
	return s
}
