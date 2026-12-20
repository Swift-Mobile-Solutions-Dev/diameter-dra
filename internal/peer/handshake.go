package peer

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
)

// Handshake errors.
var (
	ErrUnexpectedMessage = errors.New("peer: unexpected message during capabilities exchange")
	ErrUnknownPeer       = errors.New("peer: unknown peer")
	ErrCEARejected       = errors.New("peer: capabilities exchange rejected")
)

// Session is one open (post-CER/CEA) Diameter connection.
type Session struct {
	m         *Manager
	conn      *transport.Conn
	initiator bool
	remote    Capabilities
	name      string
	killed    chan struct{}
	killOnce  sync.Once
	remoteIP  netip.Addr // transport source address; invalid when unknown
}

func (m *Manager) newSession(c *transport.Conn, initiator bool, remote Capabilities, name string) *Session {
	s := &Session{m: m, conn: c, initiator: initiator, remote: remote, name: name, killed: make(chan struct{})}
	if c != nil {
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
			s.remoteIP = ap.Addr().Unmap()
		}
	}
	return s
}

// Remote returns the capabilities the peer advertised.
func (s *Session) Remote() Capabilities { return s.remote }

// Host returns the peer's Origin-Host from the capabilities exchange.
func (s *Session) Host() string { return s.remote.Host }

// Name returns the configured peer name.
func (s *Session) Name() string { return s.name }

// Realm returns the peer's Origin-Realm from the capabilities exchange.
func (s *Session) Realm() string { return s.remote.Realm }

// RemoteIP returns the transport source address (invalid when unknown).
func (s *Session) RemoteIP() netip.Addr { return s.remoteIP }

// Send writes a message to the peer.
func (s *Session) Send(msg *diameter.Message) error { return s.conn.Write(msg) }

// Reply writes an error answer for req with the local identity.
func (s *Session) Reply(req *diameter.Message, result uint32, errMsg string) error {
	l := s.m.cfg.Local
	return s.Send(diameter.ErrorAnswer(req, result, l.Host, l.Realm, errMsg))
}

func (s *Session) kill() { s.killOnce.Do(func() { close(s.killed) }) }

// readHandshake reads one message within the handshake timeout.
func (m *Manager) readHandshake(c *transport.Conn) (*diameter.Message, error) {
	raw, err := c.ReadMessageTimeout(m.cfg.HandshakeTimeout, m.cfg.FrameTimeout)
	if err != nil {
		return nil, err
	}
	msg, err := diameter.Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", transport.ErrFrame, err)
	}
	return msg, nil
}

// acceptHandshake is the responder side: it waits for a CER, authorises the
// peer (fail closed), checks application support, runs election and answers.
func (m *Manager) acceptHandshake(c *transport.Conn) (*Session, error) {
	req, err := m.readHandshake(c)
	if err != nil {
		return nil, err
	}
	if !req.Header.IsRequest() || req.Header.Code != diameter.CmdCapabilitiesExchange {
		m.Rejected.Add(1)
		return nil, ErrUnexpectedMessage
	}
	local := m.cfg.Local
	remote, err := ParseCapabilities(req)
	if err != nil {
		m.Rejected.Add(1)
		var extra []diameter.AVP
		var mae *MissingAVPError
		if errors.As(err, &mae) {
			extra = append(extra, FailedAVP(mae.Code))
		}
		_ = c.Write(NewCEA(req, local, diameter.ResultMissingAVP, extra...))
		return nil, err
	}
	name, ok := m.cfg.Authorize(remote.Host, remote.Realm)
	if !ok {
		m.Rejected.Add(1)
		m.cfg.Log.Warn("CER from unknown peer rejected", "origin_host", remote.Host, "origin_realm", remote.Realm)
		_ = c.Write(NewCEA(req, local, diameter.ResultUnknownPeer))
		return nil, fmt.Errorf("%w: %s@%s", ErrUnknownPeer, remote.Host, remote.Realm)
	}
	if !CommonApp(local, remote) {
		m.Rejected.Add(1)
		_ = c.Write(NewCEA(req, local, diameter.ResultNoCommonApp))
		return nil, ErrNoCommonApp
	}
	s := m.newSession(c, false, remote, name)
	if !m.register(s) {
		m.Rejected.Add(1)
		_ = c.Write(NewCEA(req, local, diameter.ResultUnableToComply))
		return nil, errElectionLost
	}
	if err := c.Write(NewCEA(req, local, diameter.ResultSuccess)); err != nil {
		m.unregister(s)
		return nil, err
	}
	return s, nil
}

// initiateHandshake is the initiator side: it sends a CER and validates the
// CEA, requiring the answering peer to be the one that was configured.
func (m *Manager) initiateHandshake(c *transport.Conn, name string) (*Session, error) {
	if err := c.Write(NewCER(m.cfg.Local, m.nextID(), m.nextID())); err != nil {
		return nil, err
	}
	ans, err := m.readHandshake(c)
	if err != nil {
		return nil, err
	}
	if ans.Header.IsRequest() || ans.Header.Code != diameter.CmdCapabilitiesExchange {
		return nil, ErrUnexpectedMessage
	}
	rc, err := resultCode(ans)
	if err != nil {
		return nil, err
	}
	if rc != diameter.ResultSuccess {
		return nil, fmt.Errorf("%w: result %d", ErrCEARejected, rc)
	}
	remote, err := ParseCapabilities(ans)
	if err != nil {
		return nil, err
	}
	got, ok := m.cfg.Authorize(remote.Host, remote.Realm)
	if !ok || !strings.EqualFold(got, name) {
		m.Rejected.Add(1)
		return nil, fmt.Errorf("%w: %s@%s", ErrUnknownPeer, remote.Host, remote.Realm)
	}
	if !CommonApp(m.cfg.Local, remote) {
		return nil, ErrNoCommonApp
	}
	s := m.newSession(c, true, remote, name)
	if !m.register(s) {
		m.Rejected.Add(1)
		return nil, errElectionLost
	}
	return s, nil
}
