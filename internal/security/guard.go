package security

import (
	"errors"
	"math"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

// Reason labels why a request was refused (also used as a metrics label).
type Reason string

// Refusal reasons.
const (
	ReasonRate     Reason = "rate_limit"
	ReasonOversize Reason = "oversize"
	ReasonDepth    Reason = "avp_depth"
	ReasonMalform  Reason = "malformed_group"
	ReasonIMSI     Reason = "invalid_imsi"
	ReasonPLMN     Reason = "invalid_plmn"
	ReasonRealm    Reason = "origin_realm_mismatch"
	ReasonIP       Reason = "source_ip_mismatch"
)

// Verdict is the outcome of Guard.Check. A zero Result means the request is admitted.
type Verdict struct {
	Result uint32
	Reason Reason
	Msg    string
}

// OK reports whether the request was admitted.
func (v Verdict) OK() bool { return v.Result == 0 }

// Peer identifies the sender of a request.
type Peer struct {
	Name  string
	Realm string     // realm learned during capabilities exchange; may be empty
	IP    netip.Addr // transport source address; may be invalid
}

type rate struct {
	perSec float64
	burst  float64
}

// state is an immutable, pre-parsed view of a config.Security.
type state struct {
	sec    config.Security
	rate   rate
	rates  map[string]rate
	realms map[string]map[string]struct{}
	ips    map[string][]netip.Prefix
}

// Guard vets inbound requests. It is safe for concurrent use; limits are
// swapped atomically by Configure while token-bucket state is retained.
type Guard struct {
	st  atomic.Pointer[state]
	now func() time.Time
	mu  sync.RWMutex
	bkt map[string]*bucket
}

// New returns a Guard with default limits (no rate limiting, size and depth bounds on).
func New() *Guard {
	g := &Guard{now: time.Now, bkt: map[string]*bucket{}}
	g.Configure(config.Security{})
	return g
}

func normRealm(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func mkRate(rps float64, burst int) rate {
	if rps <= 0 || math.IsNaN(rps) {
		return rate{}
	}
	b := float64(burst)
	if burst <= 0 {
		b = math.Ceil(rps)
	}
	return rate{perSec: rps, burst: math.Max(b, 1)}
}

// Configure installs new limits. Invalid IP entries are skipped (config
// validation rejects them earlier).
func (g *Guard) Configure(s config.Security) {
	st := &state{sec: s, rate: mkRate(s.RateLimit.RequestsPerSecond, s.RateLimit.Burst),
		rates: map[string]rate{}, realms: map[string]map[string]struct{}{}, ips: map[string][]netip.Prefix{}}
	if st.sec.MaxMessageSize <= 0 {
		st.sec.MaxMessageSize = config.DefaultMaxMessageSize
	}
	if st.sec.MaxAVPDepth <= 0 {
		st.sec.MaxAVPDepth = config.DefaultMaxAVPDepth
	}
	for n, r := range s.RateLimit.Peers {
		st.rates[n] = mkRate(r.RequestsPerSecond, r.Burst)
	}
	for n, rs := range s.PeerRealms {
		set := map[string]struct{}{}
		for _, r := range rs {
			set[normRealm(r)] = struct{}{}
		}
		st.realms[n] = set
	}
	for n, ips := range s.PeerIPs {
		for _, v := range ips {
			if p, err := config.ParseIPOrPrefix(v); err == nil {
				st.ips[n] = append(st.ips[n], p)
			}
		}
	}
	g.st.Store(st)
}

func (g *Guard) bucket(name string) *bucket {
	g.mu.RLock()
	b := g.bkt[name]
	g.mu.RUnlock()
	if b != nil {
		return b
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if b = g.bkt[name]; b == nil {
		b = &bucket{}
		g.bkt[name] = b
	}
	return b
}

// Check vets request m from p. Checks run cheapest first, with the rate limit
// ahead of any parsing so floods cost little.
func (g *Guard) Check(p Peer, m *diameter.Message) Verdict {
	st := g.st.Load()
	rt := st.rate
	if o, ok := st.rates[p.Name]; ok {
		rt = o
	}
	if rt.perSec > 0 && !g.bucket(p.Name).allow(rt, g.now()) {
		return Verdict{diameter.ResultTooBusy, ReasonRate, "rate limit exceeded"}
	}
	if int(m.Header.Length) > st.sec.MaxMessageSize {
		return Verdict{diameter.ResultUnableToComply, ReasonOversize, "message too large"}
	}
	if v := g.checkOrigin(st, p, m); !v.OK() {
		return v
	}
	if err := CheckDepth(m.AVPs, st.sec.MaxAVPDepth); err != nil {
		if errors.Is(err, ErrTooDeep) {
			return Verdict{diameter.ResultUnableToComply, ReasonDepth, "AVP nesting too deep"}
		}
		return Verdict{diameter.ResultInvalidAVPLen, ReasonMalform, "malformed grouped AVP"}
	}
	if st.sec.ValidateIdentifiers {
		return checkIdentifiers(m)
	}
	return Verdict{}
}

func (g *Guard) checkOrigin(st *state, p Peer, m *diameter.Message) Verdict {
	if prefixes, ok := st.ips[p.Name]; ok {
		in := false
		for _, pf := range prefixes {
			in = in || (p.IP.IsValid() && pf.Contains(p.IP.Unmap()))
		}
		if !in {
			return Verdict{diameter.ResultUnableToComply, ReasonIP, "source address not permitted"}
		}
	}
	if !st.sec.BindOrigin {
		return Verdict{}
	}
	a, ok := m.Find(diameter.AVPOriginRealm, 0)
	realm, err := a.DiameterIdentity()
	if !ok || err != nil {
		return Verdict{diameter.ResultUnableToComply, ReasonRealm, "missing or invalid Origin-Realm"}
	}
	realm = normRealm(realm)
	if p.Realm != "" && realm == normRealm(p.Realm) {
		return Verdict{}
	}
	if _, ok := st.realms[p.Name][realm]; ok {
		return Verdict{}
	}
	return Verdict{diameter.ResultUnableToComply, ReasonRealm, "Origin-Realm not permitted for peer"}
}

func checkIdentifiers(m *diameter.Message) Verdict {
	if a, ok := m.Find(diameter.AVPUserName, 0); ok {
		if s, err := a.UTF8String(); err != nil || !ValidIMSI(s) {
			return Verdict{diameter.ResultInvalidAVPValue, ReasonIMSI, "invalid IMSI in User-Name"}
		}
	}
	if a, ok := m.Find(diameter.AVPVisitedPLMNID, diameter.Vendor3GPP); ok && !ValidVisitedPLMN(a.Data) {
		return Verdict{diameter.ResultInvalidAVPValue, ReasonPLMN, "invalid Visited-PLMN-Id"}
	}
	return Verdict{}
}

// bucket is a token bucket whose rate and burst are supplied per call so that
// reconfiguration takes effect immediately.
type bucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (b *bucket) allow(r rate, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last.IsZero() {
		b.tokens = r.burst
	} else if d := now.Sub(b.last).Seconds(); d > 0 {
		b.tokens = math.Min(r.burst, b.tokens+d*r.perSec)
	}
	b.tokens = math.Min(b.tokens, r.burst)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
