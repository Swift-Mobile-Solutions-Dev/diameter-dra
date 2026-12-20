package peer

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/transport"
	corepeer "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

// Defaults applied by NewManager for zero Config fields.
const (
	DefaultTw               = 30 * time.Second
	DefaultMaxMissed        = 2
	DefaultHandshakeTimeout = 5 * time.Second
	DefaultFrameTimeout     = 5 * time.Second
	DefaultDPRTimeout       = 2 * time.Second
	DefaultBackoffMin       = time.Second
	DefaultBackoffMax       = time.Minute
)

// Config configures a Manager.
type Config struct {
	Local Capabilities
	// Authorize vets Origin-Host/Origin-Realm. nil denies every peer.
	Authorize Authorizer
	// Tw is the watchdog interval: after Tw without traffic a DWR is sent.
	Tw time.Duration
	// MaxMissed is how many consecutive DWRs may go unanswered before the
	// connection is declared dead (failover).
	MaxMissed        int
	HandshakeTimeout time.Duration // wait for CER/CEA
	FrameTimeout     time.Duration // complete a started frame
	DPRTimeout       time.Duration // wait for DPA on shutdown
	BackoffMin       time.Duration // first reconnect delay
	BackoffMax       time.Duration // reconnect delay cap
	// Registry receives live peer health. May be nil.
	Registry *corepeer.Registry
	// Handler receives application (non-base) messages from open peers. When
	// nil, requests are answered with DIAMETER_UNABLE_TO_DELIVER.
	Handler func(s *Session, m *diameter.Message)
	// OnClose is called after an open session ends and has been removed from
	// the manager (not when it was merely replaced by an election winner), so
	// the router can reroute transactions still waiting on that peer.
	OnClose func(s *Session)
	Log     *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.Tw <= 0 {
		c.Tw = DefaultTw
	}
	if c.MaxMissed <= 0 {
		c.MaxMissed = DefaultMaxMissed
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if c.FrameTimeout <= 0 {
		c.FrameTimeout = DefaultFrameTimeout
	}
	if c.DPRTimeout <= 0 {
		c.DPRTimeout = DefaultDPRTimeout
	}
	if c.BackoffMin <= 0 {
		c.BackoffMin = DefaultBackoffMin
	}
	if c.BackoffMax < c.BackoffMin {
		c.BackoffMax = max(DefaultBackoffMax, c.BackoffMin)
	}
	if c.Authorize == nil {
		c.Authorize = DenyAll
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	return c
}

// Manager owns every peer connection, enforces the allowlist and elects a
// single connection per Origin-Host.
type Manager struct {
	cfg Config
	// Rejected counts peers refused (unknown peer, no common app, lost election).
	Rejected atomic.Uint64

	mu       sync.Mutex
	sessions map[string]*Session // keyed by lower-cased Origin-Host
	ids      atomic.Uint32
	cause    atomic.Uint32 // Disconnect-Cause for shutdown DPRs
}

// NewManager returns a Manager with defaults applied to cfg.
func NewManager(cfg Config) *Manager {
	m := &Manager{cfg: cfg.withDefaults(), sessions: map[string]*Session{}}
	// RFC 6733 §3: the high 12 bits of the End-to-End id are the boot time.
	m.ids.Store(uint32(time.Now().Unix())<<20 | rand.Uint32N(1<<20))
	return m
}

// Local returns the local capabilities.
func (m *Manager) Local() Capabilities { return m.cfg.Local }

func (m *Manager) nextID() uint32 { return m.ids.Add(1) }

func (m *Manager) setState(name string, st corepeer.State) {
	if m.cfg.Registry != nil && name != "" {
		m.cfg.Registry.SetState(name, st)
	}
}

// Session returns the open session for an Origin-Host, if any.
func (m *Manager) Session(host string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[strings.ToLower(host)]
	return s, ok
}

// SessionByName returns the open session for a configured peer name.
func (m *Manager) SessionByName(name string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s.name == name {
			return s, true
		}
	}
	return nil, false
}

// register applies RFC 6733 §5.6.4 election. When a connection to the same
// Origin-Host is already open, the connection initiated by the peer with the
// higher Origin-Host wins; between two connections with the same role the
// newer one wins (the older is presumed stale) but only when it comes from the
// same source address, so a different host cannot evict an established
// session. It reports whether s may open.
func (m *Manager) register(s *Session) bool {
	key := strings.ToLower(s.remote.Host)
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.sessions[key]; ok {
		if s.remoteIP.IsValid() && old.remoteIP.IsValid() && s.remoteIP != old.remoteIP {
			return false
		}
		localHigher := strings.ToLower(m.cfg.Local.Host) > key
		if s.initiator != old.initiator && s.initiator != localHigher {
			return false
		}
		old.kill()
	}
	m.sessions[key] = s
	if m.cfg.Registry != nil {
		m.cfg.Registry.Register(s.name)
	}
	return true
}

// unregister removes s and marks the peer Down, unless a newer connection has
// already replaced it.
func (m *Manager) unregister(s *Session) {
	key := strings.ToLower(s.remote.Host)
	m.mu.Lock()
	cur := m.sessions[key] == s
	if cur {
		delete(m.sessions, key)
	}
	m.mu.Unlock()
	if cur {
		m.setState(s.name, corepeer.Down)
		if m.cfg.OnClose != nil {
			m.cfg.OnClose(s)
		}
	}
}

// SetDisconnectCause selects the Disconnect-Cause sent in the DPR at shutdown
// (DisconnectRebooting by default; DisconnectBusy after an unfinished drain).
func (m *Manager) SetDisconnectCause(cause uint32) { m.cause.Store(cause) }

// Serve runs the responder side of an accepted connection until it closes. It
// always closes c. A nil error means a clean DPR/DPA or local shutdown.
func (m *Manager) Serve(ctx context.Context, c *transport.Conn) error {
	defer c.Close()
	// Bound every write, including the CEA to a not-yet-authorised peer.
	c.SetWriteTimeout(m.cfg.FrameTimeout)
	s, err := m.acceptHandshake(c)
	if err != nil {
		return err
	}
	return m.run(ctx, s)
}

// Connect maintains an outbound connection named name: it dials, performs the
// handshake and runs the peer until it fails, then redials with exponential
// backoff (reset after every successful handshake). It returns once ctx is
// cancelled, after sending DPR to an open peer. Cancel ctx to remove a peer.
func (m *Manager) Connect(ctx context.Context, name string, dial func(context.Context) (*transport.Conn, error)) {
	if m.cfg.Registry != nil {
		m.cfg.Registry.Register(name)
	}
	backoff := m.cfg.BackoffMin
	connected := false
	for ctx.Err() == nil {
		opened, err := m.connectOnce(ctx, name, dial, connected)
		connected = connected || opened
		if opened {
			backoff = m.cfg.BackoffMin
		}
		if ctx.Err() != nil {
			return
		}
		m.cfg.Log.Warn("peer connection ended", "peer", name, "err", err, "retry_in", backoff)
		// Full jitter on the upper half keeps a fleet from reconnecting in lockstep.
		wait := backoff/2 + rand.N(backoff/2+1)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
		backoff = min(backoff*2, m.cfg.BackoffMax)
	}
}

func (m *Manager) connectOnce(ctx context.Context, name string, dial func(context.Context) (*transport.Conn, error), reconnect bool) (opened bool, err error) {
	c, err := dial(ctx)
	if err != nil {
		return false, err
	}
	defer c.Close()
	c.SetWriteTimeout(m.cfg.FrameTimeout)
	s, err := m.initiateHandshake(c, name)
	if err != nil {
		return false, err
	}
	if reconnect && m.cfg.Registry != nil {
		m.cfg.Registry.RecordRestart(name)
	}
	return true, m.run(ctx, s)
}

var errElectionLost = errors.New("peer: lost connection election")
