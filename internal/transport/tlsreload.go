package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultTLSCheckInterval bounds how often a TLSReloader stats its PEM files
// on the handshake path.
const DefaultTLSCheckInterval = time.Second

// tlsState is one immutable snapshot of loaded PEM material.
type tlsState struct {
	files TLSFiles
	stamp string
	cert  *tls.Certificate // nil when no CertFile is configured
	pool  *x509.CertPool   // nil when no CAFile is configured
}

// TLSReloader serves TLS material that can be rotated without a restart. New
// handshakes always use the latest successfully loaded certificate, key and CA
// pool; established connections are untouched. A failed reload (missing file,
// bad PEM, mismatched key) keeps the last-known-good material.
//
// The files are re-read when Reload is called (for example on SIGHUP or a
// config reload) and, lazily, when a handshake notices that a file's size or
// modification time changed or that the configured paths changed.
type TLSReloader struct {
	src      func() TLSFiles
	interval time.Duration
	now      func() time.Time

	mu      sync.Mutex // serialises reloads
	cur     atomic.Pointer[tlsState]
	checked atomic.Int64 // unix nanos of the last freshness check

	// OnError, when set, receives reload errors from the handshake path.
	OnError func(error)
	loads   atomic.Uint64
	errs    atomic.Uint64
}

// NewTLSReloader loads the files returned by src and returns a reloader. src
// is consulted on every freshness check, so file paths may follow a hot-reloaded
// configuration. The initial load must succeed.
func NewTLSReloader(src func() TLSFiles) (*TLSReloader, error) {
	r := &TLSReloader{src: src, interval: DefaultTLSCheckInterval, now: time.Now}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Loads returns how many times new material was installed (including the first).
func (r *TLSReloader) Loads() uint64 { return r.loads.Load() }

// Errors returns how many reload attempts failed.
func (r *TLSReloader) Errors() uint64 { return r.errs.Load() }

func stampOf(f TLSFiles) string {
	s := f.CertFile + "|" + f.KeyFile + "|" + f.CAFile
	for _, p := range []string{f.CertFile, f.KeyFile, f.CAFile} {
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			s += "|err"
			continue
		}
		s += fmt.Sprintf("|%d@%d", fi.Size(), fi.ModTime().UnixNano())
	}
	return s
}

func loadState(f TLSFiles, stamp string) (*tlsState, error) {
	st := &tlsState{files: f, stamp: stamp}
	if f.CertFile != "" || f.KeyFile != "" {
		c, err := tls.LoadX509KeyPair(f.CertFile, f.KeyFile)
		if err != nil {
			return nil, err
		}
		st.cert = &c
	}
	if f.CAFile != "" {
		p, err := loadPool(f.CAFile)
		if err != nil {
			return nil, err
		}
		st.pool = p
	}
	return st, nil
}

// Reload re-reads the PEM files now. On error the previous material stays in use.
func (r *TLSReloader) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reloadLocked()
}

func (r *TLSReloader) reloadLocked() error {
	f := r.src()
	st, err := loadState(f, stampOf(f))
	r.checked.Store(r.now().UnixNano())
	if err != nil {
		r.errs.Add(1)
		return fmt.Errorf("transport: reload tls: %w", err)
	}
	r.cur.Store(st)
	r.loads.Add(1)
	return nil
}

// state returns the current material, refreshing it first when stale.
func (r *TLSReloader) state() (*tlsState, error) {
	now := r.now()
	last := r.checked.Load()
	if now.Sub(time.Unix(0, last)) >= r.interval && r.checked.CompareAndSwap(last, now.UnixNano()) {
		f := r.src()
		if cur := r.cur.Load(); cur == nil || cur.stamp != stampOf(f) {
			r.mu.Lock()
			err := r.reloadLocked()
			r.mu.Unlock()
			if err != nil && r.OnError != nil {
				r.OnError(err)
			}
		}
	}
	if st := r.cur.Load(); st != nil {
		return st, nil
	}
	return nil, errors.New("transport: no tls material loaded")
}

// ServerConfig returns a TLS 1.2+ server config backed by the reloader. When
// the current material includes a CA file, client certificates are required
// and verified (mTLS); that choice also follows reloads.
func (r *TLSReloader) ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			st, err := r.state()
			if err != nil {
				return nil, err
			}
			if st.cert == nil {
				return nil, errors.New("transport: no server certificate")
			}
			return st.cert, nil
		},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			st, err := r.state()
			if err != nil {
				return nil, err
			}
			if st.cert == nil {
				return nil, errors.New("transport: no server certificate")
			}
			cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*st.cert}}
			if st.pool != nil {
				cfg.ClientCAs = st.pool
				cfg.ClientAuth = tls.RequireAndVerifyClientCert
			}
			return cfg, nil
		},
	}
}

// ClientConfig returns a TLS 1.2+ client config for one dial. Trust anchors
// come from the CA file (system roots when unset) as loaded at call time, so
// every new connection sees rotated CAs; the client certificate is resolved
// during the handshake via GetClientCertificate.
func (r *TLSReloader) ClientConfig(serverName string) (*tls.Config, error) {
	st, err := r.state()
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName, RootCAs: st.pool}
	if st.cert != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cur, err := r.state()
			if err != nil || cur.cert == nil {
				return &tls.Certificate{}, nil // no client certificate
			}
			return cur.cert, nil
		}
	}
	return cfg, nil
}
