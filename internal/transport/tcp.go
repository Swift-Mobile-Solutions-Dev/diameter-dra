package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
)

// ListenTCP listens for plain TCP Diameter connections.
func ListenTCP(addr string) (*Listener, error) {
	nl, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Listener{nl: nl}, nil
}

// DialTCP connects to a plain TCP Diameter peer.
func DialTCP(ctx context.Context, addr string) (*Conn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return NewConn(nc), nil
}

// ListenTLS listens for TLS Diameter connections. cfg must be non-nil; use
// ServerTLSConfig to build one.
func ListenTLS(addr string, cfg *tls.Config) (*Listener, error) {
	if cfg == nil {
		return nil, errors.New("transport: nil tls config")
	}
	nl, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	return &Listener{nl: nl}, nil
}

// DialTLS connects to a TLS Diameter peer and completes the handshake.
func DialTLS(ctx context.Context, addr string, cfg *tls.Config) (*Conn, error) {
	if cfg == nil {
		return nil, errors.New("transport: nil tls config")
	}
	d := tls.Dialer{Config: cfg}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return NewConn(nc), nil
}

// TLSFiles names PEM files for building a tls.Config.
type TLSFiles struct {
	CertFile string
	KeyFile  string
	CAFile   string // peer trust anchors; required for mTLS on the server
}

func loadPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("transport: no certificates in %s", path)
	}
	return pool, nil
}

// ServerTLSConfig builds a TLS 1.2+ server config. If f.CAFile is set, client
// certificates are required and verified (mTLS).
func ServerTLSConfig(f TLSFiles) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(f.CertFile, f.KeyFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if f.CAFile != "" {
		if cfg.ClientCAs, err = loadPool(f.CAFile); err != nil {
			return nil, err
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// ClientTLSConfig builds a TLS 1.2+ client config verifying the server against
// f.CAFile (or system roots if empty) and presenting f.CertFile for mTLS when
// set. serverName is used for certificate verification.
func ClientTLSConfig(f TLSFiles, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	var err error
	if f.CAFile != "" {
		if cfg.RootCAs, err = loadPool(f.CAFile); err != nil {
			return nil, err
		}
	}
	if f.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(f.CertFile, f.KeyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
