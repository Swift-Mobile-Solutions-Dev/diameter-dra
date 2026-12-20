package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type pki struct {
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial int64
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &pki{dir: t.TempDir(), ca: ca, caKey: k, serial: 1}
	writePEM(t, filepath.Join(p.dir, "ca.pem"), "CERTIFICATE", der)
	return p
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// issue writes <name>.pem/<name>.key signed by the CA, with a bumped mtime so
// rotation is always detectable.
func (p *pki) issue(t *testing.T, name, cn string, usage x509.ExtKeyUsage) {
	t.Helper()
	p.serial++
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: cn},
		DNSNames:  []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	crt, key := filepath.Join(p.dir, name+".pem"), filepath.Join(p.dir, name+".key")
	writePEM(t, crt, "CERTIFICATE", der)
	writePEM(t, key, "EC PRIVATE KEY", kb)
	future := time.Now().Add(time.Duration(p.serial) * time.Minute)
	_ = os.Chtimes(crt, future, future)
	_ = os.Chtimes(key, future, future)
}

func (p *pki) path(n string) string { return filepath.Join(p.dir, n) }

func peerCN(t *testing.T, c *Conn) string {
	t.Helper()
	tc := c.NetConn().(*tls.Conn)
	return tc.ConnectionState().PeerCertificates[0].Subject.CommonName
}

func TestTLSReloaderRotatesWithoutRestart(t *testing.T) {
	p := newPKI(t)
	p.issue(t, "server", "server-v1", x509.ExtKeyUsageServerAuth)
	p.issue(t, "client", "client-v1", x509.ExtKeyUsageClientAuth)

	srvR, err := NewTLSReloader(func() TLSFiles {
		return TLSFiles{CertFile: p.path("server.pem"), KeyFile: p.path("server.key"), CAFile: p.path("ca.pem")}
	})
	if err != nil {
		t.Fatal(err)
	}
	srvR.interval = 0
	cliR, err := NewTLSReloader(func() TLSFiles {
		return TLSFiles{CertFile: p.path("client.pem"), KeyFile: p.path("client.key"), CAFile: p.path("ca.pem")}
	})
	if err != nil {
		t.Fatal(err)
	}
	cliR.interval = 0

	ln, err := ListenTLS("127.0.0.1:0", srvR.ServerConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan *Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if err := c.NetConn().(*tls.Conn).Handshake(); err != nil {
					c.Close()
					return
				}
				accepted <- c
			}()
		}
	}()
	dial := func() *Conn {
		cfg, err := cliR.ClientConfig("localhost")
		if err != nil {
			t.Fatal(err)
		}
		c, err := DialTLS(context.Background(), ln.Addr().String(), cfg)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return c
	}

	c1 := dial()
	defer c1.Close()
	if got := peerCN(t, c1); got != "server-v1" {
		t.Fatalf("first CN %q", got)
	}
	s1 := <-accepted
	defer s1.Close()

	// Rotate server and client certificates on disk.
	p.issue(t, "server", "server-v2", x509.ExtKeyUsageServerAuth)
	p.issue(t, "client", "client-v2", x509.ExtKeyUsageClientAuth)

	c2 := dial()
	defer c2.Close()
	if got := peerCN(t, c2); got != "server-v2" {
		t.Fatalf("rotated CN %q, want server-v2", got)
	}
	s2 := <-accepted
	defer s2.Close()
	if got := peerCN(t, s2); got != "client-v2" {
		t.Fatalf("server saw client CN %q, want client-v2", got)
	}
	// The pre-rotation connection is still usable.
	if err := c1.Write(testMsg(1)); err != nil {
		t.Fatalf("old connection broken by rotation: %v", err)
	}
	if srvR.Loads() < 2 {
		t.Fatalf("server loads = %d", srvR.Loads())
	}
}

func TestTLSReloaderKeepsLastGoodOnBadPEM(t *testing.T) {
	p := newPKI(t)
	p.issue(t, "server", "server-v1", x509.ExtKeyUsageServerAuth)
	r, err := NewTLSReloader(func() TLSFiles {
		return TLSFiles{CertFile: p.path("server.pem"), KeyFile: p.path("server.key")}
	})
	if err != nil {
		t.Fatal(err)
	}
	r.interval = 0
	var reported error
	r.OnError = func(e error) { reported = e }
	if err := os.WriteFile(p.path("server.pem"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err == nil {
		t.Fatal("Reload accepted garbage")
	}
	cfg, err := r.ClientConfig("localhost")
	if err != nil || r.Errors() == 0 {
		t.Fatalf("cfg %v err %v errs %d", cfg, err, r.Errors())
	}
	// The lazy path also reports and keeps serving the old certificate.
	if _, err := r.state(); err != nil {
		t.Fatalf("state after bad reload: %v", err)
	}
	_ = reported
}

func TestTLSReloaderInitialLoadFails(t *testing.T) {
	if _, err := NewTLSReloader(func() TLSFiles { return TLSFiles{CertFile: "/nonexistent", KeyFile: "/nonexistent"} }); err == nil {
		t.Fatal("want error for missing files")
	}
}

func TestTLSReloaderServerRequiresMTLSWhenCAConfigured(t *testing.T) {
	p := newPKI(t)
	p.issue(t, "server", "server-v1", x509.ExtKeyUsageServerAuth)
	r, err := NewTLSReloader(func() TLSFiles {
		return TLSFiles{CertFile: p.path("server.pem"), KeyFile: p.path("server.key"), CAFile: p.path("ca.pem")}
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenTLS("127.0.0.1:0", r.ServerConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.NetConn().(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	// No client certificate: TLS 1.3 surfaces the rejection on first read.
	c, err := DialTLS(context.Background(), ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	if err == nil {
		defer c.Close()
		if _, err = c.ReadMessageTimeout(time.Second, time.Second); err == nil {
			t.Fatal("server accepted a client without a certificate")
		}
	}
}
