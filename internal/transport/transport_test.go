package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

func testMsg(hbh uint32) *diameter.Message {
	return &diameter.Message{
		Header: diameter.Header{Flags: diameter.FlagRequest, Code: diameter.CmdDeviceWatchdog, HopByHop: hbh, EndToEnd: hbh + 1},
		AVPs: []diameter.AVP{
			diameter.NewDiameterIdentity(diameter.AVPOriginHost, diameter.AVPFlagMandatory, 0, "dra.epc.mnc001.mcc001.3gppnetwork.org"),
			diameter.NewDiameterIdentity(diameter.AVPOriginRealm, diameter.AVPFlagMandatory, 0, "epc.mnc001.mcc001.3gppnetwork.org"),
		},
	}
}

// echoServer accepts one connection and echoes n messages.
func echoServer(t *testing.T, l *Listener, n int) *sync.WaitGroup {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := l.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		defer c.Close()
		for i := 0; i < n; i++ {
			raw, err := c.ReadMessage()
			if err != nil {
				t.Errorf("server read: %v", err)
				return
			}
			if err := c.WriteMessage(raw); err != nil {
				t.Errorf("server write: %v", err)
				return
			}
		}
	}()
	return &wg
}

func exercise(t *testing.T, l *Listener, dial func(context.Context) (*Conn, error)) {
	t.Helper()
	const n = 50
	wg := echoServer(t, l, n)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := dial(ctx)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.NetConn().SetDeadline(time.Now().Add(10 * time.Second))

	// Pipeline concurrent writers; the server echoes in arrival order.
	var wwg sync.WaitGroup
	for i := 0; i < n; i++ {
		wwg.Add(1)
		go func(i int) {
			defer wwg.Done()
			if err := c.Write(testMsg(uint32(i * 10))); err != nil {
				t.Errorf("write: %v", err)
			}
		}(i)
	}
	seen := map[uint32]bool{}
	for i := 0; i < n; i++ {
		m, err := c.Read()
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if m.Header.Code != diameter.CmdDeviceWatchdog || len(m.AVPs) != 2 || m.Header.EndToEnd != m.Header.HopByHop+1 {
			t.Fatalf("bad message %+v", m.Header)
		}
		seen[m.Header.HopByHop] = true
	}
	wwg.Wait()
	if len(seen) != n {
		t.Fatalf("expected %d distinct messages, got %d", n, len(seen))
	}
	wg.Wait()
}

func TestTCPLoopback(t *testing.T) {
	l, err := ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	exercise(t, l, func(ctx context.Context) (*Conn, error) { return DialTCP(ctx, l.Addr().String()) })
}

func TestFramingSplitWrites(t *testing.T) {
	l, err := ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan *diameter.Message, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		m, err := c.Read()
		if err == nil {
			done <- m
		}
	}()
	nc, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	raw, _ := testMsg(7).Encode()
	for i := range raw { // one byte at a time
		if _, err := nc.Write(raw[i : i+1]); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case m := <-done:
		if m.Header.HopByHop != 7 {
			t.Fatalf("hbh %d", m.Header.HopByHop)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

func TestFramingRejectsGarbage(t *testing.T) {
	l, err := ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	errc := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		_, err = c.ReadMessage()
		errc <- err
	}()
	nc, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	// version 9, huge length
	_, _ = nc.Write([]byte{9, 0xFF, 0xFF, 0xFC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected frame error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

func TestFramingTruncated(t *testing.T) {
	l, err := ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	errc := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		_, err = c.ReadMessage()
		errc <- err
	}()
	nc, _ := net.Dial("tcp", l.Addr().String())
	raw, _ := testMsg(1).Encode()
	_, _ = nc.Write(raw[:len(raw)-4])
	nc.Close()
	if err := <-errc; err == nil {
		t.Fatal("expected error on truncated frame")
	}
}

// testPKI writes nothing to disk; it builds in-memory CA, server and client
// certificates and matching tls.Configs.
func testPKI(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leaf := func(serial int64, cn string, usage x509.ExtKeyUsage) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	server = &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf(2, "server", x509.ExtKeyUsageServerAuth)},
		ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}
	client = &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "localhost",
		Certificates: []tls.Certificate{leaf(3, "client", x509.ExtKeyUsageClientAuth)},
	}
	return server, client
}

func TestTLSLoopbackMTLS(t *testing.T) {
	sc, cc := testPKI(t)
	l, err := ListenTLS("127.0.0.1:0", sc)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	exercise(t, l, func(ctx context.Context) (*Conn, error) { return DialTLS(ctx, l.Addr().String(), cc) })
}

func TestTLSRejectsMissingClientCert(t *testing.T) {
	sc, cc := testPKI(t)
	cc.Certificates = nil
	l, err := ListenTLS("127.0.0.1:0", sc)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			_, _ = c.ReadMessage() // drives the handshake, which must fail
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := DialTLS(ctx, l.Addr().String(), cc)
	if err == nil {
		// TLS 1.3 reports the client-cert failure on first read.
		_ = c.NetConn().SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = c.ReadMessage()
		c.Close()
	}
	if err == nil {
		t.Fatal("expected handshake failure without client cert")
	}
}

func TestTLSNilConfig(t *testing.T) {
	if _, err := ListenTLS("127.0.0.1:0", nil); err == nil {
		t.Error("listen nil cfg")
	}
	if _, err := DialTLS(context.Background(), "127.0.0.1:1", nil); err == nil {
		t.Error("dial nil cfg")
	}
}

func TestSCTPMultiHomedLoopback(t *testing.T) {
	l, err := ListenSCTP([]string{"127.0.0.1", "127.0.0.2"}, 0)
	if err != nil {
		if IsSCTPUnsupported(err) {
			t.Skipf("SCTP unavailable: %v", err)
		}
		t.Skipf("SCTP listen failed (kernel module missing?): %v", err)
	}
	defer l.Close()
	_, portStr, _ := net.SplitHostPort(lastHostPort(l.Addr().String()))
	port, _ := net.LookupPort("tcp", portStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	probe, err := DialSCTP(ctx, nil, []string{"127.0.0.1", "127.0.0.2"}, port)
	if err != nil {
		t.Skipf("SCTP dial failed (kernel module missing?): %v", err)
	}
	probe.Close()
	// Reaccept loop is single-shot in exercise; drain the probe's accept first.
	if c, err := l.Accept(); err == nil {
		c.Close()
	}
	exercise(t, l, func(ctx context.Context) (*Conn, error) {
		return DialSCTP(ctx, nil, []string{"127.0.0.1", "127.0.0.2"}, port)
	})
}

func TestSCTPInvalidAddr(t *testing.T) {
	if _, err := ListenSCTP([]string{"not-an-ip"}, 0); err == nil {
		t.Error("expected invalid IP error")
	}
	if _, err := DialSCTP(context.Background(), nil, []string{"bad"}, 3868); err == nil {
		t.Error("expected invalid IP error")
	}
}

// lastHostPort extracts "host:port" from an SCTP address string such as
// "127.0.0.1/127.0.0.2:3868".
func lastHostPort(s string) string {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			return s[i+1:]
		}
	}
	return s
}
