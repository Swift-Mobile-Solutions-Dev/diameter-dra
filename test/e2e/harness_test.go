// Package e2e runs the diameter-dra binary (or container image) between a
// simulated IPX/MME peer and two simulated HSS nodes and exercises S6a
// routing end to end over real TCP connections.
//
// By default the daemon is built from source with `go build`. Set
// DRA_E2E_IMAGE to a container image (for example the result of
// `docker build -t diameter-dra:e2e .`) to run the same scenarios against it;
// the container uses host networking so the simulated peers can reach it.
package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
)

func buildBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "dra-e2e-bin")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, "diameter-dra")
		cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/diameter-dra")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return binPath
}

func TestMain(m *testing.M) {
	code := m.Run()
	if binPath != "" {
		_ = os.RemoveAll(filepath.Dir(binPath))
	}
	os.Exit(code)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// dra is a running diameter-dra instance.
type dra struct {
	t         *testing.T
	cfgPath   string
	DiamAddr  string
	AdminAddr string
	diamPort  int
	adminPort int
	logs      *syncBuffer
	cmd       *exec.Cmd
	exited    chan struct{} // closed when the process has exited
}

// startDRA renders the config for freshly chosen ports and launches the
// daemon, returning once /readyz reports ready.
func startDRA(t *testing.T, cfg func(diamPort, adminPort int) string) *dra {
	t.Helper()
	d := &dra{t: t, logs: &syncBuffer{}}
	diamPort, adminPort := freePort(t), freePort(t)
	d.diamPort, d.adminPort = diamPort, adminPort
	d.DiamAddr = fmt.Sprintf("127.0.0.1:%d", diamPort)
	d.AdminAddr = fmt.Sprintf("127.0.0.1:%d", adminPort)

	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755) // readable by the non-root container user
	d.cfgPath = filepath.Join(dir, "dra.yaml")
	d.writeConfig(cfg(diamPort, adminPort))

	if image := os.Getenv("DRA_E2E_IMAGE"); image != "" {
		name := fmt.Sprintf("dra-e2e-%d-%d", os.Getpid(), diamPort)
		d.cmd = exec.Command("docker", "run", "--rm", "--name", name, "--network", "host",
			"-v", dir+":/e2e:ro", image, "-config", "/e2e/dra.yaml")
	} else {
		d.cmd = exec.Command(buildBinary(t), "-config", d.cfgPath)
	}
	d.cmd.Stdout, d.cmd.Stderr = d.logs, d.logs
	if err := d.cmd.Start(); err != nil {
		t.Fatalf("start diameter-dra: %v", err)
	}
	exited := make(chan struct{})
	d.exited = exited
	go func() { _ = d.cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = d.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(15 * time.Second):
			_ = d.cmd.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("diameter-dra logs:\n%s", d.logs.String())
		}
	})

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			t.Fatalf("diameter-dra exited early:\n%s", d.logs.String())
		default:
		}
		if code, _ := d.get("/readyz"); code == http.StatusOK {
			return d
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("diameter-dra never became ready:\n%s", d.logs.String())
	return nil
}

// writeConfig atomically replaces the config file, triggering a hot reload.
func (d *dra) writeConfig(body string) {
	d.t.Helper()
	tmp := d.cfgPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o644); err != nil {
		d.t.Fatal(err)
	}
	if err := os.Rename(tmp, d.cfgPath); err != nil {
		d.t.Fatal(err)
	}
}

func (d *dra) get(path string) (int, string) {
	c := http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://" + d.AdminAddr + path)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// metric returns the value text of an unlabelled metric ("" if absent).
func (d *dra) metric(name string) string {
	_, body := d.get("/metrics")
	for _, l := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(l, name+" "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// configYAML renders a DRA config. routes lists "prefix:peer" pairs; security
// is an optional YAML fragment (already indented) placed under
// diameter.security.
func configYAML(diamPort, adminPort int, routes []string, security string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "diameter:\n  origin_host: %s\n  origin_realm: %s\n  listeners:\n"+
		"    - name: s6a-tcp\n      transport: tcp\n      addresses: [127.0.0.1]\n      port: %d\n"+
		"  routing:\n    transaction_ttl: 5s\n  security:\n    bind_origin: true\n%s"+
		"admin:\n  listen: 127.0.0.1:%d\npeers:\n"+
		"  - name: mme\n    address: \"%s:3868\"\n    realm: %s\n"+
		"  - name: hss-a\n    address: \"%s:3868\"\n    realm: %s\n"+
		"  - name: hss-b\n    address: \"%s:3868\"\n    realm: %s\n"+
		"routes:\n  imsi:\n",
		draHost, draRealm, diamPort, security, adminPort,
		mmeHost, mmeRealm, hssAHost, hssARealm, hssBHost, hssBRealm)
	for _, r := range routes {
		prefix, peer, _ := strings.Cut(r, ":")
		fmt.Fprintf(&b, "    - name: r-%s\n      match: \"%s\"\n      peer: %s\n", prefix, prefix, peer)
	}
	fmt.Fprintf(&b, "allowlist:\n  cidrs: [127.0.0.0/8]\n  realms: [%s, %s, %s]\n", mmeRealm, hssARealm, hssBRealm)
	return b.String()
}

func baseConfig(routes []string, security string) func(int, int) string {
	return func(diamPort, adminPort int) string { return configYAML(diamPort, adminPort, routes, security) }
}

// topology is a running DRA with an MME and two HSS nodes attached.
type topology struct {
	t          *testing.T
	DRA        *dra
	MME        *simPeer
	HSSA, HSSB *simPeer
}

// defaultRoutes sends 00101* to HSS-A and 00102* to HSS-B.
var defaultRoutes = []string{"00101:hss-a", "00102:hss-b"}

func startTopology(t *testing.T, routes []string, security string) *topology {
	t.Helper()
	top := &topology{t: t, DRA: startDRA(t, baseConfig(routes, security))}
	top.HSSA = top.attachHSS(hssAHost, hssARealm)
	top.HSSB = top.attachHSS(hssBHost, hssBRealm)
	p, rc, err := dialPeer(t, top.DRA.DiamAddr, mmeHost, mmeRealm)
	if err != nil || rc != 2001 {
		t.Fatalf("MME CER: rc=%d err=%v", rc, err)
	}
	top.MME = p
	return top
}

func (top *topology) attachHSS(host, realm string) *simPeer {
	top.t.Helper()
	p, rc, err := dialPeer(top.t, top.DRA.DiamAddr, host, realm)
	if err != nil || rc != 2001 {
		top.t.Fatalf("%s CER: rc=%d err=%v", host, rc, err)
	}
	p.handler = hssHandler(host, realm)
	return p
}
