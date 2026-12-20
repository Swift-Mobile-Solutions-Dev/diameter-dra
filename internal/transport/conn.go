// Package transport provides framed Diameter transports: TCP, TLS (1.2+/mTLS)
// and multi-homed SCTP.
package transport

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

// ErrFrame is returned when the peer sends an invalid Diameter frame.
var ErrFrame = errors.New("transport: invalid frame")

// Conn is a connection that reads and writes whole Diameter messages.
// ReadMessage must be called from one goroutine at a time; WriteMessage is
// safe for concurrent use.
type Conn struct {
	nc  net.Conn
	br  *bufio.Reader
	wmu sync.Mutex

	wtimeout atomic.Int64 // time.Duration; 0 = no write deadline
}

// NewConn wraps a stream (or SCTP one-to-one) connection with Diameter framing.
func NewConn(nc net.Conn) *Conn {
	return &Conn{nc: nc, br: bufio.NewReaderSize(nc, 8192)}
}

// ReadMessage reads exactly one framed message, returning its raw bytes. The
// length field is validated before any payload buffer is allocated.
func (c *Conn) ReadMessage() ([]byte, error) {
	var hdr [diameter.HeaderLen]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return nil, err
	}
	h, err := diameter.DecodeHeader(hdr[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFrame, err)
	}
	buf := make([]byte, h.Length)
	copy(buf, hdr[:])
	if _, err := io.ReadFull(c.br, buf[diameter.HeaderLen:]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf, nil
}

// ReadMessageTimeout is ReadMessage with slow-peer protection: it waits up to
// idle for the first byte of a frame, then requires the rest of the frame
// (header and body) to arrive within frame. Zero durations disable that
// deadline. Deadlines are cleared on return.
//
// Transports without read-deadline support (SCTP) fall back to a watchdog
// timer that closes the connection when a phase expires.
func (c *Conn) ReadMessageTimeout(idle, frame time.Duration) ([]byte, error) {
	done, err := c.armDeadline(idle)
	if err != nil {
		return nil, err
	}
	_, err = c.br.Peek(1)
	if fired := done(); err != nil {
		if fired {
			err = fmt.Errorf("transport: idle timeout: %w", os.ErrDeadlineExceeded)
		}
		return nil, err
	}
	done, err = c.armDeadline(frame)
	if err != nil {
		return nil, err
	}
	raw, err := c.ReadMessage()
	if fired := done(); err != nil && fired {
		err = fmt.Errorf("transport: frame timeout: %w", os.ErrDeadlineExceeded)
	}
	return raw, err
}

// armDeadline bounds the next read by d. The returned func ends the phase and
// reports whether the watchdog fired (always false when native deadlines work).
func (c *Conn) armDeadline(d time.Duration) (func() bool, error) {
	if d <= 0 {
		return func() bool { return false }, nil
	}
	err := c.nc.SetReadDeadline(time.Now().Add(d))
	if err == nil {
		return func() bool {
			_ = c.nc.SetReadDeadline(time.Time{})
			return false
		}, nil
	}
	if !errors.Is(err, syscall.EOPNOTSUPP) && !errors.Is(err, errors.ErrUnsupported) {
		return nil, err
	}
	var fired atomic.Bool
	t := time.AfterFunc(d, func() {
		fired.Store(true)
		_ = c.nc.Close()
	})
	return func() bool {
		t.Stop()
		return fired.Load()
	}, nil
}

// Read reads and decodes one message.
func (c *Conn) Read() (*diameter.Message, error) {
	raw, err := c.ReadMessage()
	if err != nil {
		return nil, err
	}
	m, err := diameter.Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFrame, err)
	}
	return m, nil
}

// SetWriteTimeout bounds every subsequent write: a peer that stops reading
// cannot block the writer for longer than d. Zero disables the bound.
func (c *Conn) SetWriteTimeout(d time.Duration) { c.wtimeout.Store(int64(d)) }

// WriteMessage writes one pre-encoded message atomically w.r.t. other writers.
// When a write timeout is set and expires the connection is unusable (the
// frame may be partially written) and the caller should close it.
func (c *Conn) WriteMessage(raw []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	d := time.Duration(c.wtimeout.Load())
	if d <= 0 {
		_, err := c.nc.Write(raw)
		return err
	}
	var fired atomic.Bool
	err := c.nc.SetWriteDeadline(time.Now().Add(d))
	if err == nil {
		defer func() { _ = c.nc.SetWriteDeadline(time.Time{}) }()
	} else if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, errors.ErrUnsupported) {
		// No native deadline (SCTP): close the connection if the write stalls.
		t := time.AfterFunc(d, func() {
			fired.Store(true)
			_ = c.nc.Close()
		})
		defer t.Stop()
	} else {
		return err
	}
	_, err = c.nc.Write(raw)
	if err != nil && fired.Load() {
		err = fmt.Errorf("transport: write timeout: %w", os.ErrDeadlineExceeded)
	}
	return err
}

// Write encodes and writes m.
func (c *Conn) Write(m *diameter.Message) error {
	raw, err := m.Encode()
	if err != nil {
		return err
	}
	return c.WriteMessage(raw)
}

// Close closes the underlying connection.
func (c *Conn) Close() error { return c.nc.Close() }

// NetConn exposes the underlying connection (deadlines, addresses).
func (c *Conn) NetConn() net.Conn { return c.nc }

// RemoteAddr returns the peer address.
func (c *Conn) RemoteAddr() net.Addr { return c.nc.RemoteAddr() }

// Listener accepts framed connections.
type Listener struct {
	nl net.Listener
}

// NewListener wraps an existing net.Listener.
func NewListener(nl net.Listener) *Listener { return &Listener{nl: nl} }

// Accept waits for the next connection.
func (l *Listener) Accept() (*Conn, error) {
	nc, err := l.nl.Accept()
	if err != nil {
		return nil, err
	}
	return NewConn(nc), nil
}

// Addr returns the listen address.
func (l *Listener) Addr() net.Addr { return l.nl.Addr() }

// Close stops listening.
func (l *Listener) Close() error { return l.nl.Close() }
