// Package transport provides framed Diameter transports: TCP, TLS (1.2+/mTLS)
// and multi-homed SCTP.
package transport

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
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
func (c *Conn) ReadMessageTimeout(idle, frame time.Duration) ([]byte, error) {
	defer func() { _ = c.nc.SetReadDeadline(time.Time{}) }()
	if err := setDeadline(c.nc, idle); err != nil {
		return nil, err
	}
	if _, err := c.br.Peek(1); err != nil {
		return nil, err
	}
	if err := setDeadline(c.nc, frame); err != nil {
		return nil, err
	}
	return c.ReadMessage()
}

func setDeadline(nc net.Conn, d time.Duration) error {
	if d <= 0 {
		return nc.SetReadDeadline(time.Time{})
	}
	return nc.SetReadDeadline(time.Now().Add(d))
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

// WriteMessage writes one pre-encoded message atomically w.r.t. other writers.
func (c *Conn) WriteMessage(raw []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.nc.Write(raw)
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
