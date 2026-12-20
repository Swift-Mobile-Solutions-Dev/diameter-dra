package peer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	corepeer "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

// Errors that end an open connection.
var (
	ErrWatchdog = errors.New("peer: watchdog timeout, peer unresponsive")
	ErrReplaced = errors.New("peer: connection replaced by election winner")
)

// run drives an open session: it answers base-protocol traffic, supervises
// the connection with DWR/DWA and dispatches application messages. A nil
// error means a clean DPR/DPA exchange (initiated by either side).
func (m *Manager) run(ctx context.Context, s *Session) error {
	defer s.conn.Close()
	defer m.unregister(s)
	m.setState(s.name, corepeer.Up)

	msgs := make(chan *diameter.Message)
	errc := make(chan error, 1)
	done := make(chan struct{})
	defer close(done)
	// Backstop: once ctx is cancelled, force the connection closed if the
	// graceful DPR/DPA exchange has not finished within DPRTimeout (plus one
	// write timeout), so a stalled peer can never pin this goroutine.
	stopBackstop := context.AfterFunc(ctx, func() {
		t := time.NewTimer(m.cfg.DPRTimeout + m.cfg.FrameTimeout)
		defer t.Stop()
		select {
		case <-t.C:
			_ = s.conn.Close()
		case <-done:
		}
	})
	defer stopBackstop()
	go func() {
		for {
			raw, err := s.conn.ReadMessageTimeout(0, m.cfg.FrameTimeout)
			var msg *diameter.Message
			if err == nil {
				msg, err = diameter.Decode(raw)
			}
			if err != nil {
				errc <- err
				return
			}
			select {
			case msgs <- msg:
			case <-done:
				return
			}
		}
	}()

	timer := time.NewTimer(m.cfg.Tw)
	defer timer.Stop()
	var unanswered int
	var dwrAt time.Time
	for {
		select {
		case <-ctx.Done():
			return m.shutdown(s, msgs, errc)
		case <-s.killed:
			return ErrReplaced
		case err := <-errc:
			return err
		case <-timer.C:
			if unanswered >= m.cfg.MaxMissed {
				return fmt.Errorf("%w: %d DWR unanswered", ErrWatchdog, unanswered)
			}
			if err := s.Send(NewDWR(m.cfg.Local, m.nextID(), m.nextID())); err != nil {
				return err
			}
			if unanswered == 0 {
				dwrAt = time.Now()
			}
			unanswered++
			m.setState(s.name, corepeer.Degraded)
			timer.Reset(m.cfg.Tw)
		case msg := <-msgs:
			// Any traffic proves liveness (RFC 6733 §5.5.1).
			if unanswered > 0 {
				unanswered = 0
				m.setState(s.name, corepeer.Up)
			}
			timer.Reset(m.cfg.Tw)
			if isBase(msg, diameter.CmdDeviceWatchdog) && !msg.Header.IsRequest() && !dwrAt.IsZero() {
				if m.cfg.Registry != nil {
					m.cfg.Registry.ObserveRTT(s.name, time.Since(dwrAt))
				}
				dwrAt = time.Time{}
			}
			done, err := m.dispatch(s, msg)
			if done || err != nil {
				return err
			}
		}
	}
}

func isBase(msg *diameter.Message, code uint32) bool {
	return msg.Header.Code == code && msg.Header.AppID == diameter.AppIDBase
}

// dispatch handles one received message. done reports a clean disconnect.
func (m *Manager) dispatch(s *Session, msg *diameter.Message) (done bool, err error) {
	local := m.cfg.Local
	h := msg.Header
	switch {
	case isBase(msg, diameter.CmdDeviceWatchdog):
		if h.IsRequest() {
			return false, s.Send(diameter.NewAnswer(msg, diameter.ResultSuccess, local.Host, local.Realm))
		}
		return false, nil
	case isBase(msg, diameter.CmdDisconnectPeer):
		if h.IsRequest() {
			// Best effort: the peer is leaving either way.
			_ = s.Send(diameter.NewAnswer(msg, diameter.ResultSuccess, local.Host, local.Realm))
			return true, nil
		}
		return false, nil
	case isBase(msg, diameter.CmdCapabilitiesExchange):
		if h.IsRequest() {
			return false, s.Reply(msg, diameter.ResultUnableToComply, "already connected")
		}
		return false, nil
	}
	if !h.IsRequest() {
		if m.cfg.Handler != nil {
			m.cfg.Handler(s, msg)
		}
		return false, nil
	}
	if diameter.HasRouteRecord(msg, local.Host) {
		return false, s.Reply(msg, diameter.ResultLoopDetected, "loop detected")
	}
	if m.cfg.Handler == nil {
		return false, s.Reply(msg, diameter.ResultUnableToDeliver, "no route")
	}
	m.cfg.Handler(s, msg)
	return false, nil
}

// shutdown sends DPR and waits (bounded) for the DPA before closing.
func (m *Manager) shutdown(s *Session, msgs <-chan *diameter.Message, errc <-chan error) error {
	dpr := NewDPR(m.cfg.Local, diameter.DisconnectRebooting, m.nextID(), m.nextID())
	if err := s.Send(dpr); err != nil {
		return nil
	}
	t := time.NewTimer(m.cfg.DPRTimeout)
	defer t.Stop()
	for {
		select {
		case msg := <-msgs:
			if isBase(msg, diameter.CmdDisconnectPeer) {
				if msg.Header.IsRequest() { // simultaneous DPR
					_ = s.Send(diameter.NewAnswer(msg, diameter.ResultSuccess, m.cfg.Local.Host, m.cfg.Local.Realm))
				}
				return nil
			}
		case <-errc:
			return nil
		case <-t.C:
			return nil
		}
	}
}
