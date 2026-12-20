package router

import (
	"strconv"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/metrics"
)

type dispatchStatus int

const (
	dispatchSent      dispatchStatus = iota // request is in flight to a candidate
	dispatchFull                            // pending table full
	dispatchExhausted                       // no candidate accepted the request
)

// retryParams returns the per-request attempt bounds from the current config.
func (r *Router) retryParams() (maxAttempts int, attemptTO time.Duration) {
	maxAttempts, attemptTO = config.DefaultMaxAttempts, r.opt.TTL/3
	if r.opt.Source == nil {
		return
	}
	if cfg := r.opt.Source(); cfg != nil {
		rt := cfg.Diameter.Routing
		if rt.MaxAttempts > 0 {
			maxAttempts = rt.MaxAttempts
		}
		if rt.AttemptTimeout > 0 {
			attemptTO = rt.AttemptTimeout
		}
	}
	return
}

// dispatch sends m to the first of p.rest that accepts it, registering p in
// the pending table under a fresh Hop-by-Hop id. It consumes p.rest and stops
// after p.maxAttempt attempts, so a request can never loop between peers.
// Before p is published to the table it is the caller's alone; afterwards only
// the table's taker may touch it.
func (r *Router) dispatch(p *pending, m *diameter.Message, tbl *routeTable) dispatchStatus {
	for len(p.rest) > 0 && p.attempts < p.maxAttempt {
		out := p.rest[0]
		p.rest = p.rest[1:]
		p.attempts++
		if len(p.rest) == 0 || p.attempts >= p.maxAttempt {
			p.rest, p.orig = nil, nil // last attempt: wait for the full transaction TTL
		}
		p.egress = out.Name()
		id, ok := r.tx.add(p, r.opt.Now())
		if !ok {
			return dispatchFull
		}
		if err := out.Send(r.build(m, p.ingress, tbl.sponsor[out.Name()], id)); err != nil {
			r.opt.Log.Debug("send to backend failed, trying next", "peer", out.Name(), "err", err)
			if !r.tx.remove(id) {
				return dispatchSent // already taken (answer or sweep); the taker owns p
			}
			continue
		}
		return dispatchSent
	}
	return dispatchExhausted
}

// reroute re-sends the request of a transaction that was just taken from the
// table (failed, timed out or lost its peer) to its next candidate. It reports
// whether the transaction was handled; false means the caller must answer.
func (r *Router) reroute(p *pending, reason string) bool {
	if p.orig == nil || len(p.rest) == 0 || !r.opt.Now().Before(p.hard) {
		return false
	}
	tbl := r.table()
	if tbl == nil {
		return false
	}
	failed := p.egress
	switch r.dispatch(p, p.orig, tbl) {
	case dispatchSent:
		r.opt.Metrics.Event(metrics.EventReroute, failed, reason)
		r.opt.Log.Debug("request rerouted", "from", failed, "to", p.egress, "reason", reason)
		return true
	case dispatchFull:
		r.replyPending(p, diameter.ResultTooBusy, "pending table full")
		return true
	}
	return false
}

// replyPending answers the ingress peer of a transaction with an error.
func (r *Router) replyPending(p *pending, result uint32, msg string) {
	r.replyOC(p.ingress, p.req, result, msg, p.ocIngress)
}

// PeerDown reroutes (or fails fast) every transaction still waiting on the
// named peer, whose connection just closed. Without it those requests would
// sit until the transaction TTL.
func (r *Router) PeerDown(name string) {
	for _, p := range r.tx.takeEgress(name) {
		if !r.reroute(p, "peer_down") {
			r.replyPending(p, diameter.ResultUnableToDeliver, "peer connection lost")
		}
	}
}

// resolveTiers maps priority tiers to open links: tiers in priority order,
// and within a tier the weighted round-robin choice first. The ingress peer
// is never a candidate.
func (r *Router) resolveTiers(d Directory, ts []*tier, in Link) []Link {
	var out []Link
	for _, ti := range ts {
		links := map[string]Link{}
		for _, n := range ti.order(func(n string) bool {
			if n == in.Name() {
				return false
			}
			l, ok := d.ByName(n)
			if ok {
				links[n] = l
			}
			return ok
		}) {
			out = append(out, links[n])
		}
	}
	return out
}

func resultLabel(code uint32) string { return strconv.FormatUint(uint64(code), 10) }
