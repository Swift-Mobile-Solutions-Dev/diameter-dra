// Package router implements the S6a/S6d relay engine: longest-prefix IMSI
// routing with failover, reverse (HSS-initiated) routing, Hop-by-Hop
// rewriting with a bounded pending table, Route-Record handling and sponsor
// identity preservation.
package router

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/peer"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/security"
)

// Defaults for zero Options fields.
const (
	DefaultTTL        = 10 * time.Second
	DefaultMaxPending = 100000
	DefaultBindingTTL = 24 * time.Hour
)

// Directory resolves open peer connections.
type Directory interface {
	ByName(name string) (Link, bool)
	ByHost(host string) (Link, bool)
}

// Options configures a Router.
type Options struct {
	LocalHost, LocalRealm string
	// Source returns the current config snapshot (nil denies all routing).
	Source     func() *config.Config
	TTL        time.Duration
	MaxPending int
	BindingTTL time.Duration
	Log        *slog.Logger
	Now        func() time.Time // for tests
	// Guard vets every inbound request before routing (nil disables).
	// Its limits follow the config snapshot returned by Source.
	Guard *security.Guard
	// Metrics receives request/answer telemetry (nil disables).
	Metrics *metrics.Metrics
}

// Identified is implemented by links that know the sender's realm and source
// address, enabling the guard's anti-spoofing checks.
type Identified interface {
	Realm() string
	RemoteIP() netip.Addr
}

type dirBox struct{ d Directory }

type compiled struct {
	cfg *config.Config
	tbl *routeTable
}

// Router relays S6a/S6d requests and answers between peers.
type Router struct {
	opt  Options
	tx   *table
	bind *bindings
	dir  atomic.Pointer[dirBox]
	snap atomic.Pointer[compiled]
}

// New returns a Router with defaults applied.
func New(o Options) *Router {
	if o.TTL <= 0 {
		o.TTL = DefaultTTL
	}
	if o.MaxPending <= 0 {
		o.MaxPending = DefaultMaxPending
	}
	if o.BindingTTL <= 0 {
		o.BindingTTL = DefaultBindingTTL
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Router{opt: o, tx: newTable(o.TTL, o.MaxPending), bind: newBindings(o.BindingTTL, o.MaxPending)}
}

// SetDirectory installs the peer directory (set once the peer manager exists).
func (r *Router) SetDirectory(d Directory) { r.dir.Store(&dirBox{d}) }

// Pending reports the number of in-flight transactions.
func (r *Router) Pending() int { return r.tx.len() }

// Run sweeps expired transactions until ctx is cancelled.
func (r *Router) Run(ctx context.Context) {
	t := time.NewTicker(max(r.opt.TTL/4, 10*time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.Sweep()
		}
	}
}

// Sweep answers every expired transaction with 3002 and drops stale bindings.
func (r *Router) Sweep() {
	now := r.opt.Now()
	for _, p := range r.tx.expire(now) {
		r.reply(p.ingress, p.req, diameter.ResultUnableToDeliver, "transaction timeout")
	}
	r.bind.purge(now)
}

func (r *Router) table() *routeTable {
	var cfg *config.Config
	if r.opt.Source != nil {
		cfg = r.opt.Source()
	}
	if cfg == nil {
		return nil
	}
	if c := r.snap.Load(); c != nil && c.cfg == cfg {
		return c.tbl
	}
	c := &compiled{cfg: cfg, tbl: compile(cfg)}
	if r.opt.Guard != nil {
		r.opt.Guard.Configure(cfg.Diameter.Security)
	}
	r.snap.Store(c)
	return c.tbl
}

// HandleSession adapts Router.Handle to the peer manager's handler signature.
func (r *Router) HandleSession(s *peer.Session, m *diameter.Message) { r.Handle(s, m) }

// Handle processes one application message received from in.
func (r *Router) Handle(in Link, m *diameter.Message) {
	if m.Header.IsRequest() {
		r.handleRequest(in, m)
	} else {
		r.handleAnswer(in, m)
	}
}

func isForward(code uint32) bool {
	switch code {
	case diameter.CmdUpdateLocation, diameter.CmdAuthenticationInfo, diameter.CmdPurgeUE, diameter.CmdNotify:
		return true
	}
	return false
}

func isReverse(code uint32) bool {
	switch code {
	case diameter.CmdCancelLocation, diameter.CmdInsertSubscriber, diameter.CmdDeleteSubscriber, diameter.CmdReset:
		return true
	}
	return false
}

func (r *Router) reply(to Link, req *diameter.Message, result uint32, msg string) {
	r.opt.Metrics.Answer(to.Name(), req.Header.Code, result, true)
	ans := diameter.ErrorAnswer(req, result, r.opt.LocalHost, r.opt.LocalRealm, msg)
	if err := to.Send(ans); err != nil {
		r.opt.Log.Debug("answer to ingress failed", "peer", to.Name(), "err", err)
	}
}

func (r *Router) handleRequest(in Link, m *diameter.Message) {
	h := m.Header
	r.opt.Metrics.Request(in.Name(), h.Code)
	tbl := r.table() // also refreshes the guard's limits
	if g := r.opt.Guard; g != nil {
		if v := g.Check(senderOf(in), m); !v.OK() {
			r.opt.Metrics.Drop(in.Name(), string(v.Reason))
			r.opt.Log.Debug("request refused", "peer", in.Name(), "reason", string(v.Reason))
			r.reply(in, m, v.Result, v.Msg)
			return
		}
	}
	if h.AppID != diameter.AppIDS6a || !(isForward(h.Code) || isReverse(h.Code)) {
		r.reply(in, m, diameter.ResultAppUnsupported, "unsupported application or command")
		return
	}
	if diameter.HasRouteRecord(m, r.opt.LocalHost) {
		r.reply(in, m, diameter.ResultLoopDetected, "loop detected")
		return
	}
	dir := r.dir.Load()
	if tbl == nil || dir == nil {
		r.reply(in, m, diameter.ResultUnableToDeliver, "no route")
		return
	}
	imsi := ""
	if a, ok := m.Find(diameter.AVPUserName, 0); ok {
		imsi, _ = a.UTF8String()
	}
	var cands []Link
	if isForward(h.Code) {
		if imsi == "" {
			r.reply(in, m, diameter.ResultMissingAVP, "User-Name required")
			return
		}
		group, ok := tbl.lookupIMSI(imsi)
		if !ok {
			r.reply(in, m, diameter.ResultRealmNotServed, "no route for IMSI")
			return
		}
		cands = r.resolve(dir.d, group, in)
	} else {
		cands = r.reverseCandidates(dir.d, tbl, in, m, imsi)
	}
	r.forward(in, m, cands, tbl, imsi)
}

// resolve maps target names to open links, in order, skipping the ingress.
func (r *Router) resolve(d Directory, names []string, in Link) []Link {
	var out []Link
	for _, n := range names {
		if n == in.Name() {
			continue
		}
		if l, ok := d.ByName(n); ok {
			out = append(out, l)
		}
	}
	return out
}

// reverseCandidates picks the peers an HSS-initiated request may go to:
// Destination-Host if given, else the learned IMSI binding, else the peers of
// the Destination-Realm.
func (r *Router) reverseCandidates(d Directory, tbl *routeTable, in Link, m *diameter.Message, imsi string) []Link {
	if a, ok := m.Find(diameter.AVPDestinationHost, 0); ok {
		if host, err := a.DiameterIdentity(); err == nil {
			if l, ok := d.ByHost(host); ok && l.Name() != in.Name() {
				return []Link{l}
			}
		}
		return nil
	}
	if imsi != "" {
		if name, ok := r.bind.get(imsi, r.opt.Now()); ok {
			if c := r.resolve(d, []string{name}, in); len(c) > 0 {
				return c
			}
		}
	}
	if a, ok := m.Find(diameter.AVPDestinationRealm, 0); ok {
		if realm, err := a.DiameterIdentity(); err == nil {
			return r.resolve(d, tbl.realms[normRealm(realm)], in)
		}
	}
	return nil
}

func (r *Router) forward(in Link, m *diameter.Message, cands []Link, tbl *routeTable, imsi string) {
	if len(cands) == 0 {
		r.reply(in, m, diameter.ResultUnableToDeliver, "no healthy route")
		return
	}
	p := &pending{ingress: in, ingressHBH: m.Header.HopByHop, req: leanRequest(m), cmd: m.Header.Code, imsi: imsi}
	for _, out := range cands {
		p.egress = out.Name()
		id, ok := r.tx.add(p, r.opt.Now())
		if !ok {
			r.reply(in, m, diameter.ResultTooBusy, "pending table full")
			return
		}
		msg := r.build(m, in, tbl.sponsor[out.Name()], id)
		if err := out.Send(msg); err != nil {
			r.tx.remove(id)
			r.opt.Log.Debug("send to backend failed, trying next", "peer", out.Name(), "err", err)
			continue
		}
		return
	}
	r.reply(in, m, diameter.ResultUnableToDeliver, "no healthy route")
}

// build copies m for the next hop: new Hop-by-Hop id, End-to-End id and
// Session-Id untouched, Route-Record of the previous hop appended and the
// originator's identity preserved unless a sponsor policy overrides it.
func (r *Router) build(m *diameter.Message, in Link, sp config.Sponsor, hbh uint32) *diameter.Message {
	out := &diameter.Message{Header: m.Header}
	out.Header.HopByHop = hbh
	out.AVPs = make([]diameter.AVP, 0, len(m.AVPs)+1)
	for _, a := range m.AVPs {
		if !a.HasVendor() {
			switch {
			case a.Code == diameter.AVPOriginHost && sp.OriginHost != "":
				a = diameter.NewDiameterIdentity(a.Code, a.Flags&^diameter.AVPFlagVendor, 0, sp.OriginHost)
			case a.Code == diameter.AVPOriginRealm && sp.OriginRealm != "":
				a = diameter.NewDiameterIdentity(a.Code, a.Flags&^diameter.AVPFlagVendor, 0, sp.OriginRealm)
			}
		}
		out.AVPs = append(out.AVPs, a)
	}
	out.AVPs = append(out.AVPs, diameter.NewDiameterIdentity(diameter.AVPRouteRecord, diameter.AVPFlagMandatory, 0, in.Host()))
	return out
}

func (r *Router) handleAnswer(from Link, m *diameter.Message) {
	p, ok := r.tx.take(m.Header.HopByHop, from.Name())
	if !ok {
		r.opt.Log.Debug("unmatched answer dropped", "peer", from.Name(), "hbh", m.Header.HopByHop)
		return
	}
	if r.opt.Metrics != nil {
		res, _ := resultCode(m)
		r.opt.Metrics.Answer(from.Name(), p.cmd, res, false)
		r.opt.Metrics.ObserveLatency(p.cmd, r.opt.Now().Sub(p.start))
	}
	if !m.Header.IsError() && resultOK(m) {
		switch p.cmd {
		case diameter.CmdUpdateLocation, diameter.CmdAuthenticationInfo:
			if p.imsi != "" {
				r.bind.put(p.imsi, p.ingress.Name(), r.opt.Now())
			}
		case diameter.CmdPurgeUE:
			if p.imsi != "" {
				r.bind.del(p.imsi)
			}
		}
	}
	out := &diameter.Message{Header: m.Header, AVPs: m.AVPs}
	out.Header.HopByHop = p.ingressHBH
	if err := p.ingress.Send(out); err != nil {
		r.opt.Log.Debug("answer to ingress failed", "peer", p.ingress.Name(), "err", err)
	}
}

func resultCode(m *diameter.Message) (uint32, bool) {
	if a, ok := m.Find(diameter.AVPResultCode, 0); ok {
		v, err := a.Unsigned32()
		return v, err == nil
	}
	return 0, false
}

func resultOK(m *diameter.Message) bool {
	v, ok := resultCode(m)
	return ok && v == diameter.ResultSuccess
}

// senderOf describes the peer behind in for the security guard.
func senderOf(in Link) security.Peer {
	p := security.Peer{Name: in.Name()}
	if id, ok := in.(Identified); ok {
		p.Realm, p.IP = id.Realm(), id.RemoteIP()
	}
	return p
}

// Lookup is a dry-run IMSI route lookup: it returns the failover group (best
// first) the current config would use for imsi, without sending anything.
func (r *Router) Lookup(imsi string) ([]string, bool) {
	tbl := r.table()
	if tbl == nil {
		return nil, false
	}
	g, ok := tbl.lookupIMSI(imsi)
	return append([]string(nil), g...), ok
}

// leanRequest keeps only what a synthesised answer needs, with private copies.
func leanRequest(m *diameter.Message) *diameter.Message {
	l := &diameter.Message{Header: m.Header}
	if a, ok := m.Find(diameter.AVPSessionID, 0); ok {
		l.AVPs = []diameter.AVP{diameter.NewOctetString(a.Code, a.Flags, 0, a.Data)}
	}
	return l
}

// ManagerDirectory adapts a peer.Manager to Directory.
func ManagerDirectory(m *peer.Manager) Directory { return mgrDir{m} }

type mgrDir struct{ m *peer.Manager }

func (d mgrDir) ByName(n string) (Link, bool) {
	s, ok := d.m.SessionByName(n)
	if !ok {
		return nil, false
	}
	return s, true
}

func (d mgrDir) ByHost(h string) (Link, bool) {
	s, ok := d.m.Session(strings.TrimSuffix(h, "."))
	if !ok {
		return nil, false
	}
	return s, true
}
