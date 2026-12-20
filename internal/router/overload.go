package router

import (
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/metrics"
)

// olrEntry is the reduction one reporting node asked for.
type olrEntry struct {
	seq     uint64
	percent uint32
	expires time.Time
}

// olrTable tracks received OC-OLR state per peer (host-report) and per realm
// (realm-report) as RFC 7683 §5.2 requires: a report only replaces an older
// one when its sequence number is higher, and it lapses at its validity expiry.
// Keys are configured peer names and peer realms, so the table is bounded by
// the configuration.
type olrTable struct {
	mu    sync.Mutex
	peer  map[string]olrEntry
	realm map[string]olrEntry
}

func newOLRTable() *olrTable {
	return &olrTable{peer: map[string]olrEntry{}, realm: map[string]olrEntry{}}
}

// apply records o for the given peer/realm and reports whether it was accepted.
func (t *olrTable) apply(peer, realm string, o diameter.OLR, now time.Time) bool {
	m, key := t.peer, peer
	if o.ReportType == diameter.OCReportRealm {
		m, key = t.realm, strings.ToLower(realm)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := m[key]; ok && now.Before(old.expires) && o.Sequence <= old.seq {
		return false
	}
	if o.ValiditySeconds == 0 || o.ReductionPercent == 0 {
		// Validity 0 ends the report; keep the sequence so a replay of the
		// earlier report cannot resurrect it.
		m[key] = olrEntry{seq: o.Sequence, expires: now}
		return true
	}
	m[key] = olrEntry{seq: o.Sequence, percent: o.ReductionPercent,
		expires: now.Add(time.Duration(o.ValiditySeconds) * time.Second)}
	return true
}

// reduction is the highest active reduction percentage for the peer or its realm.
func (t *olrTable) reduction(peer, realm string, now time.Time) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	var pct uint32
	for _, e := range []olrEntry{t.peer[peer], t.realm[strings.ToLower(realm)]} {
		if now.Before(e.expires) && e.percent > pct {
			pct = e.percent
		}
	}
	return pct
}

// active lists live per-peer reductions (peer reports, and realm reports
// attributed to each configured peer in the realm) for metrics.
func (t *olrTable) active(now time.Time, realmOf func(peer string) string, peers []string) map[string]uint32 {
	out := map[string]uint32{}
	for _, p := range peers {
		if r := t.reduction(p, realmOf(p), now); r > 0 {
			out[p] = r
		}
	}
	return out
}

func (t *olrTable) purge(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, m := range []map[string]olrEntry{t.peer, t.realm} {
		for k, e := range m {
			if !now.Before(e.expires) && e.percent == 0 && now.Sub(e.expires) > time.Minute {
				delete(m, k)
			}
		}
	}
}

// localOverload decides when this DRA reports its own overload and which
// sequence number the report carries. The sequence increases on every state
// change and starts from the boot time so it never goes backwards across restarts.
type localOverload struct {
	mu         sync.Mutex
	seq        uint64
	on         bool
	clearUntil time.Time // keep announcing the end of an overload until then
}

func newLocalOverload(now time.Time) *localOverload {
	return &localOverload{seq: uint64(now.Unix())}
}

// state returns the OLR to attach to an answer, or false for none. It also
// advances the state machine for the current utilisation.
func (l *localOverload) state(over bool, o config.Overload, now time.Time) (diameter.OLR, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case over && !l.on:
		l.on = true
		l.seq++
	case !over && l.on:
		l.on = false
		l.seq++
		l.clearUntil = now.Add(time.Duration(o.ValiditySeconds) * time.Second)
	}
	switch {
	case l.on:
		return diameter.OLR{Sequence: l.seq, ReportType: diameter.OCReportHost,
			ReductionPercent: uint32(o.ReductionPercent), ValiditySeconds: uint32(o.ValiditySeconds)}, true
	case now.Before(l.clearUntil):
		// Explicit end of report: validity 0 expires the earlier OLR immediately.
		return diameter.OLR{Sequence: l.seq, ReportType: diameter.OCReportHost}, true
	}
	return diameter.OLR{}, false
}

// doic bundles the DOIC state of one Router.
type doic struct {
	rx    *olrTable
	local *localOverload
}

func newDOIC(now time.Time) *doic { return &doic{rx: newOLRTable(), local: newLocalOverload(now)} }

// overloadConfig returns the effective DOIC settings of the current snapshot.
func (r *Router) overloadConfig() (config.Overload, bool) {
	var cfg *config.Config
	if r.opt.Source != nil {
		cfg = r.opt.Source()
	}
	if cfg == nil || !cfg.Diameter.Routing.Overload.Enabled {
		return config.Overload{}, false
	}
	return cfg.Diameter.Routing.Overload.WithDefaults(), true
}

// requestSupportsDOIC reports whether the request advertises the loss algorithm.
func requestSupportsDOIC(m *diameter.Message) bool {
	a, ok := m.Find(diameter.AVPOCSupportedFeatures, 0)
	if !ok {
		return false
	}
	v, err := a.OCFeatureVector()
	return err == nil && v&diameter.OCFeatureLossAlgorithm != 0
}

// localOLR returns the OC-OLR AVP this DRA should attach to an answer.
func (r *Router) localOLR(oc config.Overload) (diameter.AVP, bool) {
	util := float64(r.Pending()) / float64(r.opt.MaxPending)
	o, ok := r.doic.local.state(util >= oc.ReportThreshold, oc, r.opt.Now())
	if !ok {
		return diameter.AVP{}, false
	}
	return diameter.NewOCOLR(o), true
}

// decorateAnswer applies the DOIC policy to an answer travelling to ingress:
// the upstream leg's DOIC AVPs are removed (this DRA terminates that leg), and,
// when the ingress peer advertised support, the DRA's own capability and any
// local overload report are added.
func (r *Router) decorateAnswer(ans *diameter.Message, ingressSupports bool) {
	oc, on := r.overloadConfig()
	if !on {
		return
	}
	ans.AVPs = diameter.StripAVP(diameter.StripAVP(ans.AVPs, diameter.AVPOCOLR), diameter.AVPOCSupportedFeatures)
	if !ingressSupports {
		return
	}
	ans.AVPs = append(ans.AVPs, diameter.NewOCSupportedFeatures(diameter.OCFeatureLossAlgorithm))
	if olr, ok := r.localOLR(oc); ok {
		ans.AVPs = append(ans.AVPs, olr)
		r.opt.Metrics.Event(metrics.EventOLRSent, "", "")
	}
}

// noteOLR ingests an OC-OLR carried by an answer from an upstream peer.
func (r *Router) noteOLR(from Link, m *diameter.Message) {
	if _, on := r.overloadConfig(); !on {
		return
	}
	a, ok := m.Find(diameter.AVPOCOLR, 0)
	if !ok {
		return
	}
	olr, err := a.OLR()
	if err != nil || !r.doic.rx.apply(from.Name(), linkRealm(from), olr, r.opt.Now()) {
		r.opt.Metrics.Event(metrics.EventOLRIgnored, from.Name(), "")
		return
	}
	r.opt.Metrics.Event(metrics.EventOLRReceived, from.Name(), "")
}

func linkRealm(l Link) string {
	if id, ok := l.(Identified); ok {
		return id.Realm()
	}
	return ""
}

// applyLoss implements the RFC 7683 loss algorithm on the candidate list: a
// peer reporting a reduction of N% is skipped for N% of requests. It returns
// the surviving candidates and how many were shed. When every candidate was
// shed the caller rejects the request with 3004.
func (r *Router) applyLoss(cands []Link) (kept []Link, shed int) {
	if _, on := r.overloadConfig(); !on {
		return cands, 0
	}
	now := r.opt.Now()
	kept = make([]Link, 0, len(cands))
	for _, c := range cands {
		if pct := r.doic.rx.reduction(c.Name(), linkRealm(c), now); pct > 0 && rand.Uint32N(100) < pct {
			shed++
			r.opt.Metrics.Event(metrics.EventDivert, c.Name(), "")
			continue
		}
		kept = append(kept, c)
	}
	return kept, shed
}

// OverloadedPeers reports the active OC-OLR reduction by peer name, for metrics.
func (r *Router) OverloadedPeers() map[string]uint32 {
	var cfg *config.Config
	if r.opt.Source != nil {
		cfg = r.opt.Source()
	}
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Peers))
	realms := map[string]string{}
	for _, p := range cfg.Peers {
		names = append(names, p.Name)
		realms[p.Name] = p.Realm
	}
	return r.doic.rx.active(r.opt.Now(), func(p string) string { return realms[p] }, names)
}

// LocalOverloaded reports whether the DRA is currently reporting overload.
func (r *Router) LocalOverloaded() bool {
	oc, on := r.overloadConfig()
	return on && float64(r.Pending())/float64(r.opt.MaxPending) >= oc.ReportThreshold
}
