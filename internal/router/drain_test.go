package router

import (
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/diameter"
)

func TestDrainWaitsForInFlightAnswers(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, ulr(imsiA))
	out := e.hss1.last(t)
	go func() {
		time.Sleep(30 * time.Millisecond)
		e.r.Handle(e.hss1, answerFor(out, diameter.ResultSuccess))
	}()
	if left := e.r.Drain(2 * time.Second); left != 0 {
		t.Fatalf("drain left %d transactions", left)
	}
	if !e.r.Draining() || result(t, e.vplmn.last(t)) != diameter.ResultSuccess {
		t.Fatal("answer must be relayed during drain")
	}
}

func TestDrainTimesOutWithPendingReported(t *testing.T) {
	e := newEnv(t, nil)
	e.r.Handle(e.vplmn, ulr(imsiA))
	if left := e.r.Drain(50 * time.Millisecond); left != 1 {
		t.Fatalf("drain left %d, want 1", left)
	}
}
