package main

import (
	"io"
	"log/slog"
	"reflect"
	"testing"
	"time"
)

func TestGracefulShutdownOrder(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, tc := range map[string]struct {
		left int
		want []string
	}{
		"clean":   {0, []string{"notready", "drain", "outbound", "inbound"}},
		"timeout": {3, []string{"notready", "drain", "busy", "outbound", "inbound"}},
	} {
		var got []string
		var gotTimeout time.Duration
		left := gracefulShutdown(log, shutdownSteps{
			NotReady:     func() { got = append(got, "notready") },
			Drain:        func(d time.Duration) int { gotTimeout = d; got = append(got, "drain"); return tc.left },
			SetBusy:      func() { got = append(got, "busy") },
			StopOutbound: func() { got = append(got, "outbound") },
			StopInbound:  func() { got = append(got, "inbound") },
		}, 0)
		if !reflect.DeepEqual(got, tc.want) || left != tc.left {
			t.Errorf("%s: steps %v (left %d), want %v", name, got, left, tc.want)
		}
		if gotTimeout != 10*time.Second {
			t.Errorf("%s: default drain timeout = %v", name, gotTimeout)
		}
	}
}
