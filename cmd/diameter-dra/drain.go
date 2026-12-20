package main

import (
	"log/slog"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/diameter-dra/internal/config"
)

// shutdownSteps are the stages of a graceful stop, in the order they run.
type shutdownSteps struct {
	// NotReady fails /readyz so load balancers and peers stop sending traffic.
	NotReady func()
	// Drain refuses new requests (3004) and waits until nothing is in flight
	// or the timeout passes; it returns the transactions left.
	Drain func(timeout time.Duration) int
	// SetBusy makes the closing DPRs carry Disconnect-Cause BUSY because
	// transactions were abandoned.
	SetBusy func()
	// StopOutbound and StopInbound send DPR, wait boundedly for DPA and close.
	StopOutbound func()
	StopInbound  func()
}

// gracefulShutdown runs the SIGTERM sequence and returns how many transactions
// were still pending when the drain timeout expired (0 on a clean drain).
func gracefulShutdown(log *slog.Logger, s shutdownSteps, timeout time.Duration) int {
	if timeout <= 0 {
		timeout = config.DefaultDrainTimeout
	}
	s.NotReady()
	left := s.Drain(timeout)
	if left > 0 {
		log.Warn("drain timeout, abandoning in-flight transactions", "pending", left, "timeout", timeout)
		s.SetBusy()
	} else {
		log.Info("drained, no transactions in flight")
	}
	s.StopOutbound()
	s.StopInbound()
	return left
}
