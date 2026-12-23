package main

import "time"

type smartDNSHostIngressAttestation struct{}


// Test-only legacy seams prove recovery never starts, stops, or probes the
// retired SmartDNS runtime while old transaction journals remain readable.
var (
	transactionApplySmartDNS = func([]byte, bool) (string, error) { return "", nil }
	transactionReadSmartDNSHostIngressAttestation = func() (smartDNSHostIngressAttestation, error) { return smartDNSHostIngressAttestation{}, nil }
	transactionRestartSmartDNS = func() error { return nil }
	transactionSmartDNSProcessRunning = func() bool { return false }
	transactionStopSmartDNS = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return false }
	transactionWaitSmartDNSPerClientHealthy = func([]byte, smartDNSHostIngressAttestation, time.Duration) bool { return false }
	transactionWaitSmartDNSStopped = func(time.Duration) bool { return true }
)
