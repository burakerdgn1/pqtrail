package migrate

import (
	"net"
	"sync"
)

// Audit records outbound dials made by the migration agent.
type Audit struct {
	mu    sync.Mutex
	dials []string
}

var processAudit Audit

// ProcessAudit returns the process-wide dial log.
func ProcessAudit() *Audit { return &processAudit }

// Reset clears recorded dials.
func (a *Audit) Reset() {
	a.mu.Lock()
	a.dials = nil
	a.mu.Unlock()
}

// Record notes one dial address.
func (a *Audit) Record(addr string) {
	a.mu.Lock()
	a.dials = append(a.dials, addr)
	a.mu.Unlock()
}

// Dials returns a copy of recorded addresses.
func (a *Audit) Dials() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, len(a.dials))
	copy(out, a.dials)
	return out
}

// ExternalDials returns dials whose host is not 127.0.0.1.
func (a *Audit) ExternalDials() []string {
	var out []string
	for _, addr := range a.Dials() {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		if host != "127.0.0.1" {
			out = append(out, addr)
		}
	}
	return out
}
