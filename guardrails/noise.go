package guardrails

import (
	"context"
	"strings"
	"sync"
	"time"
)

// Noise is the harness noise governor: per-host request pacing plus a bounded
// in-flight count. It mirrors the legacy ARTEMISIA_NOISE_PROFILE behavior
// without importing the DB-backed packages.
type Noise struct {
	name     string
	rps      float64
	burst    int
	inflight int

	mu    sync.Mutex
	hosts map[string]*noiseHost
}

type noiseHost struct {
	tokens float64
	last   time.Time
	sem    chan struct{}
}

// NewNoise builds a governor from a profile name. Unknown names are off.
func NewNoise(profile string) *Noise {
	n := &Noise{name: strings.ToLower(strings.TrimSpace(profile)), hosts: map[string]*noiseHost{}}
	switch n.name {
	case "quiet":
		n.rps, n.burst, n.inflight = 2, 4, 1
	case "balanced":
		n.rps, n.burst, n.inflight = 5, 10, 2
	case "aggressive":
		n.rps, n.burst, n.inflight = 20, 40, 4
	default:
		n.name = "off"
	}
	return n
}

// Name returns the active profile name.
func (n *Noise) Name() string {
	if n == nil {
		return "off"
	}
	return n.name
}

func (n *Noise) off() bool { return n == nil || n.rps <= 0 }

func (n *Noise) host(key string) *noiseHost {
	n.mu.Lock()
	defer n.mu.Unlock()
	h := n.hosts[key]
	if h == nil {
		h = &noiseHost{tokens: float64(n.burst), last: time.Now()}
		if n.inflight > 0 {
			h.sem = make(chan struct{}, n.inflight)
		}
		n.hosts[key] = h
	}
	return h
}

// Acquire waits for a per-host token and an in-flight slot. The returned release
// must be called when the request finishes. A nil release is a no-op.
func (n *Noise) Acquire(ctx context.Context, host string) (func(), error) {
	if n.off() {
		return func() {}, nil
	}
	h := n.host(host)
	if h.sem != nil {
		select {
		case h.sem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	for {
		n.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(h.last).Seconds()
		if elapsed > 0 {
			h.tokens += elapsed * n.rps
			if h.tokens > float64(n.burst) {
				h.tokens = float64(n.burst)
			}
			h.last = now
		}
		if h.tokens >= 1 {
			h.tokens--
			n.mu.Unlock()
			return func() {
				if h.sem != nil {
					<-h.sem
				}
			}, nil
		}
		need := (1 - h.tokens) / n.rps
		n.mu.Unlock()
		if need < 0.001 {
			need = 0.001
		}
		timer := time.NewTimer(time.Duration(need * float64(time.Second)))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			if h.sem != nil {
				<-h.sem
			}
			return nil, ctx.Err()
		}
	}
}

// Wait is Acquire followed by an immediate release; useful for callers that do
// not need to bound in-flight work (kept for symmetry with the legacy API).
func (n *Noise) Wait(ctx context.Context, host string) error {
	release, err := n.Acquire(ctx, host)
	if err != nil {
		return err
	}
	release()
	return nil
}
