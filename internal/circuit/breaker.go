package circuit

import (
	"math"
	"sync"
	"time"
)

// State represents the 3-state circuit breaker borrowed from wxm0394/Switchyard.
type State string

const (
	StateClosed   State = "closed"
	StateOpen     State = "open"
	StateHalfOpen State = "half_open"
)

// Status is exposed on NodeRecord and API responses.
type Status struct {
	State               State   `json:"circuit_state"`
	ConsecutiveFailures int     `json:"consecutive_failures"`
	LatencyMs           int64   `json:"latency_ms"`
	AdaptiveWeight      float64 `json:"adaptive_weight"`
}

type nodeEntry struct {
	mu                  sync.Mutex
	state               State
	consecutiveFailures int
	opensUntil          time.Time
	successes           float64
	failures            float64
	latencyEwmaMs       float64
	lastUpdated         time.Time
}

// Registry tracks circuit breaker state and Multi-Armed-Bandit adaptive weights per node.
// Ported from wxm0394/Switchyard/go/internal/scheduler and wxm0394/Multi-Armed-Bandit.
type Registry struct {
	mu               sync.Map // key: nodeID (string), value: *nodeEntry
	failureThreshold int
	openCooldown     time.Duration
}

func NewRegistry(failureThreshold int, openCooldown time.Duration) *Registry {
	if failureThreshold <= 0 {
		failureThreshold = 3
	}
	if openCooldown <= 0 {
		openCooldown = 60 * time.Second
	}
	return &Registry{
		failureThreshold: failureThreshold,
		openCooldown:     openCooldown,
	}
}

func (r *Registry) getOrCreate(nodeID string) *nodeEntry {
	val, ok := r.mu.Load(nodeID)
	if ok {
		return val.(*nodeEntry)
	}
	entry := &nodeEntry{
		state:         StateClosed,
		successes:     2.0, // Beta(2, 1) neutral-optimistic prior
		failures:      1.0,
		latencyEwmaMs: 50.0,
		lastUpdated:   time.Now(),
	}
	actual, _ := r.mu.LoadOrStore(nodeID, entry)
	return actual.(*nodeEntry)
}

func (r *Registry) ObserveSuccess(nodeID string, latency time.Duration) Status {
	e := r.getOrCreate(nodeID)
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	e.decayLocked(now)
	e.consecutiveFailures = 0
	e.state = StateClosed
	e.opensUntil = time.Time{}
	e.successes += 1.0

	ms := float64(latency.Milliseconds())
	if ms < 1 {
		ms = 1
	}
	if e.latencyEwmaMs <= 0 {
		e.latencyEwmaMs = ms
	} else {
		e.latencyEwmaMs = 0.7*e.latencyEwmaMs + 0.3*ms
	}
	e.lastUpdated = now
	return e.statusLocked(now)
}

func (r *Registry) ObserveFailure(nodeID string) Status {
	e := r.getOrCreate(nodeID)
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	e.decayLocked(now)
	e.consecutiveFailures++
	e.failures += 1.0

	if e.consecutiveFailures >= r.failureThreshold {
		e.state = StateOpen
		e.opensUntil = now.Add(r.openCooldown)
	}
	e.lastUpdated = now
	return e.statusLocked(now)
}

func (r *Registry) Snapshot(nodeID string) Status {
	e := r.getOrCreate(nodeID)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.statusLocked(time.Now())
}

func (e *nodeEntry) decayLocked(now time.Time) {
	if e.lastUpdated.IsZero() {
		return
	}
	elapsedMin := now.Sub(e.lastUpdated).Minutes()
	if elapsedMin <= 0.1 {
		return
	}
	// 30-minute half-life decay toward Beta(2, 1) prior
	factor := math.Exp(-elapsedMin * math.Ln2 / 30.0)
	e.successes = 2.0 + (e.successes-2.0)*factor
	e.failures = 1.0 + (e.failures-1.0)*factor
}

func (e *nodeEntry) statusLocked(now time.Time) Status {
	st := e.state
	if st == StateOpen && !e.opensUntil.IsZero() && now.After(e.opensUntil) {
		st = StateHalfOpen
		e.state = StateHalfOpen
	}

	// Discounted Beta-Bernoulli quality mean + optimistic exploration bonus + ln(latency) factor
	// Clamped to [0.3, 2.0] per wxm0394/Multi-Armed-Bandit contract
	total := e.successes + e.failures
	mean := e.successes / total
	variance := (e.successes * e.failures) / (total * total * (total + 1.0))
	bonus := 0.5 * math.Sqrt(variance)

	latSec := math.Max(0.005, e.latencyEwmaMs/1000.0)
	latFactor := math.Max(0.7, math.Min(1.3, 1.0-0.08*math.Log(latSec/0.05)))

	rawMult := (mean + bonus) * 1.4 * latFactor
	if st == StateOpen {
		rawMult = 0.3
	} else if st == StateHalfOpen {
		rawMult = math.Min(rawMult, 0.6)
	}
	weight := math.Round(math.Max(0.3, math.Min(2.0, rawMult))*100) / 100

	return Status{
		State:               st,
		ConsecutiveFailures: e.consecutiveFailures,
		LatencyMs:           int64(math.Round(e.latencyEwmaMs)),
		AdaptiveWeight:      weight,
	}
}
