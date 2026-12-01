// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
)

func TestRunnerBoundedConcurrency(t *testing.T) {
	t.Parallel()

	const (
		maxConcurrency = 4
		targetCount    = 20
	)

	targets := make([]model.Target, targetCount)
	for i := range targetCount {
		targets[i] = model.Target{
			Host: fmt.Sprintf("svc-%02d.payments.svc", i),
			Port: 8443,
		}
	}

	var (
		active    atomic.Int32
		maxActive atomic.Int32
		calls     atomic.Int32
	)

	probeFn := func(_ context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		active.Add(-1)
		calls.Add(1)
		return model.Observation{
			ID:        model.ComputeObservationID(target, mode, time.Unix(0, 0), model.DefaultIDBucket),
			Target:    target,
			ProbeMode: mode,
			Outcome:   model.OutcomeNegotiatedHybrid,
		}, nil
	}

	obs, err := Run(
		context.Background(),
		targets,
		[]model.ProbeMode{model.ProbeModePQOffered},
		probeFn,
		WithConcurrency(maxConcurrency),
	)
	if err != nil {
		t.Fatalf("Run unexpected error: %v", err)
	}
	if len(obs) != targetCount {
		t.Fatalf("got %d observations, want %d", len(obs), targetCount)
	}
	if calls.Load() != targetCount {
		t.Fatalf("probeFn called %d times, want %d", calls.Load(), targetCount)
	}
	if got := maxActive.Load(); got > maxConcurrency {
		t.Fatalf("max concurrent probes = %d, exceeded limit %d", got, maxConcurrency)
	}
	if got := maxActive.Load(); got < 2 {
		t.Fatalf("max concurrent probes = %d, expected parallel execution", got)
	}
}

func TestRunnerRateLimitCacheHitAndExpiry(t *testing.T) {
	t.Parallel()

	var (
		mu  sync.Mutex
		now = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	var calls atomic.Int32
	probeFn := func(_ context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
		n := calls.Add(1)
		return model.Observation{
			ID:         fmt.Sprintf("obs-%d", n),
			Target:     target,
			ProbeMode:  mode,
			Outcome:    model.OutcomeNegotiatedHybrid,
			ObservedAt: clock(),
		}, nil
	}

	r := New(WithClock(clock), WithCacheTTL(5*time.Minute))
	targets := []model.Target{{Host: "api.payments.svc", Port: 443, Namespace: "payments"}}
	modes := []model.ProbeMode{model.ProbeModePQOffered, model.ProbeModePQOnly}

	// First run at t=0: probes both modes.
	obs1, err := r.Run(context.Background(), targets, modes, probeFn)
	if err != nil {
		t.Fatalf("first Run error: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("after first run calls = %d, want 2", calls.Load())
	}

	// Second run at t=4m59s: must hit cache for both modes.
	advance(4*time.Minute + 59*time.Second)
	obs2, err := r.Run(context.Background(), targets, modes, probeFn)
	if err != nil {
		t.Fatalf("second Run error: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected cache hit within 5m window; calls = %d, want 2", calls.Load())
	}
	if diff := cmp.Diff(obs1, obs2); diff != "" {
		t.Fatalf("cached observation mismatch (-want +got):\n%s", diff)
	}

	// Third run at t=5m00s: TTL expired, must re-probe.
	advance(1 * time.Second)
	obs3, err := r.Run(context.Background(), targets, modes, probeFn)
	if err != nil {
		t.Fatalf("third Run error: %v", err)
	}
	if calls.Load() != 4 {
		t.Fatalf("expected re-probe after 5m expiry; calls = %d, want 4", calls.Load())
	}
	if obs3[0].ID == obs1[0].ID {
		t.Fatalf("expected new observation ID after expiry, got same %q", obs3[0].ID)
	}
}

func TestRunnerCoalescesDuplicateTargetsInSameRun(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	probeFn := func(_ context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
		calls.Add(1)
		time.Sleep(10 * time.Millisecond)
		return model.Observation{
			ID:        "single",
			Target:    target,
			ProbeMode: mode,
			Outcome:   model.OutcomeNegotiatedClassical,
		}, nil
	}

	dup := model.Target{Host: "dup.payments.svc", Port: 443, Namespace: "payments"}
	obs, err := Run(
		context.Background(),
		[]model.Target{dup, dup, dup},
		[]model.ProbeMode{model.ProbeModePQOffered},
		probeFn,
		WithConcurrency(3),
	)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if len(obs) != 3 {
		t.Fatalf("got %d observations, want 3", len(obs))
	}
	if calls.Load() != 1 {
		t.Fatalf("expected in-flight coalescing to invoke probeFn once, got %d", calls.Load())
	}
}

func TestRunnerPerProbeTimeout(t *testing.T) {
	t.Parallel()

	var sawDeadline atomic.Bool
	probeFn := func(ctx context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
		if _, ok := ctx.Deadline(); ok {
			sawDeadline.Store(true)
		}
		<-ctx.Done()
		return model.Observation{
			Target:    target,
			ProbeMode: mode,
			Outcome:   model.OutcomeUnreachable,
			Error:     ctx.Err().Error(),
		}, nil
	}

	start := time.Now()
	obs, err := Run(
		context.Background(),
		[]model.Target{{Host: "slow.example", Port: 443}},
		[]model.ProbeMode{model.ProbeModePQOffered},
		probeFn,
		WithProbeTimeout(40*time.Millisecond),
	)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if !sawDeadline.Load() {
		t.Fatal("expected per-probe context to have a deadline")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("per-probe timeout took too long: %s", elapsed)
	}
	if len(obs) != 1 || obs[0].Outcome != model.OutcomeUnreachable {
		t.Fatalf("unexpected observations: %+v", obs)
	}
}

func TestRunnerContextCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targets := make([]model.Target, 20)
	for i := range targets {
		targets[i] = model.Target{Host: fmt.Sprintf("host-%02d.example", i), Port: 443}
	}

	started := make(chan struct{})
	var once sync.Once

	probeFn := func(probeCtx context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
		once.Do(func() { close(started) })
		<-probeCtx.Done()
		return model.Observation{}, probeCtx.Err()
	}

	go func() {
		<-started
		cancel()
	}()

	_, err := Run(
		ctx,
		targets,
		[]model.ProbeMode{model.ProbeModePQOffered},
		probeFn,
		WithConcurrency(2),
		WithProbeTimeout(5*time.Second),
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestRunnerNamespaceFilteringAndDeterministicSort(t *testing.T) {
	t.Parallel()

	targets := []model.Target{
		{Host: "z.edge.svc", Port: 443, Namespace: "edge", Service: "z"},
		{Host: "a.default.svc", Port: 443, Namespace: "default", Service: "a"},
		{Host: "a.payments.svc", Port: 8443, Namespace: "payments", Service: "a"},
	}

	obs, err := Run(
		context.Background(),
		targets,
		[]model.ProbeMode{model.ProbeModeClassicalOnly, model.ProbeModePQOffered},
		func(_ context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
			return model.Observation{Target: target, ProbeMode: mode, Outcome: model.OutcomeNegotiatedHybrid}, nil
		},
		WithNamespaces([]string{"payments", "edge"}),
	)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if len(obs) != 4 {
		t.Fatalf("got %d observations, want 4", len(obs))
	}

	gotOrder := make([]string, len(obs))
	for i, o := range obs {
		gotOrder[i] = fmt.Sprintf("%s:%s", o.Target.DisplayName(), o.ProbeMode)
	}
	wantOrder := []string{
		"z.edge.svc:443:pq-offered",
		"z.edge.svc:443:classical-only",
		"a.payments.svc:8443:pq-offered",
		"a.payments.svc:8443:classical-only",
	}
	if diff := cmp.Diff(wantOrder, gotOrder); diff != "" {
		t.Fatalf("observation order mismatch (-want +got):\n%s", diff)
	}
}

func TestRunner100LocalTargetsUnder2Minutes(t *testing.T) {
	t.Parallel()

	targets := make([]model.Target, 100)
	for i := range 100 {
		targets[i] = model.Target{
			Host:      fmt.Sprintf("svc-%03d.payments.svc", i),
			Port:      443,
			Namespace: "payments",
			Service:   fmt.Sprintf("svc-%03d", i),
		}
	}

	start := time.Now()
	obs, err := Run(
		context.Background(),
		targets,
		model.AllProbeModes(),
		func(_ context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error) {
			return model.Observation{
				Target:    target,
				ProbeMode: mode,
				Outcome:   model.OutcomeNegotiatedHybrid,
			}, nil
		},
	)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if len(obs) != 300 {
		t.Fatalf("got %d observations, want 300", len(obs))
	}
	if time.Since(start) > 2*time.Minute {
		t.Fatalf("100-target run exceeded 2 minutes: %s", time.Since(start))
	}
}
