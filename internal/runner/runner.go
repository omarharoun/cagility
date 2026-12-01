// SPDX-License-Identifier: Apache-2.0

// Package runner executes TLS probe functions concurrently with bounded parallelism,
// per-probe timeouts, namespace filtering, and an in-process rate-limit cache.
package runner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/omarharoun/cagility/internal/model"
)

const (
	// DefaultConcurrency is the default maximum number of concurrent probes.
	DefaultConcurrency = 10
	// DefaultProbeTimeout is the default timeout applied to each individual probe.
	DefaultProbeTimeout = 5 * time.Second
	// DefaultCacheTTL is the default rate-limit window per target and probe mode.
	DefaultCacheTTL = 5 * time.Minute
)

// ProbeFunc executes a single probe against target in mode.
// Defining this callback keeps runner decoupled from the probe implementation package.
type ProbeFunc func(ctx context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error)

// Option configures a Runner.
type Option func(*Runner)

// WithConcurrency sets the maximum number of concurrent worker goroutines.
func WithConcurrency(n int) Option {
	return func(r *Runner) {
		r.concurrency = n
	}
}

// WithProbeTimeout sets the per-probe context timeout.
func WithProbeTimeout(d time.Duration) Option {
	return func(r *Runner) {
		r.probeTimeout = d
	}
}

// WithCacheTTL sets the per-(target, mode) rate-limit cache window.
// A zero duration disables caching.
func WithCacheTTL(d time.Duration) Option {
	return func(r *Runner) {
		r.cacheTTL = d
	}
}

// WithClock overrides the clock used for cache expiration checks.
func WithClock(now func() time.Time) Option {
	return func(r *Runner) {
		if now != nil {
			r.now = now
		}
	}
}

// WithNamespaces restricts execution to targets whose Namespace is in the allowlist.
func WithNamespaces(namespaces []string) Option {
	return func(r *Runner) {
		r.namespaces = slices.Clone(namespaces)
	}
}

type cacheKey struct {
	targetKey string
	mode      model.ProbeMode
}

type cacheEntry struct {
	obs      model.Observation
	cachedAt time.Time
}

type inFlightCall struct {
	done chan struct{}
	obs  model.Observation
	err  error
}

type probeJob struct {
	index  int
	target model.Target
	mode   model.ProbeMode
}

// Runner coordinates concurrent probe execution with rate-limit caching.
type Runner struct {
	concurrency  int
	probeTimeout time.Duration
	cacheTTL     time.Duration
	now          func() time.Time
	namespaces   []string

	mu       sync.Mutex
	cache    map[cacheKey]cacheEntry
	inFlight map[cacheKey]*inFlightCall
}

// New constructs a Runner configured with the provided options.
func New(opts ...Option) *Runner {
	r := &Runner{
		concurrency:  DefaultConcurrency,
		probeTimeout: DefaultProbeTimeout,
		cacheTTL:     DefaultCacheTTL,
		now:          time.Now,
		cache:        make(map[cacheKey]cacheEntry),
		inFlight:     make(map[cacheKey]*inFlightCall),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// Run is a convenience wrapper that constructs a Runner with opts and executes Run.
func Run(
	ctx context.Context,
	targets []model.Target,
	modes []model.ProbeMode,
	probeFn ProbeFunc,
	opts ...Option,
) ([]model.Observation, error) {
	return New(opts...).Run(ctx, targets, modes, probeFn)
}

// Run probes each filtered target across all requested modes using a bounded worker pool.
// Results are sorted deterministically by target canonical key and probe mode.
func (r *Runner) Run(
	ctx context.Context,
	targets []model.Target,
	modes []model.ProbeMode,
	probeFn ProbeFunc,
) ([]model.Observation, error) {
	if ctx == nil {
		return nil, errors.New("runner context must not be nil")
	}
	if probeFn == nil {
		return nil, errors.New("probe function must not be nil")
	}
	if r.concurrency <= 0 {
		return nil, fmt.Errorf("concurrency must be positive, got %d", r.concurrency)
	}
	if r.probeTimeout <= 0 {
		return nil, fmt.Errorf("probe timeout must be positive, got %s", r.probeTimeout)
	}
	if r.cacheTTL < 0 {
		return nil, fmt.Errorf("cache TTL must not be negative, got %s", r.cacheTTL)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("runner cancelled: %w", err)
	}

	filtered := filterTargetsByNamespaces(targets, r.namespaces)
	if len(filtered) == 0 || len(modes) == 0 {
		return []model.Observation{}, nil
	}

	jobs := make([]probeJob, 0, len(filtered)*len(modes))
	for _, t := range filtered {
		for _, m := range modes {
			jobs = append(jobs, probeJob{
				index:  len(jobs),
				target: t,
				mode:   m,
			})
		}
	}

	results := make([]model.Observation, len(jobs))
	hasResult := make([]bool, len(jobs))
	jobErrs := make([]error, len(jobs))

	workerCount := min(r.concurrency, len(jobs))
	jobCh := make(chan probeJob)

	var wg sync.WaitGroup
	wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer wg.Done()
			for job := range jobCh {
				if ctx.Err() != nil {
					return
				}
				obs, err := r.executeJob(ctx, job, probeFn)
				if err != nil {
					jobErrs[job.index] = err
					continue
				}
				results[job.index] = obs
				hasResult[job.index] = true
			}
		}()
	}

feedLoop:
	for _, job := range jobs {
		select {
		case <-ctx.Done():
			break feedLoop
		case jobCh <- job:
		}
	}
	close(jobCh)
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("runner cancelled: %w", err)
	}

	var errs []error
	out := make([]model.Observation, 0, len(jobs))
	for i := range jobs {
		if jobErrs[i] != nil {
			errs = append(errs, jobErrs[i])
			continue
		}
		if hasResult[i] {
			out = append(out, results[i])
		}
	}

	sortObservations(out)

	if len(errs) > 0 {
		return out, errors.Join(errs...)
	}
	return out, nil
}

func (r *Runner) executeJob(ctx context.Context, job probeJob, probeFn ProbeFunc) (model.Observation, error) {
	key := cacheKey{
		targetKey: job.target.CanonicalKey(),
		mode:      job.mode,
	}

	r.mu.Lock()
	if r.cacheTTL > 0 {
		if entry, ok := r.cache[key]; ok && r.now().Sub(entry.cachedAt) < r.cacheTTL {
			obs := cloneObservation(entry.obs)
			r.mu.Unlock()
			return obs, nil
		}
	}

	if flight, ok := r.inFlight[key]; ok {
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return model.Observation{}, fmt.Errorf("wait for in-flight probe: %w", ctx.Err())
		case <-flight.done:
			if flight.err != nil {
				return model.Observation{}, fmt.Errorf("probe %s (%s): %w", job.target.DisplayName(), job.mode, flight.err)
			}
			return cloneObservation(flight.obs), nil
		}
	}

	flight := &inFlightCall{done: make(chan struct{})}
	r.inFlight[key] = flight
	r.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, r.probeTimeout)
	obs, err := probeFn(probeCtx, cloneTarget(job.target), job.mode)
	cancel()

	r.mu.Lock()
	flight.obs = cloneObservation(obs)
	flight.err = err
	if err == nil && r.cacheTTL > 0 && ctx.Err() == nil {
		r.cache[key] = cacheEntry{
			obs:      cloneObservation(obs),
			cachedAt: r.now(),
		}
	}
	delete(r.inFlight, key)
	close(flight.done)
	r.mu.Unlock()

	if err != nil {
		return model.Observation{}, fmt.Errorf("probe %s (%s): %w", job.target.DisplayName(), job.mode, err)
	}
	return cloneObservation(obs), nil
}

func filterTargetsByNamespaces(targets []model.Target, namespaces []string) []model.Target {
	allowed := make(map[string]struct{}, len(namespaces))
	for _, ns := range namespaces {
		trimmed := strings.TrimSpace(ns)
		if trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	out := make([]model.Target, 0, len(targets))
	for _, t := range targets {
		if len(allowed) > 0 {
			if _, ok := allowed[t.Namespace]; !ok {
				continue
			}
		}
		out = append(out, cloneTarget(t))
	}
	return out
}

func cloneTarget(t model.Target) model.Target {
	if t.Labels != nil {
		t.Labels = maps.Clone(t.Labels)
	}
	return t
}

func cloneObservation(obs model.Observation) model.Observation {
	obs.Target = cloneTarget(obs.Target)
	if obs.NegotiatedGroup != nil {
		ng := *obs.NegotiatedGroup
		obs.NegotiatedGroup = &ng
	}
	if obs.Flags != nil {
		obs.Flags = slices.Clone(obs.Flags)
	}
	return obs
}

func sortObservations(observations []model.Observation) {
	slices.SortFunc(observations, func(a, b model.Observation) int {
		if c := strings.Compare(a.Target.CanonicalKey(), b.Target.CanonicalKey()); c != 0 {
			return c
		}
		return cmp.Compare(model.ModeOrder(a.ProbeMode), model.ModeOrder(b.ProbeMode))
	})
}
