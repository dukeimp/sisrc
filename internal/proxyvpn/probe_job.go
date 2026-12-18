package proxyvpn

import (
	"context"
	"sync"
	"time"
)

// StartProbe launches an independent batch over every node. It never swaps the
// active upstream or the global proxy.
func (r *Rotator) StartProbe(parent context.Context, timeoutSec, concurrency int) (ProbeStatus, bool, error) {
	return r.startProbe(parent, timeoutSec, concurrency, nil, 0)
}

// StartProbeScope probes a subset (only, when non-empty) or at most limit nodes,
// preferring nodes without any probe result. It backs the per-subscription probe
// button and the bounded probe after an automatic subscription refresh.
func (r *Rotator) StartProbeScope(parent context.Context, timeoutSec, concurrency int, only []string, limit int) (ProbeStatus, bool, error) {
	return r.startProbe(parent, timeoutSec, concurrency, only, limit)
}

func (r *Rotator) startProbe(parent context.Context, timeoutSec, concurrency int, only []string, limit int) (ProbeStatus, bool, error) {
	if parent == nil {
		parent = context.Background()
	}
	if timeoutSec <= 0 {
		timeoutSec = 5
	}
	if timeoutSec > 30 {
		timeoutSec = 30
	}
	if concurrency <= 0 {
		concurrency = 32
	}
	if concurrency > 256 {
		concurrency = 256
	}
	state, err := r.store.Snapshot()
	if err != nil {
		return ProbeStatus{}, false, err
	}
	nodes := selectProbeNodes(state, only, limit)
	r.probeMu.Lock()
	if r.probeRunning {
		status := state.Probe
		if live := r.probeLiveSnapshot(); live != nil {
			status = *live
		}
		r.probeMu.Unlock()
		return status, false, nil
	}
	if len(nodes) == 0 {
		r.probeMu.Unlock()
		return ProbeStatus{Running: false, Total: 0, Results: []NodeProbeResult{}, CheckedAt: r.now().Unix()}, false, nil
	}
	if concurrency > len(nodes) {
		concurrency = len(nodes)
	}
	ctx, cancel := context.WithCancel(parent)
	status := ProbeStatus{
		Running: true, Total: len(nodes), Results: []NodeProbeResult{},
		StartedAt: r.now().Unix(), Concurrency: concurrency,
	}
	r.probeRunning = true
	r.probeCancel = cancel
	r.probeMu.Unlock()
	r.setProbeLive(status)
	if err := r.store.SaveProbeStatus(status); err != nil {
		r.probeMu.Lock()
		r.probeRunning = false
		r.probeCancel = nil
		r.probeMu.Unlock()
		cancel()
		return ProbeStatus{}, false, err
	}
	go r.runProbe(ctx, cancel, nodes, state.Rotation.ProbeURL, timeoutSec, concurrency)
	return status, true, nil
}

func selectProbeNodes(state State, only []string, limit int) []Node {
	var filter map[string]bool
	if len(only) > 0 {
		filter = make(map[string]bool, len(only))
		for _, id := range only {
			filter[id] = true
		}
	}
	untested := make([]Node, 0, len(state.Nodes))
	tested := make([]Node, 0, len(state.Nodes))
	for _, node := range state.Nodes {
		if filter != nil && !filter[node.ID] {
			continue
		}
		if _, ok := state.Probes[node.ID]; ok {
			tested = append(tested, node)
		} else {
			untested = append(untested, node)
		}
	}
	nodes := append(untested, tested...)
	if limit > 0 && len(nodes) > limit {
		nodes = nodes[:limit]
	}
	return nodes
}

func (r *Rotator) setProbeLive(status ProbeStatus) {
	r.probeLiveMu.Lock()
	copyStatus := status
	copyStatus.Results = append([]NodeProbeResult(nil), status.Results...)
	r.probeLive = &copyStatus
	r.probePending = nil
	r.probeLastFlush = r.now()
	r.probeLiveMu.Unlock()
}

func (r *Rotator) probeLiveSnapshot() *ProbeStatus {
	r.probeLiveMu.Lock()
	defer r.probeLiveMu.Unlock()
	if r.probeLive == nil {
		return nil
	}
	copyStatus := cloneProbeStatus(*r.probeLive)
	return &copyStatus
}

func (r *Rotator) runProbe(ctx context.Context, cancel context.CancelFunc, nodes []Node, probeURL string, timeoutSec, concurrency int) {
	defer cancel()
	jobs := make(chan Node)
	var workers sync.WaitGroup
	if concurrency < 1 {
		concurrency = 1
	}
	workers.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer workers.Done()
			for node := range jobs {
				probeCtx, probeCancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
				result := r.probeFn(probeCtx, node, probeURL)
				probeCancel()
				if ctx.Err() != nil && !result.OK {
					continue
				}
				r.recordProbeProgress(result)
			}
		}()
	}
enqueue:
	for _, node := range nodes {
		select {
		case <-ctx.Done():
			break enqueue
		case jobs <- node:
		}
	}
	close(jobs)
	workers.Wait()
	canceled := ctx.Err() != nil
	// Publish the final status and the remaining results atomically with respect
	// to Status(): keep probeLiveMu held across the store write so a polling
	// caller that sees Running=false also sees the flushed results.
	r.probeLiveMu.Lock()
	if r.probeLive != nil {
		r.probeLive.Running = false
		r.probeLive.CheckedAt = r.now().Unix()
		r.probeLive.Canceled = canceled
	}
	pending := append([]NodeProbeResult(nil), r.probePending...)
	r.probePending = nil
	var final *ProbeStatus
	if r.probeLive != nil {
		copyStatus := cloneProbeStatus(*r.probeLive)
		final = &copyStatus
	}
	r.probeFlushMu.Lock()
	_ = r.store.SaveProbeBatch(pending, final)
	r.probeFlushMu.Unlock()
	r.probeLiveMu.Unlock()
	r.probeMu.Lock()
	r.probeRunning = false
	r.probeCancel = nil
	r.probeMu.Unlock()
}

func (r *Rotator) recordProbeProgress(result NodeProbeResult) {
	r.probeLiveMu.Lock()
	live := r.probeLive
	if live == nil {
		r.probeLiveMu.Unlock()
		return
	}
	live.Results = append(live.Results, result)
	live.Done++
	if result.OK {
		live.OK++
	} else {
		live.Bad++
	}
	r.probePending = append(r.probePending, result)
	var batch []NodeProbeResult
	var snapshot *ProbeStatus
	if len(r.probePending) >= 16 || r.now().Sub(r.probeLastFlush) >= 400*time.Millisecond {
		batch = append([]NodeProbeResult(nil), r.probePending...)
		r.probePending = nil
		r.probeLastFlush = r.now()
		copyStatus := cloneProbeStatus(*live)
		snapshot = &copyStatus
	}
	r.probeLiveMu.Unlock()
	if len(batch) > 0 || snapshot != nil {
		r.flushProbeBatch(batch, snapshot)
	}
}

func (r *Rotator) flushProbeBatch(results []NodeProbeResult, status *ProbeStatus) {
	if len(results) == 0 && status == nil {
		return
	}
	r.probeFlushMu.Lock()
	_ = r.store.SaveProbeBatch(results, status)
	r.probeFlushMu.Unlock()
}

func cloneProbeStatus(status ProbeStatus) ProbeStatus {
	status.Results = append([]NodeProbeResult(nil), status.Results...)
	return status
}

func (r *Rotator) CancelProbe() bool {
	r.probeMu.Lock()
	cancel := r.probeCancel
	running := r.probeRunning
	r.probeMu.Unlock()
	if running && cancel != nil {
		cancel()
	}
	return running
}
