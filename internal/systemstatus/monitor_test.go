package systemstatus

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestMonitorDoesNotBlockAndCachesSuccess(t *testing.T) {
	monitor := NewMonitor(t.TempDir())
	monitor.ttl = time.Minute
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	monitor.probe = func(context.Context, string) ProbeResult {
		calls.Add(1)
		close(started)
		<-release
		return ProbeResult{OK: true, IP: "203.0.113.9", Mode: "direct", LatencyMS: 12}
	}
	begin := time.Now()
	first := monitor.EgressSnapshot("")
	if elapsed := time.Since(begin); elapsed > 100*time.Millisecond {
		t.Fatalf("EgressSnapshot blocked for %v", elapsed)
	}
	if !first.Refreshing || first.IP != "" {
		t.Fatalf("first snapshot should be refreshing and non-blocking: %+v", first)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("background probe did not start")
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for {
		current := monitor.EgressSnapshot("")
		if !current.Refreshing {
			if current.IP != "203.0.113.9" || current.Error != "" {
				t.Fatalf("completed snapshot: %+v", current)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background probe did not complete")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = monitor.EgressSnapshot("")
	if calls.Load() != 1 {
		t.Fatalf("fresh cache should avoid another probe, calls=%d", calls.Load())
	}
}

func TestMonitorProxyChangeInvalidatesOldIP(t *testing.T) {
	monitor := NewMonitor(t.TempDir())
	monitor.probe = func(_ context.Context, raw string) ProbeResult {
		return ProbeResult{OK: true, IP: "203.0.113.10", Mode: "proxy"}
	}
	monitor.EgressSnapshot("http://192.0.2.1:8080")
	deadline := time.Now().Add(time.Second)
	for monitor.EgressSnapshot("http://192.0.2.1:8080").Refreshing && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	changed := monitor.EgressSnapshot("http://192.0.2.2:8080")
	if changed.IP != "" || !changed.Refreshing {
		t.Fatalf("old proxy IP leaked into new configuration: %+v", changed)
	}
}

func TestMonitorLateOldProxyProbeCannotBlockOrOverwriteNewProxy(t *testing.T) {
	monitor := NewMonitor(t.TempDir())
	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})
	monitor.probe = func(_ context.Context, raw string) ProbeResult {
		if raw == "http://192.0.2.1:8080" {
			close(oldStarted)
			<-releaseOld
			return ProbeResult{OK: true, IP: "203.0.113.1"}
		}
		return ProbeResult{OK: true, IP: "203.0.113.2"}
	}
	monitor.EgressSnapshot("http://192.0.2.1:8080")
	select {
	case <-oldStarted:
	case <-time.After(time.Second):
		t.Fatal("old probe did not start")
	}
	monitor.EgressSnapshot("http://192.0.2.2:8080")
	close(releaseOld)
	deadline := time.Now().Add(time.Second)
	for {
		current := monitor.EgressSnapshot("http://192.0.2.2:8080")
		if !current.Refreshing {
			if current.IP != "203.0.113.2" {
				t.Fatalf("late old result replaced current proxy: %+v", current)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new proxy remained blocked by old in-flight probe")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestResourcesHasRealHostData(t *testing.T) {
	monitor := NewMonitor(t.TempDir())
	monitor.probe = func(context.Context, string) ProbeResult {
		return ProbeResult{Error: "test offline"}
	}
	status := monitor.Resources("")
	if status.Memory == nil || status.Memory.TotalBytes == 0 {
		t.Fatalf("real memory data unavailable: %+v errors=%v", status.Memory, status.Errors)
	}
	if status.Disk == nil || status.Disk.TotalBytes == 0 || status.Disk.Path == "" {
		t.Fatalf("real disk data unavailable: %+v errors=%v", status.Disk, status.Errors)
	}
	if status.CPU == nil || status.CPU.Percent < 0 || status.CPU.Percent > 100 {
		t.Fatalf("real CPU data unavailable: %+v errors=%v", status.CPU, status.Errors)
	}
	if !status.Egress.Refreshing && status.Egress.Error == "" && status.Egress.IP == "" {
		t.Fatalf("egress should be cached, refreshing, or degraded: %+v", status.Egress)
	}
}
