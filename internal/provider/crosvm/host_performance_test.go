package crosvm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/perf"
	"github.com/GomerPiles/bivouac/internal/provider"
)

func TestHostThreadClassification(t *testing.T) {
	for name, class := range map[string]threadClass{
		"crosvm_vcpu0": threadVCPU, "crosvm_vcpu23": threadVCPU,
		"virtio_blk": threadBlock, "blockingPool0": threadBlock,
		"vu-gpu": threadGPU, "gpu_display_wndproc": threadGPU,
		"": threadOther, "main": threadOther, "synthetic-guest-renderer": threadOther,
		"prefix_gpu_display": threadOther,
	} {
		if got := classifyThread(name); got != class {
			t.Errorf("classifyThread(%q) = %d, want %d", name, got, class)
		}
	}
}

func TestHostThreadIntervals(t *testing.T) {
	start := time.Unix(1_700_000_000, 0).UTC()
	rec := hostRecorder{}
	sample := func(elapsed time.Duration, threads map[threadKey]threadCPU) {
		rec.sample(hostWake{wake: start.Add(elapsed), started: start}, hostCounters{threads: threads})
	}
	a := threadKey{id: 1, created: 1}
	b := threadKey{id: 2, created: 1}
	c := threadKey{id: 3, created: 1}
	reused := threadKey{id: 3, created: 2}
	d := threadKey{id: 4, created: 1}
	sample(0, map[threadKey]threadCPU{
		a: {threadBlock, cpuTicks{kernel: 5e6, user: 5e6}},
		b: {threadBlock, cpuTicks{user: 10e6}},
		c: {threadVCPU, cpuTicks{user: 20e6}},
	})
	if rec.report.Threads != nil {
		t.Fatal("baseline yielded a CPU interval")
	}
	sample(5*time.Second, map[threadKey]threadCPU{
		a:      {threadBlock, cpuTicks{kernel: 35e6, user: 25e6}},
		b:      {threadBlock, cpuTicks{user: 35e6}},
		reused: {threadVCPU, cpuTicks{user: 100e6}},
		d:      {classifyThread("synthetic-guest-renderer"), cpuTicks{user: 100e6}},
	})
	tr := rec.report.Threads
	if tr.Block.CPUPercent.Peak != 150 || tr.Block.BusiestPercent.Peak != 100 || tr.VCPU != nil || tr.Other != nil {
		t.Fatalf("first delta used a new thread or got CPU shares wrong: %+v", tr.Block)
	}
	sample(15*time.Second, map[threadKey]threadCPU{
		b:      {threadBlock, cpuTicks{user: 60e6}},
		reused: {threadVCPU, cpuTicks{user: 140e6}},
		d:      {threadOther, cpuTicks{user: 110e6}},
	})
	if tr.Block.CPUPercent.Average != 150+(25-150)*(2.0/3) ||
		tr.Block.CPUPercent.PeakAt != start.Add(5*time.Second) || tr.VCPU.CPUPercent.Peak != 40 ||
		tr.Other.CPUPercent.Peak != 10 {
		t.Fatal("weighted CPU, the departed thread or the new baseline is incorrect")
	}
	sample(20*time.Second, map[threadKey]threadCPU{
		b:      {threadBlock, cpuTicks{user: 61e6}},
		reused: {threadVCPU, cpuTicks{kernel: 1e6, user: 10e6}},
	})
	if tr.VCPU.CPUPercent.LatestAt != start.Add(15*time.Second) || tr.Block.CPUPercent.LatestAt != start.Add(20*time.Second) {
		t.Fatal("thread regression affected unrelated threads")
	}
	sample(25*time.Second, map[threadKey]threadCPU{
		reused: {threadVCPU, cpuTicks{kernel: 1e6, user: 35e6}},
	})
	if tr.VCPU.CPUPercent.Peak != 50 || tr.VCPU.CPUPercent.LatestAt != start.Add(25*time.Second) {
		t.Fatal("thread regression did not establish a new baseline")
	}
	data, err := json.Marshal(rec.report)
	if err != nil || bytes.Contains(data, []byte("synthetic-guest-renderer")) {
		t.Fatal("thread description reached the report")
	}
}

func TestHostJobAndVolumeIntervals(t *testing.T) {
	start := time.Unix(1_700_000_000, 0).UTC()
	rec := hostRecorder{}
	sample := func(elapsed time.Duration, job *jobCounters, volume *volumeCounters) {
		rec.sample(hostWake{wake: start.Add(elapsed), started: start}, hostCounters{job: job, volume: volume})
	}
	sample(0, &jobCounters{}, &volumeCounters{})
	if rec.report.Job != nil || rec.report.Volume != nil {
		t.Fatal("baseline yielded a job or volume interval")
	}
	job := jobCounters{cpu: cpuTicks{kernel: 5e7, user: 5e7}, readOps: 20, writeOps: 50, readBytes: 100, writeBytes: 200}
	vol := volumeCounters{readBytes: 10e6, writeBytes: 25e6, readTime: 60000, writeTime: 140000, readCount: 2, writeCount: 2, queueDepth: 6}
	sample(5*time.Second, &job, &vol)
	j, v := rec.report.Job, rec.report.Volume
	if *j.CPUSeconds != 10 || j.CPUPercent.Peak != 200 || j.ReadOpsPerSec.Peak != 4 || j.WriteOpsPerSec.Peak != 10 ||
		j.ReadBPerSec.Peak != 20 || j.WriteBPerSec.Peak != 40 {
		t.Fatalf("unexpected job accounting: %+v", j)
	}
	if v.ReadLatencyMS.Peak != 3 || v.WriteLatencyMS.Peak != 7 || v.ReadMBPerSec.Peak != 2 ||
		v.WriteMBPerSec.Peak != 5 || v.QueueDepth.Peak != 6 {
		t.Fatalf("unexpected disk counter deltas: %+v", v)
	}
	sample(10*time.Second, &job, nil)
	if v.QueueDepth.LatestAt != start.Add(5*time.Second) || j.CPUPercent.LatestAt != start.Add(10*time.Second) {
		t.Fatal("missing volume observation affected history or job accounting")
	}
	sample(15*time.Second, &job, &vol)
	if v.QueueDepth.LatestAt != start.Add(5*time.Second) {
		t.Fatal("volume recovery failed to establish a new baseline")
	}
	sample(20*time.Second, &jobCounters{}, &volumeCounters{})
	if v.QueueDepth.LatestAt != start.Add(5*time.Second) || j.CPUPercent.LatestAt != start.Add(15*time.Second) {
		t.Fatal("counter regression yielded an interval")
	}
	sample(25*time.Second, &job, &volumeCounters{queueDepth: 2})
	if v.ReadMBPerSec.Average != 1 || v.WriteMBPerSec.Average != 2.5 || v.QueueDepth.Average != 4 ||
		v.ReadLatencyMS.LatestAt != start.Add(5*time.Second) || v.WriteLatencyMS.LatestAt != start.Add(5*time.Second) {
		t.Fatal("idle volume throughput should be zero and idle latency unavailable")
	}
}

func TestHostTickGapAndAggregation(t *testing.T) {
	anchor := time.Now()
	var elapsed time.Duration
	clock := func() time.Time { return anchor.Add(elapsed) }
	var gaps perf.LoopGaps
	for _, e := range []time.Duration{0, time.Second, 3 * time.Second, 7100 * time.Millisecond, 8 * time.Second} {
		elapsed = e
		gaps.Observe(clock())
	}
	rec := hostRecorder{}
	rec.sample(hostWake{wake: clock(), started: gaps.StartedAt(), gap: gaps.Summary()}, hostCounters{})
	r := rec.report
	if !r.valid() || r.LoopGap.MaxSeconds != 4.1 || !r.LoopGap.MaxAt.Equal(anchor.Add(7100*time.Millisecond)) ||
		r.LoopGap.AtLeastTwoSeconds != 2 || !r.StartedAt.Equal(anchor) {
		t.Fatalf("unexpected monotonic tick gaps: %+v", r.LoopGap)
	}
}

func fixtureHostReport() hostPerformanceReport {
	start := time.Unix(1_700_000_000, 0).UTC()
	wake := start.Add(5 * time.Second)
	classified := map[threadKey]threadCPU{
		{id: 1}: {threadVCPU, cpuTicks{user: 5e7}}, {id: 2}: {threadBlock, cpuTicks{user: 25e6}},
		{id: 3}: {threadGPU, cpuTicks{user: 15e6}}, {id: 4}: {threadOther, cpuTicks{user: 5e6}},
	}
	before := make(map[threadKey]threadCPU, len(classified))
	for key, thread := range classified {
		before[key] = threadCPU{class: thread.class}
	}
	rec := hostRecorder{}
	rec.sample(hostWake{wake: start, started: start}, hostCounters{threads: before, job: &jobCounters{}, volume: &volumeCounters{}})
	rec.sample(hostWake{wake: wake, started: start, gap: perf.LoopGapReport{MaxSeconds: 2, MaxAt: wake, AtLeastTwoSeconds: 1}}, hostCounters{
		threads: classified, job: &jobCounters{cpu: cpuTicks{user: 10e7}, readOps: 4, writeOps: 5, readBytes: 1000, writeBytes: 2000},
		volume: &volumeCounters{readBytes: 1000, writeBytes: 2000, readTime: 20_000, writeTime: 80_000, readCount: 1, writeCount: 2, queueDepth: 4},
	})
	return rec.report
}

func TestDecodeHostPerformance(t *testing.T) {
	if r, err := decodeHostPerformance(strings.NewReader(`{"started_at":"2023-11-14T22:13:20Z","latest_at":"2023-11-14T22:13:20Z"}`)); err != nil || r.Job != nil {
		t.Fatal("baseline is a valid report with optional metrics omitted", err)
	}
	report := fixtureHostReport()
	data, err := json.Marshal(report)
	if err != nil || len(data) > hostReportLimit {
		t.Fatal("could not encode bounded report", err)
	}
	if _, err := decodeHostPerformance(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"{}", "null", string(data[:len(data)-1]), string(data) + "{}", string(data) + strings.Repeat(" ", hostReportLimit)} {
		if _, err := decodeHostPerformance(strings.NewReader(raw)); err == nil {
			t.Fatal("accepted empty, truncated, trailing or oversized report")
		}
	}
	for name, edit := range map[string]func(*hostPerformanceReport){
		"backward window":   func(r *hostPerformanceReport) { r.LatestAt = r.StartedAt.Add(-time.Second) },
		"observation age":   func(r *hostPerformanceReport) { r.LatestAt = r.StartedAt.Add(hostReportMaxAge + time.Second) },
		"peak below mean":   func(r *hostPerformanceReport) { r.Job.ReadBPerSec.Peak = 0 },
		"peak out of range": func(r *hostPerformanceReport) { r.Threads.Block.BusiestPercent.Peak = 101 },
		"peak outside":      func(r *hostPerformanceReport) { r.Volume.QueueDepth.PeakAt = r.LatestAt.Add(time.Second) },
		"negative rate":     func(r *hostPerformanceReport) { r.Job.WriteBPerSec.Average = -1 },
		"fractional queue":  func(r *hostPerformanceReport) { r.Volume.QueueDepth.Peak = 4.1 },
		"empty group":       func(r *hostPerformanceReport) { r.Threads = &hostThreadsReport{} },
		"long gap count":    func(r *hostPerformanceReport) { r.LoopGap.AtLeastTwoSeconds = 3 },
		"max gap duration":  func(r *hostPerformanceReport) { r.LoopGap.MaxSeconds = 6 },
		"long gap omitted":  func(r *hostPerformanceReport) { r.LoopGap.AtLeastTwoSeconds = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			report := fixtureHostReport()
			edit(&report)
			data, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeHostPerformance(bytes.NewReader(data)); err == nil {
				t.Fatal("accepted invalid report")
			}
		})
	}
	for _, bad := range []string{`"average":1e999,`, `"average":null,`, ""} {
		raw := strings.Replace(string(data), `"average":100,`, bad, 1)
		if _, err := decodeHostPerformance(strings.NewReader(raw)); err == nil {
			t.Fatal("accepted a nonfinite or missing average")
		}
	}
}

type diagnosticsGuest struct {
	Guest
}

func (diagnosticsGuest) CollectDiagnostics(_ context.Context, _ Record, destination string) error {
	return os.WriteFile(filepath.Join(destination, "runner.log"), []byte("test log"), 0o600)
}

func TestCollectDiagnosticsReencodesOptionalHostReport(t *testing.T) {
	data, err := json.Marshal(fixtureHostReport())
	if err != nil {
		t.Fatal(err)
	}
	withUnknown := strings.ReplaceAll(string(data), `"average":`, `"raw_thread_name":"synthetic-guest-renderer","average":`)
	for name, source := range map[string]string{"valid": withUnknown, "malformed": "{", "missing": ""} {
		t.Run(name, func(t *testing.T) {
			o, r := fixture(t)
			if err := os.MkdirAll(r.Directory, 0o700); err != nil {
				t.Fatal(err)
			}
			if source != "" {
				if err := os.WriteFile(filepath.Join(r.Directory, hostPerformanceFile), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			b := &admissionBackend{record: r, status: provider.Status{Exists: true, Owned: true, Running: true, Meta: r.Meta}}
			p, err := New(o, b, diagnosticsGuest{})
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := p.CollectDiagnostics(t.Context(), r.Name, dir); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, "runner.log")); err != nil {
				t.Fatal("guest diagnostics were lost", err)
			}
			copied, err := os.ReadFile(filepath.Join(dir, hostPerformanceFile))
			if name == "valid" {
				if err != nil || !bytes.Equal(bytes.TrimSpace(copied), data) {
					t.Fatal("host report did not round-trip as typed telemetry", err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("missing or invalid report was copied")
			}
		})
	}
}

func TestHostPerformanceInventoryAndDeletionSummary(t *testing.T) {
	b, r := recordedBackend(t, (&fakeProcesses{}).alive)
	if !slices.Contains(instanceFiles(), hostPerformanceFile) || !slices.Contains(instanceFiles(), hostPerformanceFile+".new") {
		t.Fatal("report files are missing from deletion inventory")
	}
	var logs bytes.Buffer
	b.log = slog.New(slog.NewJSONHandler(&logs, nil))
	report := fixtureHostReport()
	if err := writeJSON(r.Directory, hostPerformanceFile, report); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.Directory, hostPerformanceFile+".new"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	owned, foreign, err := b.List(t.Context())
	if err != nil || len(owned) != 1 || owned[0].Name != r.Name || len(foreign) != 0 {
		t.Fatal("report files broke inventory", err)
	}
	if _, status, err := b.Lookup(t.Context(), r.Name); err != nil || !status.Owned {
		t.Fatal("report files broke owned lookup", err)
	}
	if count, err := b.directories(); err != nil || count != 1 {
		t.Fatal("report files changed disk reservation count", err)
	}
	for range 2 {
		if err := b.Delete(t.Context(), r.Name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(r.Directory); !os.IsNotExist(err) {
		t.Fatal("owned directory with report files was not removed", err)
	}
	var line map[string]any
	dec := json.NewDecoder(&logs)
	if err := dec.Decode(&line); err != nil || dec.Decode(new(any)) != io.EOF {
		t.Fatal("expected a single summary line", err)
	}
	if line["msg"] != "crosvm host performance" {
		t.Fatal("summary message missing")
	}
	for _, key := range []string{"time", "level", "msg"} {
		delete(line, key)
	}
	expected := map[string]float64{
		"max_tick_gap_seconds": 2, "tick_gaps_at_least_two_seconds": 1,
		"volume_read_latency_peak_ms": 2, "volume_write_latency_peak_ms": 4, "volume_queue_depth_peak": 4,
		"job_read_ops_peak_per_second": 0.8, "job_write_ops_peak_per_second": 1, "job_read_bytes_peak_per_second": 200, "job_write_bytes_peak_per_second": 400,
	}
	for class, peak := range map[string]float64{"vcpu": 100, "block": 50, "gpu": 30, "other": 10} {
		expected[class+"_cpu_average_percent"] = peak
		expected[class+"_cpu_peak_percent"] = peak
		expected[class+"_busiest_thread_peak_percent"] = peak
	}
	if len(line) != len(expected) {
		t.Fatalf("unexpected summary fields: %v", line)
	}
	for key, value := range expected {
		if line[key] != value {
			t.Errorf("%s = %v, want %v", key, line[key], value)
		}
	}
}
