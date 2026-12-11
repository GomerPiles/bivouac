package perf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDurationWeightedJobSummaryAndMemoryPeaks(t *testing.T) {
	start := time.Now().UTC()
	r := Report{}
	s := Sample{At: start, TotalBytes: 1000, AvailableBytes: 600, LogicalCPUs: 2}
	r.add(s)
	s.At = start.Add(2 * time.Second)
	s.AvailableBytes = 200
	s.CPUValid = true
	s.CPUPercent = 20
	s.CorePercent = []float64{10, 30}
	r.add(s)
	s.At = start.Add(10 * time.Second)
	s.AvailableBytes = 500
	s.CPUPercent = 80
	s.CorePercent = []float64{70, 90}
	r.add(s)
	if r.CPUAverage != 68 || r.CPUSeconds != 10 || r.CPUPeak != 80 || r.CoreAverage[0] != 58 || r.CorePeak[1] != 90 || r.PeakUsedBytes != 800 || r.MinimumAvailableBytes != 200 || !r.valid() {
		t.Fatal(r)
	}
	s.At = start.Add(11 * time.Second)
	s.CPUValid = false
	s.LogicalCPUs = 1
	s.CorePercent = nil
	r.add(s)
	if r.CPUSeconds != 0 || len(r.CoreAverage) != 0 || !r.valid() {
		t.Fatal("topology change retained mismatched core averages", r)
	}
}

func TestStallReportWeightsOnlyAvailableIntervals(t *testing.T) {
	start := time.Now().UTC()
	r := Report{}
	s := Sample{At: start, TotalBytes: 1000, AvailableBytes: 600, LogicalCPUs: 2}
	r.add(s)
	for _, interval := range []struct {
		duration time.Duration
		stalls   *StallSample
	}{
		{2 * time.Second, &StallSample{IOSome: new(20.0), IOFull: new(0.0), Steal: new(0.0)}},
		{5 * time.Second, &StallSample{IOFull: new(14.0), Steal: new(0.0)}},
		{8 * time.Second, &StallSample{IOSome: new(80.0), IOFull: new(0.0)}},
		{time.Second, nil},
	} {
		s.At = s.At.Add(interval.duration)
		s.interval, s.Stalls = interval.duration, interval.stalls
		r.add(s)
	}
	if !r.valid() || r.Latest.Stalls != nil || r.Stalls == nil || r.Stalls.CPUFull != nil {
		t.Fatalf("unexpected stall report: %+v", r)
	}
	if got := r.Stalls.IOSome; got == nil || got.Average != 68 || got.Peak != 80 || !got.PeakAt.Equal(start.Add(15*time.Second)) {
		t.Fatalf("incorrect I/O some average or peak: %+v", got)
	}
	if got := r.Stalls.IOFull; got == nil || round(got.Average) != 4.7 || got.Peak != 14 || !got.PeakAt.Equal(start.Add(7*time.Second)) {
		t.Fatalf("incorrect I/O full average or peak: %+v", got)
	}
	if got := r.Stalls.Steal; got == nil || got.Average != 0 || got.Peak != 0 || !got.PeakAt.Equal(start.Add(2*time.Second)) {
		t.Fatalf("zero steal was lost: %+v", got)
	}
}

func TestRecorderTracksActualActiveWakesWithInjectedClock(t *testing.T) {
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	var reads uint64
	sampler := &Sampler{read: func() (counters, error) {
		reads++
		if reads == 1 {
			return counters{}, errors.New("sampling unavailable")
		}
		return counters{cpu: []cpuTime{{busy: reads, total: reads * 10}}, total: 100, available: 50}, nil
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	clockReads, ticks := make(chan time.Time), make(chan time.Time)
	clock := func() time.Time {
		select {
		case at := <-clockReads:
			return at
		case <-ctx.Done():
			return time.Now()
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		recordJob(ctx, root, sampler, ticks, clock)
	}()
	defer func() { cancel(); <-done }()
	start := time.Now()
	deliver := func(ch chan<- time.Time, offset time.Duration) {
		t.Helper()
		select {
		case ch <- start.Add(offset):
		case <-ctx.Done():
			t.Fatal("recorder did not reach expected wake or sample")
		}
	}
	deliver(clockReads, -4*time.Second)
	deliver(ticks, -3*time.Second)
	if err := root.WriteFile("job.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	deliver(clockReads, 0) // The first sample fails, but the wake is observed.
	deliver(ticks, time.Second)
	deliver(clockReads, time.Second)
	deliver(ticks, 2*time.Second)
	deliver(clockReads, 3*time.Second)
	deliver(ticks, 4*time.Second)
	deliver(clockReads, 6500*time.Millisecond)
	deliver(clockReads, 6600*time.Millisecond)
	deliver(ticks, 7*time.Second)
	if err := root.WriteFile("performance.done", []byte("complete\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deliver(clockReads, 7500*time.Millisecond)
	deliver(clockReads, 7600*time.Millisecond)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("recorder did not flush the final sample")
	}
	r, err := ReadReport(directory)
	if err != nil || !r.Complete || r.Samples != 2 || !r.StartedAt.Equal(start) || r.Stalls != nil {
		t.Fatalf("unexpected report: %+v, %v", r, err)
	}
	if g := r.LoopGap; g == nil || g.MaxSeconds != 3.5 || !g.MaxAt.Equal(start.Add(6500*time.Millisecond)) || g.AtLeastTwoSeconds != 2 {
		t.Fatalf("incorrect gap summary: %+v", g)
	}
}

func stallReportFixture() Report {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	end := start.Add(5 * time.Second)
	return Report{
		StartedAt: start, Complete: true, Samples: 2,
		Latest:  Sample{At: end, TotalBytes: 1000, AvailableBytes: 500, LogicalCPUs: 1, Stalls: &StallSample{IOSome: new(50.0), Steal: new(0.0)}},
		Stalls:  &StallReport{IOSome: &StallShare{Average: 50, Peak: 50, PeakAt: end}, Steal: &StallShare{PeakAt: end}},
		LoopGap: &LoopGapReport{MaxSeconds: 2.5, MaxAt: end, AtLeastTwoSeconds: 1},
	}
}

func TestDecodeReportRejectsInvalidStallTelemetry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Report)
	}{
		{"invalid latest share", func(r *Report) { *r.Latest.Stalls.IOSome = 101 }},
		{"negative average", func(r *Report) { r.Stalls.IOSome.Average = -1 }},
		{"peak above 100", func(r *Report) { r.Stalls.IOSome.Peak = 101 }},
		{"peak below average", func(r *Report) { r.Stalls.IOSome.Peak = 49 }},
		{"peak before start", func(r *Report) { r.Stalls.IOSome.PeakAt = r.StartedAt.Add(-time.Second) }},
		{"peak after latest", func(r *Report) { r.Stalls.IOSome.PeakAt = r.Latest.At.Add(time.Second) }},
		{"negative gap", func(r *Report) { r.LoopGap.MaxSeconds = -1 }},
		{"implausible gap", func(r *Report) { r.LoopGap.MaxSeconds = maxObservationSeconds + 1 }},
		{"gap outside report", func(r *Report) { r.LoopGap.MaxAt = r.Latest.At.Add(time.Second) }},
		{"negative gap count", func(r *Report) { r.LoopGap.AtLeastTwoSeconds = -1 }},
		{"implausible gap count", func(r *Report) { r.LoopGap.AtLeastTwoSeconds = 7 }},
		{"long gap missing from count", func(r *Report) { r.LoopGap.AtLeastTwoSeconds = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := stallReportFixture()
			if !r.valid() {
				t.Fatal("invalid base fixture")
			}
			tc.mutate(&r)
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeReport(bytes.NewReader(data)); err == nil {
				t.Fatal("unsafe stall telemetry accepted")
			}
		})
	}
}

func TestPrintEndStallSummaryPreservesMeasuredZeroAndMissingFields(t *testing.T) {
	directory := t.TempDir()
	r := stallReportFixture()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"io_full"`)) || !bytes.Contains(data, []byte(`"steal":0`)) {
		t.Fatal("JSON did not distinguish measured zero from missing data")
	}
	if err := os.WriteFile(filepath.Join(directory, FileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	PrintEnd(t.Context(), &out, directory)
	want := "[bivouac performance] stalls: max loop gap=2.500s at 2026-01-01T12:00:05Z; gaps >=2s=1; " +
		"io pressure some avg=50.0% peak=50.0% at 2026-01-01T12:00:05Z, full unavailable; " +
		"memory pressure some unavailable, full unavailable; cpu pressure some unavailable, full unavailable; " +
		"iowait unavailable; steal avg=0.0% peak=0.0% at 2026-01-01T12:00:05Z\n"
	if strings.Count(out.String(), "\n") != 2 || !strings.HasSuffix(out.String(), want) {
		t.Fatal(out.String())
	}
}

func TestReadReportRejectsMalformedOversizedOrUnboundedGuestData(t *testing.T) {
	directory := t.TempDir()
	for _, content := range []string{"not-json", strings.Repeat("x", 64<<10+1), `{"latest":{"total_bytes":10,"available_bytes":11}}`} {
		if err := os.WriteFile(filepath.Join(directory, FileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadReport(directory); err == nil {
			t.Fatal("unsafe guest telemetry accepted")
		}
	}
	var output bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	PrintEnd(ctx, &output, directory)
	if strings.Contains(output.String(), "not-json") || !strings.Contains(output.String(), "sampling unavailable") {
		t.Fatal(output.String())
	}
}

func TestRecorderOwnsLifetimeWaitsForJobAndFlushesCompletion(t *testing.T) {
	if _, err := NewSampler(t.TempDir()).Sample(); err != nil {
		t.Skip("native sampling unavailable")
	}
	directory := t.TempDir()
	stop := StartRecorder(context.Background(), directory, directory)
	defer stop()
	if _, err := os.Stat(filepath.Join(directory, FileName)); !os.IsNotExist(err) {
		t.Fatal("idle runner sampled as job")
	}
	if err := os.WriteFile(filepath.Join(directory, "job.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := ReadReport(directory); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recorder never saw job start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var output bytes.Buffer
	PrintEnd(context.Background(), &output, directory)
	report, err := ReadReport(directory)
	if err != nil || !report.Complete || !strings.Contains(output.String(), "final_sample=true") {
		t.Fatal(report, err, output.String())
	}
	stop()
	before, err := os.ReadFile(filepath.Join(directory, FileName))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	after, err := os.ReadFile(filepath.Join(directory, FileName))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("stopped recorder wrote again", err)
	}
}

func TestCompletionOutputAdmitsOnlyNumericReportFields(t *testing.T) {
	directory := t.TempDir()
	r := Report{Complete: true}
	r.add(Sample{At: time.Now().UTC(), TotalBytes: 8 << 30, AvailableBytes: 3 << 30, LogicalCPUs: 2, Commit: &CommitSpace{UsedBytes: 6 << 30, LimitBytes: 10 << 30, PeakSinceBootBytes: 7 << 30}})
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data[:len(data)-1], []byte(`,"unexpected":"synthetic-private-data"}`)...)
	if err := os.WriteFile(filepath.Join(directory, FileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	PrintEnd(context.Background(), &out, directory)
	if strings.Contains(out.String(), "synthetic-private") || strings.Contains(out.String(), "CPU average=0.0%") || !strings.Contains(out.String(), "CPU unavailable (no interval)") || !strings.Contains(out.String(), "commit sampled job peak=6.00 GiB") {
		t.Fatal(out.String())
	}
	if bytes.Contains(data, []byte(`"stalls"`)) || bytes.Contains(data, []byte(`"loop_gap"`)) ||
		!strings.Contains(out.String(), "stalls: max loop gap=unavailable; gaps >=2s=unavailable") ||
		!strings.Contains(out.String(), "iowait unavailable; steal unavailable") {
		t.Fatal(out.String())
	}
}
