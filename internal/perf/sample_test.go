package perf

import (
	"errors"
	"math"
	"reflect"
	"testing"
	"time"
)

func TestCPUIntervalsBaselineResetAndWeighting(t *testing.T) {
	sequence := []counters{
		{cpu: []cpuTime{{busy: 10, total: 100}, {busy: 20, total: 200}}, total: 1000, available: 600},
		{cpu: []cpuTime{{busy: 60, total: 200}, {busy: 40, total: 400}}, total: 1000, available: 200},
		{cpu: []cpuTime{{busy: 1, total: 10}, {busy: 1, total: 10}}, total: 1000, available: 500},
		{cpu: []cpuTime{{busy: 2, total: 20}}, total: 1000, available: 500},
	}
	s := &Sampler{read: func() (counters, error) { c := sequence[0]; sequence = sequence[1:]; return c, nil }}
	first, err := s.Sample()
	if err != nil || first.CPUValid || first.LogicalCPUs != 2 {
		t.Fatal(first, err)
	}
	next, err := s.Sample()
	if err != nil || !next.CPUValid || next.CPUPercent != 23.3 || next.CorePercent[0] != 50 || next.CorePercent[1] != 10 {
		t.Fatal(next, err)
	}
	for range 2 {
		sample, err := s.Sample()
		if err != nil || sample.CPUValid {
			t.Fatal("reset/topology yielded fabricated CPU", sample, err)
		}
	}
}

func TestStallIntervalsUseIndependentBaselines(t *testing.T) {
	cpu := func(id int, total, wait, steal uint64) cpuTime {
		return cpuTime{id: id, total: total, busy: total / 2, iowait: stallCounter{wait, true}, steal: stallCounter{steal, true}}
	}
	var c counters
	sampler := &Sampler{read: func() (counters, error) { return c, nil }}
	now := time.Now()
	for _, row := range []struct {
		name       string
		elapsed    time.Duration
		cpus       []cpuTime
		io         pressureTotals
		memorySome stallCounter
		want       *StallSample
	}{
		{"first sample", 0, []cpuTime{cpu(0, 100, 5, 0), cpu(2, 200, 10, 0)},
			pressureTotals{stallCounter{1_000_000, true}, stallCounter{0, true}}, stallCounter{0, true}, nil},
		{"all CPUs and measured zero", 2 * time.Second, []cpuTime{cpu(0, 200, 15, 0), cpu(2, 500, 80, 0)},
			pressureTotals{stallCounter{1_500_000, true}, stallCounter{250_000, true}}, stallCounter{2_000_001, true},
			&StallSample{IOSome: new(25.0), IOFull: new(12.5), MemorySome: new(100.0), IOWait: new(20.0), Steal: new(0.0)}},
		{"wait and some regress, memory missing", 5 * time.Second, []cpuTime{cpu(0, 300, 1, 5), cpu(2, 600, 85, 5)},
			pressureTotals{stallCounter{1, true}, stallCounter{1_250_000, true}}, stallCounter{},
			&StallSample{IOFull: new(20.0), Steal: new(5.0)}},
		{"same-count CPU topology changes", 5 * time.Second, []cpuTime{cpu(0, 400, 25, 8), cpu(3, 900, 90, 8)},
			pressureTotals{stallCounter{1_000_001, true}, stallCounter{1_250_000, true}}, stallCounter{3_000_001, true},
			&StallSample{IOSome: new(20.0), IOFull: new(0.0)}},
		{"CPU totals reset, memory returns", 5 * time.Second, []cpuTime{cpu(0, 100, 0, 0), cpu(3, 100, 0, 0)},
			pressureTotals{}, stallCounter{3_500_001, true}, &StallSample{MemorySome: new(10.0)}},
		{"CPU baseline recovers", 5 * time.Second, []cpuTime{cpu(0, 180, 5, 0), cpu(3, 120, 0, 0)},
			pressureTotals{}, stallCounter{}, &StallSample{IOWait: new(5.0), Steal: new(0.0)}},
	} {
		now = now.Add(row.elapsed)
		c = counters{cpu: row.cpus, total: 100, available: 75, pressure: pressureCounters{io: row.io, memory: pressureTotals{some: row.memorySome}}}
		s, err := sampler.sample(func() time.Time { return now })
		if err != nil || !s.valid() || !reflect.DeepEqual(s.Stalls, row.want) {
			t.Errorf("%s: got %+v, want %+v, error %v", row.name, s.Stalls, row.want, err)
		}
	}
}

func TestSampleFailureClearsBaselineAndRejectsInvalidCounters(t *testing.T) {
	s := &Sampler{read: func() (counters, error) {
		return counters{cpu: []cpuTime{{busy: 1, total: 10}}, total: 100, available: 10}, nil
	}}
	if _, err := s.Sample(); err != nil {
		t.Fatal(err)
	}
	s.read = func() (counters, error) { return counters{}, errors.New("unavailable") }
	if _, err := s.Sample(); err == nil || len(s.previous.cpu) != 0 {
		t.Fatal("failed sampling kept baseline")
	}
	s.read = func() (counters, error) {
		return counters{cpu: []cpuTime{{busy: 1, total: 10}}, total: 100, available: 200}, nil
	}
	if _, err := s.Sample(); err == nil {
		t.Fatal("impossible memory accepted")
	}
}

func TestTelemetryValidationBounds(t *testing.T) {
	for _, sample := range []Sample{
		{TotalBytes: 100, AvailableBytes: 101, LogicalCPUs: 1},
		{TotalBytes: 100, LogicalCPUs: 257},
		{TotalBytes: 100, LogicalCPUs: 1, CPUPercent: math.NaN()},
		{TotalBytes: 100, LogicalCPUs: 1, CPUValid: true, CorePercent: []float64{101}},
		{TotalBytes: 100, LogicalCPUs: 1, CPUValid: true, CorePercent: []float64{}},
		{TotalBytes: 100, LogicalCPUs: 1, Stalls: &StallSample{IOSome: new(math.NaN())}},
		{TotalBytes: 100, LogicalCPUs: 1, Stalls: &StallSample{Steal: new(math.Inf(1))}},
	} {
		if sample.valid() {
			t.Fatal("invalid telemetry accepted", sample)
		}
	}
}
