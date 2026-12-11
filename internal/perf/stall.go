package perf

import (
	"fmt"
	"time"
)

type stallCounter struct {
	total uint64
	valid bool
}

func (c stallCounter) delta(before stallCounter) (uint64, bool) {
	if !c.valid || !before.valid || c.total < before.total {
		return 0, false
	}
	return c.total - before.total, true
}

type pressureTotals struct{ some, full stallCounter }
type pressureCounters struct{ cpu, io, memory pressureTotals }

// StallSample holds interval percentages. Each source can be unavailable
// independently, while a measured zero is retained.
type StallSample struct {
	IOSome     *float64 `json:"io_some,omitempty"`
	IOFull     *float64 `json:"io_full,omitempty"`
	MemorySome *float64 `json:"memory_some,omitempty"`
	MemoryFull *float64 `json:"memory_full,omitempty"`
	CPUSome    *float64 `json:"cpu_some,omitempty"`
	CPUFull    *float64 `json:"cpu_full,omitempty"`
	IOWait     *float64 `json:"iowait,omitempty"`
	Steal      *float64 `json:"steal,omitempty"`
}

func sampleStalls(before, now counters, interval time.Duration, sameTopology bool) *StallSample {
	if interval <= 0 {
		return nil
	}
	micros := interval.Seconds() * 1e6
	s := StallSample{
		IOSome:     pressurePercent(before.pressure.io.some, now.pressure.io.some, micros),
		IOFull:     pressurePercent(before.pressure.io.full, now.pressure.io.full, micros),
		MemorySome: pressurePercent(before.pressure.memory.some, now.pressure.memory.some, micros),
		MemoryFull: pressurePercent(before.pressure.memory.full, now.pressure.memory.full, micros),
		CPUSome:    pressurePercent(before.pressure.cpu.some, now.pressure.cpu.some, micros),
		CPUFull:    pressurePercent(before.pressure.cpu.full, now.pressure.cpu.full, micros),
	}
	if sameTopology {
		s.IOWait = cpuStallPercent(before.cpu, now.cpu, func(c cpuTime) stallCounter { return c.iowait })
		s.Steal = cpuStallPercent(before.cpu, now.cpu, func(c cpuTime) stallCounter { return c.steal })
	}
	if s == (StallSample{}) {
		return nil
	}
	return &s
}

func pressurePercent(before, now stallCounter, micros float64) *float64 {
	delta, ok := now.delta(before)
	if !ok {
		return nil
	}
	// The kernel reads and the userspace clock are not sampled atomically.
	n := min(100, 100*float64(delta)/micros)
	return &n
}

func cpuStallPercent(before, now []cpuTime, counter func(cpuTime) stallCounter) *float64 {
	var ticks, total float64
	for i, cpu := range now {
		prev := before[i]
		delta, ok := counter(cpu).delta(counter(prev))
		if !ok || cpu.total < prev.total || delta > cpu.total-prev.total {
			return nil
		}
		ticks += float64(delta)
		total += float64(cpu.total - prev.total)
	}
	if total == 0 {
		return nil
	}
	n := 100 * (ticks / total)
	return &n
}

func (s StallSample) valid() bool {
	for _, n := range []*float64{s.IOSome, s.IOFull, s.MemorySome, s.MemoryFull, s.CPUSome, s.CPUFull, s.IOWait, s.Steal} {
		if n != nil && !percent(*n) {
			return false
		}
	}
	return s != (StallSample{})
}

// StallReport keeps independently weighted averages and sampled peaks.
type StallReport struct {
	IOSome     *StallShare `json:"io_some,omitempty"`
	IOFull     *StallShare `json:"io_full,omitempty"`
	MemorySome *StallShare `json:"memory_some,omitempty"`
	MemoryFull *StallShare `json:"memory_full,omitempty"`
	CPUSome    *StallShare `json:"cpu_some,omitempty"`
	CPUFull    *StallShare `json:"cpu_full,omitempty"`
	IOWait     *StallShare `json:"iowait,omitempty"`
	Steal      *StallShare `json:"steal,omitempty"`
}

// StallShare pairs a duration-weighted percentage with its sampled maximum.
type StallShare struct {
	Average float64   `json:"average"`
	Peak    float64   `json:"peak"`
	PeakAt  time.Time `json:"peak_at"`

	seconds float64
}

func (r *StallReport) add(s StallSample, at time.Time, seconds float64) {
	addStallShare(&r.IOSome, s.IOSome, at, seconds)
	addStallShare(&r.IOFull, s.IOFull, at, seconds)
	addStallShare(&r.MemorySome, s.MemorySome, at, seconds)
	addStallShare(&r.MemoryFull, s.MemoryFull, at, seconds)
	addStallShare(&r.CPUSome, s.CPUSome, at, seconds)
	addStallShare(&r.CPUFull, s.CPUFull, at, seconds)
	addStallShare(&r.IOWait, s.IOWait, at, seconds)
	addStallShare(&r.Steal, s.Steal, at, seconds)
}

func addStallShare(share **StallShare, value *float64, at time.Time, seconds float64) {
	if value == nil {
		return
	}
	if *share == nil {
		*share = &StallShare{Average: *value, Peak: *value, PeakAt: at, seconds: seconds}
		return
	}
	s := *share
	if *value > s.Peak {
		s.Peak, s.PeakAt = *value, at
	}
	s.seconds += seconds
	s.Average = min(s.Peak, s.Average+(*value-s.Average)*(seconds/s.seconds))
}

func (s StallReport) valid(report Report) bool {
	for _, share := range []*StallShare{s.IOSome, s.IOFull, s.MemorySome, s.MemoryFull, s.CPUSome, s.CPUFull, s.IOWait, s.Steal} {
		if share != nil && (!percent(share.Average) || !percent(share.Peak) || share.Peak < share.Average || !report.contains(share.PeakAt)) {
			return false
		}
	}
	return s != (StallReport{})
}

func formatStallShare(s *StallShare) string {
	if s == nil {
		return "unavailable"
	}
	return fmt.Sprintf("avg=%.1f%% peak=%.1f%% at %s", s.Average, s.Peak, s.PeakAt.UTC().Format(time.RFC3339Nano))
}
