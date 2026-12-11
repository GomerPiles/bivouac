package crosvm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"os"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/perf"
)

const (
	hostPerformanceFile = "host-performance.json"
	hostReportLimit     = 64 << 10
	hostSamplePeriod    = 5 * time.Second
	hostReportMaxAge    = 365 * 24 * time.Hour
	maxHostThreads      = 4096
	maxHostCPUPercent   = 100 * maxHostThreads
	maxHostOpsPerSecond = 1e12
	maxHostBytesPerSec  = 1e15
	bytesPerMB          = 1e6
)

type threadClass uint8

const (
	threadVCPU threadClass = iota
	threadBlock
	threadGPU
	threadOther
	threadClassCount
)

func classifyThread(name string) threadClass {
	switch {
	case strings.HasPrefix(name, "crosvm_vcpu"):
		return threadVCPU
	case strings.HasPrefix(name, "virtio_blk"), strings.HasPrefix(name, "blockingPool"):
		return threadBlock
	case strings.HasPrefix(name, "vu-gpu"), strings.HasPrefix(name, "gpu_"):
		return threadGPU
	default:
		return threadOther
	}
}

type hostStatistic struct {
	Average  float64   `json:"average"`
	Peak     float64   `json:"peak"`
	PeakAt   time.Time `json:"peak_at"`
	LatestAt time.Time `json:"latest_at"`

	seconds float64
}

func (s *hostStatistic) UnmarshalJSON(data []byte) error {
	var fields struct {
		Average  *float64  `json:"average"`
		Peak     *float64  `json:"peak"`
		PeakAt   time.Time `json:"peak_at"`
		LatestAt time.Time `json:"latest_at"`
	}
	if err := json.Unmarshal(data, &fields); err != nil || fields.Average == nil || fields.Peak == nil {
		return errors.New("invalid host performance statistic")
	}
	*s = hostStatistic{Average: *fields.Average, Peak: *fields.Peak, PeakAt: fields.PeakAt.UTC(), LatestAt: fields.LatestAt.UTC()}
	return nil
}

func addHostStatistic(s **hostStatistic, value float64, at time.Time, seconds float64) {
	if *s == nil {
		*s = &hostStatistic{Average: value, Peak: value, PeakAt: at, LatestAt: at, seconds: seconds}
		return
	}
	v := *s
	if value > v.Peak {
		v.Peak, v.PeakAt = value, at
	}
	v.LatestAt = at
	v.seconds += seconds
	v.Average = min(v.Peak, v.Average+(value-v.Average)*(seconds/v.seconds))
}

type hostThreadClassReport struct {
	CPUPercent     *hostStatistic `json:"cpu_percent"`
	BusiestPercent *hostStatistic `json:"busiest_thread_percent"`
}

type hostThreadsReport struct {
	VCPU  *hostThreadClassReport `json:"vcpu,omitempty"`
	Block *hostThreadClassReport `json:"block,omitempty"`
	GPU   *hostThreadClassReport `json:"gpu,omitempty"`
	Other *hostThreadClassReport `json:"other,omitempty"`
}

func (r *hostThreadsReport) classes() [threadClassCount]**hostThreadClassReport {
	return [threadClassCount]**hostThreadClassReport{&r.VCPU, &r.Block, &r.GPU, &r.Other}
}

type hostJobReport struct {
	CPUSeconds     *float64       `json:"cpu_seconds"`
	CPUPercent     *hostStatistic `json:"cpu_percent"`
	ReadOpsPerSec  *hostStatistic `json:"read_ops_per_second"`
	WriteOpsPerSec *hostStatistic `json:"write_ops_per_second"`
	ReadBPerSec    *hostStatistic `json:"read_bytes_per_second"`
	WriteBPerSec   *hostStatistic `json:"write_bytes_per_second"`
}

type hostVolumeReport struct {
	ReadLatencyMS  *hostStatistic `json:"read_latency_ms,omitempty"`
	WriteLatencyMS *hostStatistic `json:"write_latency_ms,omitempty"`
	ReadMBPerSec   *hostStatistic `json:"read_mb_per_second"`
	WriteMBPerSec  *hostStatistic `json:"write_mb_per_second"`
	QueueDepth     *hostStatistic `json:"queue_depth"`
}

type hostPerformanceReport struct {
	StartedAt time.Time           `json:"started_at"`
	LatestAt  time.Time           `json:"latest_at"`
	LoopGap   *perf.LoopGapReport `json:"loop_gap,omitempty"`
	Threads   *hostThreadsReport  `json:"threads,omitempty"`
	Job       *hostJobReport      `json:"job,omitempty"`
	Volume    *hostVolumeReport   `json:"volume,omitempty"`
}

func (r hostPerformanceReport) validStatistic(s *hostStatistic, limit float64) bool {
	return s != nil && s.Average >= 0 && s.Peak >= s.Average && s.Peak <= limit &&
		s.PeakAt.After(r.StartedAt) && !s.PeakAt.After(s.LatestAt) && !s.LatestAt.After(r.LatestAt)
}

func (r hostPerformanceReport) valid() bool {
	window := r.LatestAt.Sub(r.StartedAt)
	if r.StartedAt.IsZero() || r.LatestAt.IsZero() || window < 0 || window > hostReportMaxAge {
		return false
	}
	if g := r.LoopGap; g != nil {
		count := g.AtLeastTwoSeconds
		if count < 0 || (count > 0) != (g.MaxSeconds >= 2) {
			return false
		}
		// Long gaps are disjoint. Include any length beyond two seconds
		// in the largest gap, allowing for floating-point seconds rounding.
		minimum := g.MaxSeconds + 2*float64(max(0, count-1))
		if !(g.MaxSeconds > 0 && minimum <= window.Seconds()+1e-8) ||
			!g.MaxAt.After(r.StartedAt) || g.MaxAt.After(r.LatestAt) ||
			g.MaxSeconds > g.MaxAt.Sub(r.StartedAt).Seconds() {
			return false
		}
	}
	if t := r.Threads; t != nil {
		if *t == (hostThreadsReport{}) {
			return false
		}
		for _, p := range t.classes() {
			if c := *p; c != nil && (!r.validStatistic(c.CPUPercent, maxHostCPUPercent) ||
				!r.validStatistic(c.BusiestPercent, 100) || c.BusiestPercent.Peak > c.CPUPercent.Peak ||
				c.BusiestPercent.Average > c.CPUPercent.Average) {
				return false
			}
		}
	}
	if j := r.Job; j != nil && (j.CPUSeconds == nil || !(*j.CPUSeconds >= 0 && *j.CPUSeconds <= hostReportMaxAge.Seconds()*maxHostThreads) ||
		!r.validStatistic(j.CPUPercent, maxHostCPUPercent) ||
		!r.validStatistic(j.ReadOpsPerSec, maxHostOpsPerSecond) || !r.validStatistic(j.WriteOpsPerSec, maxHostOpsPerSecond) ||
		!r.validStatistic(j.ReadBPerSec, maxHostBytesPerSec) || !r.validStatistic(j.WriteBPerSec, maxHostBytesPerSec)) {
		return false
	}
	if v := r.Volume; v != nil {
		latencyLimit := float64(hostReportMaxAge / time.Millisecond)
		return (v.ReadLatencyMS == nil || r.validStatistic(v.ReadLatencyMS, latencyLimit)) &&
			(v.WriteLatencyMS == nil || r.validStatistic(v.WriteLatencyMS, latencyLimit)) &&
			r.validStatistic(v.ReadMBPerSec, maxHostBytesPerSec/bytesPerMB) &&
			r.validStatistic(v.WriteMBPerSec, maxHostBytesPerSec/bytesPerMB) &&
			r.validStatistic(v.QueueDepth, math.MaxUint32) && math.Trunc(v.QueueDepth.Peak) == v.QueueDepth.Peak
	}
	return true
}

func decodeHostPerformance(input io.Reader) (hostPerformanceReport, error) {
	data, err := io.ReadAll(io.LimitReader(input, hostReportLimit+1))
	defer clear(data)
	var report hostPerformanceReport
	if err != nil || len(data) > hostReportLimit || json.Unmarshal(data, &report) != nil || !report.valid() {
		return hostPerformanceReport{}, errors.New("invalid Crosvm host performance report")
	}
	report.StartedAt, report.LatestAt = report.StartedAt.UTC(), report.LatestAt.UTC()
	if report.LoopGap != nil {
		report.LoopGap.MaxAt = report.LoopGap.MaxAt.UTC()
	}
	return report, nil
}

func readHostPerformance(root *os.Root) (hostPerformanceReport, bool) {
	info, err := root.Lstat(hostPerformanceFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() > hostReportLimit {
		return hostPerformanceReport{}, false
	}
	f, err := root.Open(hostPerformanceFile)
	if err != nil {
		return hostPerformanceReport{}, false
	}
	defer func() { _ = f.Close() }()
	r, err := decodeHostPerformance(f)
	return r, err == nil
}

func copyHostPerformance(directory, destination string) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	report, ok := readHostPerformance(root)
	if !ok {
		return
	}
	out, err := os.OpenRoot(destination)
	if err != nil {
		return
	}
	defer func() { _ = out.Close() }()
	f, err := out.OpenFile(hostPerformanceFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	if err := errors.Join(json.NewEncoder(f).Encode(report), f.Close()); err != nil {
		_ = out.Remove(hostPerformanceFile)
	}
}

func (r hostPerformanceReport) logSummary(ctx context.Context, log *slog.Logger) {
	var attrs []slog.Attr
	if gap := r.LoopGap; gap != nil {
		attrs = append(attrs, slog.Float64("max_tick_gap_seconds", gap.MaxSeconds), slog.Int("tick_gaps_at_least_two_seconds", gap.AtLeastTwoSeconds))
	}
	if threads := r.Threads; threads != nil {
		names := [threadClassCount]string{"vcpu", "block", "gpu", "other"}
		for i, p := range threads.classes() {
			if c := *p; c != nil {
				attrs = append(attrs, slog.Float64(names[i]+"_cpu_average_percent", c.CPUPercent.Average),
					slog.Float64(names[i]+"_cpu_peak_percent", c.CPUPercent.Peak),
					slog.Float64(names[i]+"_busiest_thread_peak_percent", c.BusiestPercent.Peak))
			}
		}
	}
	if v := r.Volume; v != nil {
		if v.ReadLatencyMS != nil {
			attrs = append(attrs, slog.Float64("volume_read_latency_peak_ms", v.ReadLatencyMS.Peak))
		}
		if v.WriteLatencyMS != nil {
			attrs = append(attrs, slog.Float64("volume_write_latency_peak_ms", v.WriteLatencyMS.Peak))
		}
		attrs = append(attrs, slog.Float64("volume_queue_depth_peak", v.QueueDepth.Peak))
	}
	if j := r.Job; j != nil {
		attrs = append(attrs, slog.Float64("job_read_ops_peak_per_second", j.ReadOpsPerSec.Peak),
			slog.Float64("job_write_ops_peak_per_second", j.WriteOpsPerSec.Peak),
			slog.Float64("job_read_bytes_peak_per_second", j.ReadBPerSec.Peak),
			slog.Float64("job_write_bytes_peak_per_second", j.WriteBPerSec.Peak))
	}
	log.LogAttrs(ctx, slog.LevelInfo, "crosvm host performance", attrs...)
}
