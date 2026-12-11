package crosvm

import (
	"time"

	"github.com/GomerPiles/bivouac/internal/perf"
)

const cpuTicksPerSecond = 10_000_000 // 100 ns per Windows CPU or disk time tick.

type cpuTicks struct{ kernel, user uint64 }

func (n cpuTicks) delta(before cpuTicks) (float64, bool) {
	if n.kernel < before.kernel || n.user < before.user {
		return 0, false
	}
	return float64(n.kernel-before.kernel) + float64(n.user-before.user), true
}

type threadKey struct {
	id      uint32
	created uint64
}

type threadCPU struct {
	class threadClass
	cpu   cpuTicks
}

type classCPU struct {
	total, busiest float64
	observed       bool
}

func threadShares(before, now map[threadKey]threadCPU, seconds float64) [threadClassCount]classCPU {
	var shares [threadClassCount]classCPU
	for key, thread := range now {
		last, ok := before[key]
		if !ok || last.class != thread.class {
			continue
		}
		delta, ok := thread.cpu.delta(last.cpu)
		if !ok {
			continue
		}
		// Windows thread accounting is coarser than the elapsed clock.
		share := min(100, 100*delta/(seconds*cpuTicksPerSecond))
		c := &shares[thread.class]
		c.total += share
		c.busiest = max(c.busiest, share)
		c.observed = true
	}
	return shares
}

type jobCounters struct {
	cpu                                      cpuTicks
	readOps, writeOps, readBytes, writeBytes uint64
}

func (r *hostPerformanceReport) addJob(before, now *jobCounters, at time.Time, seconds float64) {
	if before == nil || now == nil {
		return
	}
	cpu, ok := now.cpu.delta(before.cpu)
	if !ok || now.readOps < before.readOps || now.writeOps < before.writeOps ||
		now.readBytes < before.readBytes || now.writeBytes < before.writeBytes {
		return
	}
	cpuPercent := 100 * cpu / (seconds * cpuTicksPerSecond)
	readOps, writeOps := float64(now.readOps-before.readOps)/seconds, float64(now.writeOps-before.writeOps)/seconds
	readBytes, writeBytes := float64(now.readBytes-before.readBytes)/seconds, float64(now.writeBytes-before.writeBytes)/seconds
	if cpuPercent > maxHostCPUPercent || readOps > maxHostOpsPerSecond || writeOps > maxHostOpsPerSecond ||
		readBytes > maxHostBytesPerSec || writeBytes > maxHostBytesPerSec {
		return
	}
	if r.Job == nil {
		r.Job = &hostJobReport{}
	}
	totalSeconds := (float64(now.cpu.kernel) + float64(now.cpu.user)) / cpuTicksPerSecond
	r.Job.CPUSeconds = &totalSeconds
	addHostStatistic(&r.Job.CPUPercent, cpuPercent, at, seconds)
	addHostStatistic(&r.Job.ReadOpsPerSec, readOps, at, seconds)
	addHostStatistic(&r.Job.WriteOpsPerSec, writeOps, at, seconds)
	addHostStatistic(&r.Job.ReadBPerSec, readBytes, at, seconds)
	addHostStatistic(&r.Job.WriteBPerSec, writeBytes, at, seconds)
}

type volumeCounters struct {
	readBytes, writeBytes uint64
	readTime, writeTime   uint64
	readCount, writeCount uint32
	queueDepth            uint32
}

func (r *hostPerformanceReport) addVolume(before, now *volumeCounters, at time.Time, seconds float64) {
	if before == nil || now == nil || now.readBytes < before.readBytes || now.writeBytes < before.writeBytes ||
		now.readTime < before.readTime || now.writeTime < before.writeTime ||
		now.readCount < before.readCount || now.writeCount < before.writeCount {
		return
	}
	readMB := float64(now.readBytes-before.readBytes) / (seconds * bytesPerMB)
	writeMB := float64(now.writeBytes-before.writeBytes) / (seconds * bytesPerMB)
	if readMB > maxHostBytesPerSec/bytesPerMB || writeMB > maxHostBytesPerSec/bytesPerMB {
		return
	}
	if r.Volume == nil {
		r.Volume = &hostVolumeReport{}
	}
	v := r.Volume
	addHostStatistic(&v.ReadMBPerSec, readMB, at, seconds)
	addHostStatistic(&v.WriteMBPerSec, writeMB, at, seconds)
	addHostStatistic(&v.QueueDepth, float64(now.queueDepth), at, seconds)
	addVolumeLatency(&v.ReadLatencyMS, now.readTime-before.readTime, now.readCount-before.readCount, at, seconds)
	addVolumeLatency(&v.WriteLatencyMS, now.writeTime-before.writeTime, now.writeCount-before.writeCount, at, seconds)
}

func addVolumeLatency(s **hostStatistic, ticks uint64, count uint32, at time.Time, seconds float64) {
	if count == 0 {
		return
	}
	ms := float64(ticks) / (float64(count) * (cpuTicksPerSecond / 1000))
	if ms <= float64(hostReportMaxAge/time.Millisecond) {
		addHostStatistic(s, ms, at, seconds)
	}
}

type hostCounters struct {
	threads map[threadKey]threadCPU
	job     *jobCounters
	volume  *volumeCounters
}

type hostWake struct {
	wake, started time.Time
	gap           perf.LoopGapReport
}

type hostRecorder struct {
	report   hostPerformanceReport
	previous hostCounters
	lastWake time.Time
}

func (rec *hostRecorder) sample(w hostWake, counters hostCounters) {
	r := &rec.report
	r.StartedAt, r.LatestAt = w.started, w.wake.UTC()
	if w.gap.MaxSeconds > 0 {
		r.LoopGap = &w.gap
	}
	if !rec.lastWake.IsZero() {
		seconds := w.wake.Sub(rec.lastWake).Seconds()
		if seconds > 0 {
			r.addThreads(rec.previous.threads, counters.threads, r.LatestAt, seconds)
			r.addJob(rec.previous.job, counters.job, r.LatestAt, seconds)
			r.addVolume(rec.previous.volume, counters.volume, r.LatestAt, seconds)
		}
	}
	rec.previous, rec.lastWake = counters, w.wake
}

func (r *hostPerformanceReport) addThreads(before, now map[threadKey]threadCPU, at time.Time, seconds float64) {
	for i, class := range threadShares(before, now, seconds) {
		if !class.observed {
			continue
		}
		if r.Threads == nil {
			r.Threads = &hostThreadsReport{}
		}
		slot := r.Threads.classes()[i]
		if *slot == nil {
			*slot = &hostThreadClassReport{}
		}
		c := *slot
		addHostStatistic(&c.CPUPercent, class.total, at, seconds)
		addHostStatistic(&c.BusiestPercent, class.busiest, at, seconds)
	}
}
