package perf

import (
	"errors"
	"io"
	"os"
)

func readCounters() (counters, error) {
	stat, err := os.Open("/proc/stat")
	if err != nil {
		return counters{}, errors.New("logical CPU counters unavailable")
	}
	defer func() { _ = stat.Close() }()
	memory, err := os.Open("/proc/meminfo")
	if err != nil {
		return counters{}, errors.New("physical memory counters unavailable")
	}
	defer func() { _ = memory.Close() }()
	c, err := parseLinux(io.LimitReader(stat, 128<<10), io.LimitReader(memory, 64<<10))
	if err != nil {
		return counters{}, err
	}
	c.pressure = pressureCounters{
		cpu:    readPressure("/proc/pressure/cpu"),
		io:     readPressure("/proc/pressure/io"),
		memory: readPressure("/proc/pressure/memory"),
	}
	return c, nil
}

func readPressure(path string) pressureTotals {
	f, err := os.Open(path)
	if err != nil {
		return pressureTotals{}
	}
	defer func() { _ = f.Close() }()
	return parsePressure(io.LimitReader(f, 4<<10))
}
