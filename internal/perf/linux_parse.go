package perf

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"
)

func parseLinux(stat, memory io.Reader) (counters, error) {
	var result counters
	lines := bufio.NewScanner(stat)
	for lines.Scan() {
		f := strings.Fields(lines.Text())
		if len(f) == 0 || !strings.HasPrefix(f[0], "cpu") || f[0] == "cpu" {
			continue
		}
		id, err := strconv.Atoi(strings.TrimPrefix(f[0], "cpu"))
		if err != nil || id < 0 || len(result.cpu) >= maxCPUs || len(f) < 5 ||
			(len(result.cpu) > 0 && id <= result.cpu[len(result.cpu)-1].id) {
			return result, errors.New("invalid logical CPU counters")
		}
		cpu := cpuTime{id: id}
		var total, idle uint64
		// Guest/guest_nice are already counted in user/nice, so exclude them.
		for i := 1; i < min(len(f), 9); i++ {
			n, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil || total+n < total {
				return result, errors.New("invalid logical CPU counters")
			}
			total += n
			switch i {
			case 4:
				idle += n
			case 5:
				idle += n // I/O wait does not consume CPU.
				cpu.iowait = stallCounter{total: n, valid: true}
			case 8:
				cpu.steal = stallCounter{total: n, valid: true}
			}
		}
		cpu.busy, cpu.total = total-idle, total
		result.cpu = append(result.cpu, cpu)
	}
	if lines.Err() != nil {
		return result, errors.New("CPU counter read failed")
	}
	lines = bufio.NewScanner(memory)
	totalFound, availableFound := false, false
	for lines.Scan() {
		f := strings.Fields(lines.Text())
		if len(f) != 3 || f[0] != "MemTotal:" && f[0] != "MemAvailable:" {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil || f[2] != "kB" || n > ^uint64(0)/1024 {
			return result, errors.New("invalid memory counters")
		}
		if f[0] == "MemTotal:" {
			result.total = n * 1024
			totalFound = true
		} else {
			result.available = n * 1024
			availableFound = true
		}
	}
	if lines.Err() != nil || !totalFound || !availableFound || result.total == 0 || result.available > result.total || len(result.cpu) == 0 {
		return result, errors.New("incomplete performance counters")
	}
	return result, nil
}

func parsePressure(input io.Reader) pressureTotals {
	var result pressureTotals
	var someSeen, fullSeen bool
	lines := bufio.NewScanner(input)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "some":
			if someSeen {
				result.some = stallCounter{}
			} else {
				result.some = parsePressureTotal(fields[1:])
			}
			someSeen = true
		case "full":
			if fullSeen {
				result.full = stallCounter{}
			} else {
				result.full = parsePressureTotal(fields[1:])
			}
			fullSeen = true
		}
	}
	if lines.Err() != nil {
		return pressureTotals{}
	}
	return result
}

func parsePressureTotal(fields []string) stallCounter {
	var result stallCounter
	for _, field := range fields {
		value, found := strings.CutPrefix(field, "total=")
		if !found {
			continue
		}
		total, err := strconv.ParseUint(value, 10, 64)
		if result.valid || err != nil {
			return stallCounter{}
		}
		result = stallCounter{total: total, valid: true}
	}
	return result
}
