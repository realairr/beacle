//go:build linux

package main

import (
	"sync"
	"time"
)

// cpuMonitor reads CPU counters on its own clock, completely apart from
// Metrics and the other collectors, and subtracts this process's own CPU
// ticks so the panel does not report the agent's collection work as load.
//
// The percentage comes from the cgroup counters (see cgroup_cpu.go)
// whenever they are readable: /proc/stat in a container describes the
// host's physical cores, neighbours included. /proc/stat remains the
// fallback, the per-core source on whole machines, and the cross-check
// that tells a container cgroup from a machine-wide one.
type cpuMonitor struct {
	mu sync.RWMutex

	cores multiSampler

	pct     float64
	perCore []float64
	model   string
	ncores  int

	prevIdle   uint64
	prevTotal  uint64
	prevSelf   uint64
	hasPrev    bool
	lastAt     time.Time
	rawOverall float64 // last /proc/stat busy %, for per-core scaling

	cg                 *cgroupCPU
	cgHasPrev          bool
	prevCGUsage        uint64
	prevCGSelf         uint64
	prevCGAt           time.Time
	cgLimited          bool // newest reading: quota/cpuset restricts vs online
	cgStickyRestricted bool // container markers or subset ratio fired; sticks
	throttledUsec      uint64

	hostname string
	osName   string
	kernel   string
}

const cpuTickEvery = time.Second

func newCPUMonitor() *cpuMonitor {
	m := &cpuMonitor{}
	m.hostname, _ = osHostname()
	m.osName = readPrettyName()
	m.kernel = readKernelRelease()
	m.model, m.ncores = cpuModel()
	m.cg = probeCgroupCPU()
	if m.cg != nil && detectContainerMarkers() {
		m.cgStickyRestricted = true
	}
	m.tick()
	go m.loop()
	return m
}

func (m *cpuMonitor) loop() {
	t := time.NewTicker(cpuTickEvery)
	defer t.Stop()
	for range t.C {
		m.tick()
	}
}

func (m *cpuMonitor) tick() {
	now := time.Now()
	idle, total := readCPUTimes()
	self := processCPUTicks()
	samples := readPerCoreCPUTimes()

	online := len(samples)
	if online <= 0 {
		online = m.ncores
	}
	var cg cgroupCPUReading
	cgOK := false
	if m.cg != nil {
		cg, cgOK = m.cg.read(online)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// /proc/stat overall: maintained always — it is the fallback
	// percentage, the raw figure per-core bars scale against, and the
	// cross-check that tells a container cgroup from a whole machine.
	rawOverall := m.rawOverall
	adjustedProc := m.pct
	procComputed := false
	if total > 0 {
		if !m.hasPrev {
			m.prevIdle, m.prevTotal, m.prevSelf = idle, total, self
			m.hasPrev = true
			m.lastAt = now
			m.pct = 0
			adjustedProc = 0
		} else if m.lastAt.IsZero() || now.Sub(m.lastAt) >= minCPUWindow {
			if total > m.prevTotal {
				dTotal := float64(total - m.prevTotal)
				dIdle := float64(0)
				if idle >= m.prevIdle {
					dIdle = float64(idle - m.prevIdle)
				}
				dSelf := float64(0)
				if self >= m.prevSelf {
					dSelf = float64(self - m.prevSelf)
				}
				if dTotal > 0 {
					rawBusy := dTotal - dIdle
					if rawBusy < 0 {
						rawBusy = 0
					}
					rawOverall = rawBusy / dTotal * 100
					adjBusy := rawBusy - dSelf
					if adjBusy < 0 {
						adjBusy = 0
					}
					adjustedProc = adjBusy / dTotal * 100
					procComputed = true
				}
				if rawOverall > 100 {
					rawOverall = 100
				}
				if adjustedProc > 100 {
					adjustedProc = 100
				}
				m.rawOverall = rawOverall
			}
			m.prevIdle, m.prevTotal, m.prevSelf = idle, total, self
			m.lastAt = now
		}
		// else: inside minCPUWindow — keep the counters, measure nothing
	}

	if cgOK {
		if total > idle {
			busySec := float64(total-idle) / clockTicksPerSec
			if cgroupIsSubset(float64(cg.usageUsec)/1e6, busySec) {
				m.cgStickyRestricted = true
			}
		}
		m.cgLimited = cg.limited
		m.throttledUsec = cg.throttledUsec
		if cg.displayCores > 0 {
			m.ncores = cg.displayCores
		}
		if !m.cgHasPrev {
			m.prevCGUsage, m.prevCGSelf, m.prevCGAt = cg.usageUsec, self, now
			m.cgHasPrev = true
		} else if now.Sub(m.prevCGAt) >= minCPUWindow {
			if cg.usageUsec >= m.prevCGUsage {
				selfDeltaUsec := 0.0
				if self >= m.prevCGSelf {
					selfDeltaUsec = float64(self-m.prevCGSelf) / clockTicksPerSec * 1e6
				}
				m.pct = cgroupUsagePercent(m.prevCGUsage, cg.usageUsec,
					now.Sub(m.prevCGAt).Seconds(), cg.effCPUs, selfDeltaUsec)
			}
			// usage < prev: counter reset — re-baseline, keep last pct
			m.prevCGUsage, m.prevCGSelf, m.prevCGAt = cg.usageUsec, self, now
		}
	} else if procComputed {
		m.pct = adjustedProc
	}

	if len(samples) > 0 {
		if cgOK && (m.cgStickyRestricted || m.cgLimited) {
			// Per-core lines are the host's physical cores inside a
			// container; presenting them as this container's cores
			// is the FROG bug. cgroups expose no per-CPU breakdown,
			// so the panel shows the (correct) total only.
			m.perCore = nil
		} else {
			idleN := make([]uint64, len(samples))
			totalN := make([]uint64, len(samples))
			for i, s := range samples {
				idleN[i], totalN[i] = s.idle, s.total
			}
			rawCores := m.cores.sample(idleN, totalN, now)
			m.perCore = scaleOutSelf(rawCores, rawOverall, m.pct)
		}
		if m.ncores == 0 {
			m.ncores = len(samples)
		}
	}
}

// scaleOutSelf keeps per-core bars consistent with an overall figure that
// already had this process removed.
func scaleOutSelf(cores []float64, rawOverall, adjustedOverall float64) []float64 {
	if len(cores) == 0 {
		return cores
	}
	out := append([]float64(nil), cores...)
	if rawOverall <= 0.01 {
		return out
	}
	factor := adjustedOverall / rawOverall
	if factor < 0 {
		factor = 0
	}
	if factor > 1 {
		factor = 1
	}
	for i := range out {
		v := out[i] * factor
		if v < 0 {
			v = 0
		}
		if v > 100 {
			v = 100
		}
		out[i] = v
	}
	return out
}

func (m *cpuMonitor) snapshot() (pct float64, perCore []float64, model string, cores int, host, osName, kernel string, throttledUsec uint64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	perCore = append([]float64(nil), m.perCore...)
	return m.pct, perCore, m.model, m.ncores, m.hostname, m.osName, m.kernel, m.throttledUsec
}
