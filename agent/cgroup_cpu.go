package main

import (
	"math"
	"os"
	"strconv"
	"strings"
)

// Cgroup CPU accounting.
//
// /proc/stat describes the host kernel's view of its CPUs. Inside an LXC
// container (lxcfs may mask the lines to the container's pinned cores, but
// the counters are still the physical cores', shared with every neighbour
// scheduled on them) that is some other tenant's load wearing this
// container's name: FROG, a 1-core LXC on a shared Proxmox core, read 71.6%
// busy in /proc/stat over a quiet 30s while its whole cgroup used 1.3% of
// its one CPU. The cgroup counters are the container's own: usage_usec
// (v2) / cpuacct.usage (v1) accumulate only this cgroup's processes.
//
// The measured cgroup is the root of the cgroup mount — the container
// itself under a private cgroup namespace (LXC, Docker), the whole machine
// on bare metal / a VM, which makes this a drop-in replacement there. The
// one shape where the mount root is the host but the agent still sits in
// its container's cgroup (Docker with a shared cgroup namespace) is caught
// by selfCgroupPath: a /docker/<id>-style path selects that cgroup instead
// of the mount root. Percentages are normalised by the effective CPU
// allocation — cpuset size and the cpu.max / CFS quota, whichever binds
// hardest — so 100% means "all of this container's CPU budget", the same
// meaning /proc/stat percentages have on a bare box.

type cgroupCPUReading struct {
	usageUsec     uint64
	throttledUsec uint64
	effCPUs       float64
	displayCores  int
	limited       bool // quota or cpuset actually restricts vs the online count
}

type cgroupCPU struct {
	usagePath   string // v2: cpu.stat; v1: cpuacct.usage
	statPath    string // v1 only: cpu.stat (throttled_time); "" on v2
	v1          bool
	cpuMaxPath  string // v2 cpu.max
	quotaPath   string // v1 cpu.cfs_quota_us
	periodPath  string // v1 cpu.cfs_period_us
	cpusetPaths []string
}

func joinSlash(dir, name string) string {
	dir = strings.TrimSuffix(dir, "/")
	name = strings.TrimPrefix(name, "/")
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

func parseV2CPUStat(content string) (usageUsec, throttledUsec uint64, ok bool) {
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "usage_usec":
			usageUsec, ok = v, true
		case "throttled_usec":
			throttledUsec = v
		}
	}
	return usageUsec, throttledUsec, ok
}

func parseV1CPUStatThrottled(content string) uint64 {
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "throttled_time" {
			if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				return v / 1000 // ns -> usec
			}
		}
	}
	return 0
}

func parseV1CPUUsage(content string) (uint64, bool) {
	v, err := strconv.ParseUint(strings.TrimSpace(content), 10, 64)
	if err != nil {
		return 0, false
	}
	return v / 1000, true // ns -> usec
}

// parseCPUMax reads a v2 cpu.max ("max 100000" or "<quota> <period>") and
// returns the quota in cores, 0 when unlimited or unreadable.
func parseCPUMax(content string) float64 {
	f := strings.Fields(content)
	if len(f) < 2 || f[0] == "max" {
		return 0
	}
	quota, err1 := strconv.ParseFloat(f[0], 64)
	period, err2 := strconv.ParseFloat(f[1], 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0
	}
	return quota / period
}

// parseCFSQuota reads v1 cpu.cfs_quota_us / cpu.cfs_period_us (-1 = unlimited).
func parseCFSQuota(quotaStr, periodStr string) float64 {
	quota, err1 := strconv.ParseInt(strings.TrimSpace(quotaStr), 10, 64)
	period, err2 := strconv.ParseInt(strings.TrimSpace(periodStr), 10, 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0
	}
	return float64(quota) / float64(period)
}

// parseCpuset counts CPUs in a cpuset list ("4", "0-3,5"); 0 when empty/invalid.
func parseCpuset(content string) int {
	n := 0
	for _, part := range strings.Split(content, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, found := strings.Cut(part, "-"); found {
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 == nil && err2 == nil && b >= a {
				n += b - a + 1
			}
			continue
		}
		if _, err := strconv.Atoi(part); err == nil {
			n++
		}
	}
	return n
}

func effectiveCPUs(online, cpuset int, quota float64) float64 {
	eff := float64(online)
	if eff <= 0 {
		eff = 1
	}
	if cpuset > 0 && float64(cpuset) < eff {
		eff = float64(cpuset)
	}
	if quota > 0 && quota < eff {
		eff = quota
	}
	if eff <= 0 {
		eff = 1
	}
	return eff
}

// displayCoresFor is the integer core count worth showing in the panel:
// the cpuset when pinned, else the quota rounded, else all online CPUs.
func displayCoresFor(online, cpuset int, quota float64) int {
	if cpuset > 0 {
		return cpuset
	}
	if quota > 0 {
		if n := int(math.Round(quota)); n > 0 {
			return n
		}
		return 1
	}
	if online > 0 {
		return online
	}
	return 1
}

// cgroupUsagePercent turns two cumulative usage readings into a percentage
// of the effective allocation over the window, minus this process's own
// delta (the same self-exclusion /proc/stat sampling always applied).
func cgroupUsagePercent(prevUsage, usage uint64, dtSec, effCPUs, selfDeltaUsec float64) float64 {
	if usage <= prevUsage || dtSec <= 0 || effCPUs <= 0 {
		return 0
	}
	d := float64(usage-prevUsage) - selfDeltaUsec
	if d < 0 {
		d = 0
	}
	pct := d / 1e6 / (dtSec * effCPUs) * 100
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

// cgroupIsSubset reports whether the cgroup's since-boot usage accounts
// for only a small share of the since-boot busy time /proc/stat claims.
// On a whole machine the root cgroup accounts for (nearly) all of it; in a
// container on a shared core it is a rounding error next to the host's.
func cgroupIsSubset(usageSec, busySec float64) bool {
	if busySec <= 0 || usageSec < 0 {
		return false
	}
	return usageSec < 0.5*busySec
}

func (c *cgroupCPU) read(online int) (cgroupCPUReading, bool) {
	var r cgroupCPUReading
	b, err := os.ReadFile(c.usagePath)
	if err != nil {
		return r, false
	}
	if c.v1 {
		u, ok := parseV1CPUUsage(string(b))
		if !ok {
			return r, false
		}
		r.usageUsec = u
		if c.statPath != "" {
			if sb, err := os.ReadFile(c.statPath); err == nil {
				r.throttledUsec = parseV1CPUStatThrottled(string(sb))
			}
		}
	} else {
		u, th, ok := parseV2CPUStat(string(b))
		if !ok {
			return r, false
		}
		r.usageUsec, r.throttledUsec = u, th
	}

	quota := 0.0
	if c.cpuMaxPath != "" {
		if qb, err := os.ReadFile(c.cpuMaxPath); err == nil {
			quota = parseCPUMax(string(qb))
		}
	}
	if c.quotaPath != "" && c.periodPath != "" {
		qb, qerr := os.ReadFile(c.quotaPath)
		pb, perr := os.ReadFile(c.periodPath)
		if qerr == nil && perr == nil {
			quota = parseCFSQuota(string(qb), string(pb))
		}
	}

	cpuset := 0
	for _, p := range c.cpusetPaths {
		if cb, err := os.ReadFile(p); err == nil {
			if n := parseCpuset(string(cb)); n > 0 {
				cpuset = n
				break
			}
		}
	}

	r.effCPUs = effectiveCPUs(online, cpuset, quota)
	r.displayCores = displayCoresFor(online, cpuset, quota)
	r.limited = (cpuset > 0 && online > 0 && cpuset < online) ||
		(quota > 0 && online > 0 && quota < float64(online))
	return r, true
}

// selfCgroupPath is this process's cgroup path (/proc/self/cgroup, the v2
// line preferred), or "" when it cannot be read.
func selfCgroupPath() string {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	fallback := ""
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		if fallback == "" {
			fallback = f[2]
		}
		if f[1] == "" { // unified v2 hierarchy
			return f[2]
		}
	}
	return fallback
}

// selfCgroupIsContainer reports whether the agent's own cgroup path is a
// container cgroup inside a shared mount (Docker/LXC/k8s shapes), as
// opposed to a service cgroup (/system.slice/<unit>, /openrc.<service>)
// inside the machine-wide root.
func selfCgroupIsContainer(path string) bool {
	for _, seg := range []string{"/docker/", "/lxc/", "kubepods", "cri-containerd-", "crio-"} {
		if strings.Contains(path, seg) {
			return true
		}
	}
	return false
}

func environHasContainer(s string) bool {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return r == 0 || r == '\n' }) {
		if strings.HasPrefix(tok, "container=") {
			return true
		}
	}
	return false
}

// detectContainerMarkers is the systemd-detect-virt-lite check: any of the
// /.dockerenv marker, /run/systemd/container, container= in PID 1's
// environment (LXC sets it), or a container-shaped own cgroup path. When
// one fires, /proc/stat core lines describe the host, not this container,
// so per-core figures must not be presented as the container's.
func detectContainerMarkers() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if b, err := os.ReadFile("/run/systemd/container"); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		return true
	}
	if b, err := os.ReadFile("/proc/1/environ"); err == nil && environHasContainer(string(b)) {
		return true
	}
	return selfCgroupIsContainer(selfCgroupPath())
}

// probeCgroupCPU finds the cgroup CPU counters to measure: v2
// (unified or hybrid mount) first, then v1 cpuacct. The mount-root stacks
// are tried at the agent's own container cgroup first when its path says
// it lives in one inside a shared mount, then at the mount roots.
func probeCgroupCPU() *cgroupCPU {
	selfPath := selfCgroupPath()
	containerSelf := selfCgroupIsContainer(selfPath)
	mounts := []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"}

	roots := []string{}
	if containerSelf {
		for _, m := range mounts {
			roots = append(roots, joinSlash(m, selfPath))
		}
	}
	roots = append(roots, mounts...)

	for _, root := range roots {
		statPath := joinSlash(root, "cpu.stat")
		b, err := os.ReadFile(statPath)
		if err != nil {
			continue
		}
		if _, _, ok := parseV2CPUStat(string(b)); ok {
			return &cgroupCPU{
				usagePath:   statPath,
				statPath:    statPath,
				cpuMaxPath:  joinSlash(root, "cpu.max"),
				cpusetPaths: []string{joinSlash(root, "cpuset.cpus.effective"), joinSlash(root, "cpuset.cpus")},
			}
		}
	}

	// v1: usage lives on the cpuacct mount, quota on the cpu mount, cpuset
	// on its own. Combined mounts put cpu+cpuacct in one directory.
	acctDirs := []string{"/sys/fs/cgroup/cpuacct", "/sys/fs/cgroup/cpu,cpuacct", "/sys/fs/cgroup/cpu"}
	cpuDirs := []string{"/sys/fs/cgroup/cpu", "/sys/fs/cgroup/cpu,cpuacct"}
	prefixed := func(dirs []string) []string {
		if !containerSelf {
			return dirs
		}
		out := make([]string, 0, len(dirs)*2)
		for _, d := range dirs {
			out = append(out, joinSlash(d, selfPath))
		}
		return append(out, dirs...)
	}
	for _, d := range prefixed(acctDirs) {
		p := joinSlash(d, "cpuacct.usage")
		if _, err := os.Stat(p); err != nil {
			continue
		}
		statPath := ""
		for _, cd := range prefixed(cpuDirs) {
			sp := joinSlash(cd, "cpu.stat")
			if _, err := os.Stat(sp); err == nil {
				statPath = sp
				break
			}
		}
		cpusetPaths := []string{"/sys/fs/cgroup/cpuset/cpuset.cpus"}
		if containerSelf {
			cpusetPaths = append([]string{joinSlash("/sys/fs/cgroup/cpuset", selfPath)}, cpusetPaths...)
		}
		c := &cgroupCPU{
			usagePath:   p,
			statPath:    statPath,
			v1:          true,
			cpusetPaths: cpusetPaths,
		}
		for _, cd := range prefixed(cpuDirs) {
			qp, pp := joinSlash(cd, "cpu.cfs_quota_us"), joinSlash(cd, "cpu.cfs_period_us")
			if _, err := os.Stat(qp); err == nil {
				c.quotaPath, c.periodPath = qp, pp
				break
			}
		}
		return c
	}
	return nil
}
