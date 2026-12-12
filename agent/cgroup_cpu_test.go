package main

import (
	"os"
	"path/filepath"
	"testing"
)

// FROG in autumn: 71.6% busy in /proc/stat (a shared host core) while the
// container's own cgroup used 1.3% of its single CPU. These tests pin the
// arithmetic that keeps the panel on the container's side of that gap.

func TestParseV2CPUStat(t *testing.T) {
	usage, throttled, ok := parseV2CPUStat("usage_usec 1558031515\nuser_usec 667000000\nsystem_usec 890000000\nnr_periods 0\nnr_throttled 4\nthrottled_usec 12345\n")
	if !ok || usage != 1558031515 || throttled != 12345 {
		t.Fatalf("got usage=%d throttled=%d ok=%v", usage, throttled, ok)
	}
	if _, _, ok := parseV2CPUStat("user_usec 1\n"); ok {
		t.Fatal("cpu.stat without usage_usec must not parse")
	}
}

func TestParseV1CPUUsageAndThrottled(t *testing.T) {
	usec, ok := parseV1CPUUsage("1558031515000\n")
	if !ok || usec != 1558031515 {
		t.Fatalf("got %d ok=%v, want ns-seconds converted to usec", usec, ok)
	}
	if got := parseV1CPUStatThrottled("nr_throttled 3\nthrottled_time 5000000\n"); got != 5000 {
		t.Fatalf("got %d, want 5000usec from ns", got)
	}
	if _, ok := parseV1CPUUsage("junk"); ok {
		t.Fatal("junk usage must not parse")
	}
}

func TestParseCPUMaxAndCFSQuota(t *testing.T) {
	if got := parseCPUMax("max 100000\n"); got != 0 {
		t.Fatalf("unlimited cpu.max: got %v, want 0", got)
	}
	if got := parseCPUMax("50000 100000\n"); !closeTo(got, 0.5) {
		t.Fatalf("half-core quota: got %v, want 0.5", got)
	}
	if got := parseCPUMax("200000 100000\n"); !closeTo(got, 2) {
		t.Fatalf("two-core quota: got %v, want 2", got)
	}
	if got := parseCFSQuota("-1\n", "100000\n"); got != 0 {
		t.Fatalf("v1 unlimited quota: got %v, want 0", got)
	}
	if got := parseCFSQuota("50000", "100000"); !closeTo(got, 0.5) {
		t.Fatalf("v1 half-core quota: got %v, want 0.5", got)
	}
}

func TestParseCpuset(t *testing.T) {
	cases := map[string]int{
		"":          0,
		"4":         1,
		"0-3":       4,
		"0-3,5":     5,
		"0-3,5,7-8": 7,
		"garbage":   0,
	}
	for in, want := range cases {
		if got := parseCpuset(in); got != want {
			t.Errorf("parseCpuset(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestEffectiveCPUsAndDisplayCores(t *testing.T) {
	if got := effectiveCPUs(8, 0, 0); got != 8 {
		t.Fatalf("unrestricted: got %v, want 8", got)
	}
	if got := effectiveCPUs(8, 4, 0); got != 4 {
		t.Fatalf("cpuset binds: got %v, want 4", got)
	}
	if got := effectiveCPUs(8, 4, 0.5); !closeTo(got, 0.5) {
		t.Fatalf("quota binds hardest: got %v, want 0.5", got)
	}
	if got := effectiveCPUs(0, 0, 0); got != 1 {
		t.Fatalf("unknown shape: got %v, want 1", got)
	}
	if got := displayCoresFor(8, 4, 0.5); got != 4 {
		t.Fatalf("display prefers cpuset: got %d, want 4", got)
	}
	if got := displayCoresFor(8, 0, 0.5); got != 1 {
		t.Fatalf("display rounds quota: got %d, want 1", got)
	}
	if got := displayCoresFor(8, 0, 0); got != 8 {
		t.Fatalf("display falls back to online: got %d, want 8", got)
	}
}

// The FROG window, verbatim: 395139usec of cgroup usage in 30s on a
// 1-CPU container is 1.32%, not the host core's 71.6%.
func TestCgroupUsagePercent(t *testing.T) {
	const prev = 1557636376
	if got := cgroupUsagePercent(prev, prev+395139, 30, 1, 0); !closeTo(got, 1.31713) {
		t.Fatalf("got %v, want 1.31713 (container truth, not host busy)", got)
	}
	// The agent's own 90ms of collection work in the same window is
	// excluded, as /proc/stat sampling always excluded it.
	if got := cgroupUsagePercent(prev, prev+395139, 30, 1, 90000); !closeTo(got, 1.01713) {
		t.Fatalf("self-excluded: got %v, want 1.01713", got)
	}
	// A half-core quota doubles the meaning of the same usage.
	if got := cgroupUsagePercent(prev, prev+395139, 30, 0.5, 0); !closeTo(got, 2.63426) {
		t.Fatalf("quota-normalised: got %v, want 2.63426", got)
	}
	if got := cgroupUsagePercent(prev, prev+200_000_000, 1, 1, 0); got != 100 {
		t.Fatalf("saturated beyond clamp: got %v, want 100", got)
	}
	if got := cgroupUsagePercent(prev, prev-1, 30, 1, 0); got != 0 {
		t.Fatalf("counter reset: got %v, want 0", got)
	}
	if got := cgroupUsagePercent(prev, prev+1000, 0, 1, 0); got != 0 {
		t.Fatalf("zero window: got %v, want 0", got)
	}
}

func TestCgroupIsSubset(t *testing.T) {
	// FROG since boot: 1557s of container usage against 556057s of
	// busy time on the host core /proc/stat calls cpu0.
	if !cgroupIsSubset(1557.28, 556057.27) {
		t.Fatal("FROG-shaped counters must read as a container subset")
	}
	if cgroupIsSubset(500000, 556057) {
		t.Fatal("a whole machine accounting for its own busy time is not a subset")
	}
	if cgroupIsSubset(10, 0) {
		t.Fatal("no busy baseline yet: must not guess subset")
	}
}

func TestContainerMarkerShapes(t *testing.T) {
	if !environHasContainer("TERM=linux\x00container=lxc\x00container_ttys=pts/1\x00") {
		t.Fatal("LXC PID 1 environ (container=lxc) must be detected")
	}
	if environHasContainer("PATH=/usr/bin\x00HOME=/root\x00") {
		t.Fatal("plain environ must not read as container")
	}
	for path, want := range map[string]bool{
		"/openrc.beacle-agent":               false, // FROG service cgroup inside its container root
		"/system.slice/beacle-agent.service": false, // bare-metal systemd service
		"/docker/abc123":                     true,
		"/lxc/frog":                          true,
		"/kubepods/burstable/pod1/abc":       true,
	} {
		if got := selfCgroupIsContainer(path); got != want {
			t.Errorf("selfCgroupIsContainer(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestCgroupReaderV2TempDir(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("cpu.stat", "usage_usec 395139\nuser_usec 200000\nsystem_usec 195139\nnr_throttled 2\nthrottled_usec 12345\n")
	mustWrite("cpu.max", "50000 100000\n")
	mustWrite("cpuset.cpus.effective", "0-1\n")
	c := &cgroupCPU{
		usagePath:   filepath.Join(dir, "cpu.stat"),
		statPath:    filepath.Join(dir, "cpu.stat"),
		cpuMaxPath:  filepath.Join(dir, "cpu.max"),
		cpusetPaths: []string{filepath.Join(dir, "cpuset.cpus.effective")},
	}
	r, ok := c.read(8)
	if !ok {
		t.Fatal("v2 tempdir reading must succeed")
	}
	if r.usageUsec != 395139 || r.throttledUsec != 12345 {
		t.Fatalf("usage=%d throttled=%d", r.usageUsec, r.throttledUsec)
	}
	if !closeTo(r.effCPUs, 0.5) || r.displayCores != 2 || !r.limited {
		t.Fatalf("eff=%v display=%d limited=%v, want 0.5/2/true (quota 0.5 binds over cpuset 2 of 8)", r.effCPUs, r.displayCores, r.limited)
	}
}

func TestCgroupReaderV1TempDir(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("cpuacct.usage", "1558031515000\n")
	mustWrite("cpu.stat", "nr_periods 10\nnr_throttled 3\nthrottled_time 5000000\n")
	mustWrite("cpu.cfs_quota_us", "200000\n")
	mustWrite("cpu.cfs_period_us", "100000\n")
	mustWrite("cpuset.cpus", "0-3\n")
	c := &cgroupCPU{
		usagePath:   filepath.Join(dir, "cpuacct.usage"),
		statPath:    filepath.Join(dir, "cpu.stat"),
		v1:          true,
		quotaPath:   filepath.Join(dir, "cpu.cfs_quota_us"),
		periodPath:  filepath.Join(dir, "cpu.cfs_period_us"),
		cpusetPaths: []string{filepath.Join(dir, "cpuset.cpus")},
	}
	r, ok := c.read(8)
	if !ok {
		t.Fatal("v1 tempdir reading must succeed")
	}
	if r.usageUsec != 1558031515 || r.throttledUsec != 5000 {
		t.Fatalf("usage=%d throttled=%d, want 1558031515/5000", r.usageUsec, r.throttledUsec)
	}
	if !closeTo(r.effCPUs, 2) || r.displayCores != 4 || !r.limited {
		t.Fatalf("eff=%v display=%d limited=%v, want 2/4/true (quota 2 binds over cpuset 4 of 8)", r.effCPUs, r.displayCores, r.limited)
	}
}
