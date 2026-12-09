package main

import (
	"testing"
	"time"

	"beacle/shared"
)

func TestSkipUnchangedSnapshotEcoMetricsHeartbeat(t *testing.T) {
	e := NewSyncEngine(&Config{}, nil, make(chan []byte, 1))
	e.mode = shared.PowerModeEco
	fp := "cpu:0|mem:0|disk:0"
	e.fp.metrics = fp
	e.lastMetricsSend = time.Now()

	if !e.skipUnchangedSnapshot(syncMetrics, fp, false) {
		t.Fatal("expected unchanged eco metrics to skip before heartbeat")
	}
	e.lastMetricsSend = time.Now().Add(-metricsEcoHeartbeat - time.Second)
	if e.skipUnchangedSnapshot(syncMetrics, fp, false) {
		t.Fatal("expected heartbeat to allow a metrics send")
	}
}

func TestSkipUnchangedDockerWhenUnchanged(t *testing.T) {
	e := NewSyncEngine(&Config{}, nil, make(chan []byte, 1))
	fp := "avail:true|err:"
	e.fp.docker = fp
	if !e.skipUnchangedSnapshot(syncDocker, fp, false) {
		t.Fatal("expected unchanged docker snapshot to skip")
	}
	if e.skipUnchangedSnapshot(syncDocker, fp, true) {
		t.Fatal("forced refresh must not skip")
	}
}