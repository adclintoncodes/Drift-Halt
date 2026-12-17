package engine

import "testing"

func TestSuspiciousLineageNginxToShell(t *testing.T) {
	e := NewLineageEngine(128)
	_ = e.Observe("c1", ProcessNode{PID: 100, PPID: 1, Comm: "nginx"})
	v := e.Observe("c1", ProcessNode{PID: 200, PPID: 100, Comm: "bash"})
	if !v.Suspicious {
		t.Fatalf("expected suspicious lineage, got %+v", v)
	}
	if v.Chain == "" {
		t.Fatalf("expected chain")
	}
}

func TestBenignLineage(t *testing.T) {
	e := NewLineageEngine(128)
	_ = e.Observe("c1", ProcessNode{PID: 100, PPID: 1, Comm: "nginx"})
	v := e.Observe("c1", ProcessNode{PID: 200, PPID: 100, Comm: "nginx"})
	if v.Suspicious {
		t.Fatalf("worker spawn should not be suspicious")
	}
}
