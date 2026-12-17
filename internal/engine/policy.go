package engine

import (
	"github.com/adclintoncodes/DriftHalt/internal/bpf"
	"github.com/adclintoncodes/DriftHalt/internal/runtime"
	"github.com/adclintoncodes/DriftHalt/internal/sink"
)

// InodeDenier updates the kernel deny map used by the LSM hook.
type InodeDenier interface {
	DenyInode(inode uint64) error
}

// Engine combines drift + lineage evaluation and optional enforcement.
type Engine struct {
	Lineage  *LineageEngine
	Denier   InodeDenier
	Enforce  bool
}

// New creates a policy engine.
func New(enforce bool, denier InodeDenier) *Engine {
	return &Engine{
		Lineage: NewLineageEngine(4096),
		Denier:  denier,
		Enforce: enforce,
	}
}

// Evaluate runs drift and lineage checks and returns zero or more alerts.
func (e *Engine) Evaluate(ev bpf.ExecEvent, container *runtime.ContainerInfo) []sink.Alert {
	containerID := "unknown"
	containerName := "unknown"
	image := ""
	if container != nil {
		containerID = container.ID
		containerName = container.Name
		image = container.Image
	}

	filename := ev.FilenameString()
	comm := ev.CommString()
	var alerts []sink.Alert

	drift := DetectDrift(filename, ev.IsMemfd != 0, container)
	if drift.IsDrift {
		alerts = append(alerts, sink.Alert{
			Type:          sink.AlertRuntimeDrift,
			PID:           ev.PID,
			PPID:          ev.PPID,
			UID:           ev.UID,
			Comm:          comm,
			Filename:      filename,
			ContainerID:   containerID,
			ContainerName: containerName,
			Image:         image,
			CgroupID:      ev.CgroupID,
			Reason:        drift.Reason,
			Enforced:      e.Enforce,
		})
		if e.Enforce && e.Denier != nil && ev.Inode != 0 {
			_ = e.Denier.DenyInode(ev.Inode)
		}
	}

	lineage := e.Lineage.Observe(containerID, ProcessNode{
		PID:      ev.PID,
		PPID:     ev.PPID,
		Comm:     comm,
		Filename: filename,
	})
	if lineage.Suspicious {
		alerts = append(alerts, sink.Alert{
			Type:          sink.AlertSuspiciousLineage,
			PID:           ev.PID,
			PPID:          ev.PPID,
			UID:           ev.UID,
			Comm:          comm,
			Filename:      filename,
			ContainerID:   containerID,
			ContainerName: containerName,
			Image:         image,
			CgroupID:      ev.CgroupID,
			Chain:         lineage.Chain,
			Reason:        lineage.Reason,
			Enforced:      false, // lineage is audit-first; inode deny still applies on drift
		})
	}

	return alerts
}
