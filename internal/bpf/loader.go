package bpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// ExecEvent mirrors struct exec_event from bpf/probe.c (explicit pad for u64 align).
type ExecEvent struct {
	PID       uint32
	PPID      uint32
	UID       uint32
	Pad       uint32
	CgroupID  uint64
	Inode     uint64
	Device    uint32
	IsMemfd   uint8
	IsOverlay uint8
	_         [2]uint8
	Comm      [16]byte
	Filename  [256]byte
}

// Loader owns attached eBPF programs and the event reader.
type Loader struct {
	objs    ProbeObjects
	tp      link.Link
	lsm     link.Link
	reader  *ringbuf.Reader
	enforce bool
}

// Load attaches kernel probes and prepares the ring buffer reader.
func Load(enforce bool) (*Loader, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}

	var objs ProbeObjects
	if err := LoadProbeObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load probe objects: %w", err)
	}

	tp, err := link.Tracepoint("sched", "sched_process_exec", objs.HandleExec, nil)
	if err != nil {
		objs.Close()
		return nil, fmt.Errorf("attach sched_process_exec: %w", err)
	}

	lsm, err := link.AttachLSM(link.LSMOptions{Program: objs.BprmCheckSecurity})
	if err != nil {
		tp.Close()
		objs.Close()
		return nil, fmt.Errorf("attach lsm/bprm_check_security: %w (ensure bpf is in /sys/kernel/security/lsm)", err)
	}

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		lsm.Close()
		tp.Close()
		objs.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}

	l := &Loader{objs: objs, tp: tp, lsm: lsm, reader: rd, enforce: enforce}
	if err := l.SetEnforce(enforce); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// SetEnforce toggles kernel-side blocking via the enforce_cfg map.
func (l *Loader) SetEnforce(on bool) error {
	var key uint32
	var val uint8
	if on {
		val = 1
	}
	if err := l.objs.EnforceCfg.Put(key, val); err != nil {
		return fmt.Errorf("set enforce_cfg: %w", err)
	}
	l.enforce = on
	return nil
}

// DenyInode marks an inode for LSM denial when enforce mode is on.
func (l *Loader) DenyInode(inode uint64) error {
	var one uint8 = 1
	return l.objs.DenyInodes.Put(inode, one)
}

// AllowInode removes an inode from the deny map.
func (l *Loader) AllowInode(inode uint64) error {
	return l.objs.DenyInodes.Delete(inode)
}

// ReadEvents streams decoded exec events until ctx is cancelled.
func (l *Loader) ReadEvents(ctx context.Context, out chan<- ExecEvent) error {
	defer close(out)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		record, err := l.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return err
		}

		ev, err := decodeExecEvent(record.RawSample)
		if err != nil {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- ev:
		}
	}
}

// Close detaches programs and releases maps.
func (l *Loader) Close() error {
	var errs []error
	if l.reader != nil {
		errs = append(errs, l.reader.Close())
	}
	if l.lsm != nil {
		errs = append(errs, l.lsm.Close())
	}
	if l.tp != nil {
		errs = append(errs, l.tp.Close())
	}
	errs = append(errs, l.objs.Close())
	return errors.Join(errs...)
}

func decodeExecEvent(raw []byte) (ExecEvent, error) {
	var ev ExecEvent
	need := binary.Size(ev)
	if need < 0 {
		need = 4 + 4 + 4 + 4 + 8 + 8 + 4 + 4 + 16 + 256
	}
	if len(raw) < need {
		return ev, fmt.Errorf("short event: %d bytes", len(raw))
	}
	off := 0
	ev.PID = binary.LittleEndian.Uint32(raw[off:])
	off += 4
	ev.PPID = binary.LittleEndian.Uint32(raw[off:])
	off += 4
	ev.UID = binary.LittleEndian.Uint32(raw[off:])
	off += 4
	ev.Pad = binary.LittleEndian.Uint32(raw[off:])
	off += 4
	ev.CgroupID = binary.LittleEndian.Uint64(raw[off:])
	off += 8
	ev.Inode = binary.LittleEndian.Uint64(raw[off:])
	off += 8
	ev.Device = binary.LittleEndian.Uint32(raw[off:])
	off += 4
	ev.IsMemfd = raw[off]
	ev.IsOverlay = raw[off+1]
	off += 4
	copy(ev.Comm[:], raw[off:off+16])
	off += 16
	copy(ev.Filename[:], raw[off:off+256])
	return ev, nil
}

// CommString returns the null-terminated process name.
func (e ExecEvent) CommString() string {
	return cstr(e.Comm[:])
}

// FilenameString returns the null-terminated executable path.
func (e ExecEvent) FilenameString() string {
	return cstr(e.Filename[:])
}

func cstr(b []byte) string {
	if i := indexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func indexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

// RequiresRoot reports whether the current process lacks root for BPF load.
func RequiresRoot() bool {
	return os.Geteuid() != 0
}

// IsMemfdPath reports whether a path looks like memfd execution.
func IsMemfdPath(path string) bool {
	return strings.HasPrefix(path, "memfd:") || strings.HasPrefix(path, "/memfd:")
}
