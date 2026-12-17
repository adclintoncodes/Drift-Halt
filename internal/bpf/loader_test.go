package bpf

import (
	"encoding/binary"
	"testing"
)

func TestDecodeExecEvent(t *testing.T) {
	raw := make([]byte, 4+4+4+4+8+8+4+4+16+256)
	binary.LittleEndian.PutUint32(raw[0:], 42)
	binary.LittleEndian.PutUint32(raw[4:], 7)
	binary.LittleEndian.PutUint32(raw[8:], 0)
	binary.LittleEndian.PutUint64(raw[16:], 99)
	binary.LittleEndian.PutUint64(raw[24:], 12345)
	copy(raw[40:], []byte("bash"))
	copy(raw[56:], []byte("/bin/bash"))

	ev, err := decodeExecEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ev.PID != 42 || ev.PPID != 7 || ev.CgroupID != 99 || ev.Inode != 12345 {
		t.Fatalf("unexpected ids: %+v", ev)
	}
	if ev.CommString() != "bash" || ev.FilenameString() != "/bin/bash" {
		t.Fatalf("unexpected strings: %q %q", ev.CommString(), ev.FilenameString())
	}
}

func TestIsMemfdPath(t *testing.T) {
	if !IsMemfdPath("memfd:x") {
		t.Fatal("expected memfd")
	}
	if IsMemfdPath("/bin/sh") {
		t.Fatal("unexpected memfd")
	}
}
