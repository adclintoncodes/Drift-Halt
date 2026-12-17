package engine

import (
	"testing"

	"github.com/adclintoncodes/DriftHalt/internal/runtime"
)

func TestDetectDriftMemfd(t *testing.T) {
	v := DetectDrift("memfd:payload", true, nil)
	if !v.IsDrift {
		t.Fatalf("expected memfd drift")
	}
}

func TestDetectDriftUpperdir(t *testing.T) {
	info := &runtime.ContainerInfo{UpperDir: "/var/lib/docker/overlay2/abc/diff"}
	v := DetectDrift("/var/lib/docker/overlay2/abc/diff/tmp/payload", false, info)
	if !v.IsDrift {
		t.Fatalf("expected upperdir drift")
	}
}

func TestDetectDriftImageBinary(t *testing.T) {
	info := &runtime.ContainerInfo{UpperDir: "/var/lib/docker/overlay2/abc/diff"}
	v := DetectDrift("/usr/sbin/nginx", false, info)
	if v.IsDrift {
		t.Fatalf("image binary should not be drift without upper presence")
	}
}
