package engine

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/adclintoncodes/DriftHalt/internal/runtime"
)

// DriftVerdict is the outcome of an overlay/memfd drift check.
type DriftVerdict struct {
	IsDrift bool
	Reason  string
}

// DetectDrift flags binaries executed from the writable upperdir or via memfd.
func DetectDrift(filename string, isMemfd bool, container *runtime.ContainerInfo) DriftVerdict {
	if isMemfd || strings.HasPrefix(filename, "memfd:") || strings.HasPrefix(filename, "/memfd:") {
		return DriftVerdict{IsDrift: true, Reason: "memfd anonymous execution"}
	}

	if container == nil || container.UpperDir == "" {
		// Without upperdir metadata, treat classic writable drop paths as drift signals.
		if looksLikeWritableDrop(filename) {
			return DriftVerdict{IsDrift: true, Reason: "executed from writable path heuristic"}
		}
		return DriftVerdict{}
	}

	clean := filepath.Clean(filename)
	upper := filepath.Clean(container.UpperDir)

	// Absolute host path of the binary inside upperdir (when we observe host paths).
	if strings.HasPrefix(clean, upper+string(os.PathSeparator)) || clean == upper {
		return DriftVerdict{IsDrift: true, Reason: "executed from overlay upperdir"}
	}

	// Container-local path: join upperdir + path and check existence on the host.
	candidate := filepath.Join(upper, strings.TrimPrefix(clean, "/"))
	if fileExists(candidate) {
		// Prefer upperdir hit over lowerdir: if the same relative path also exists
		// only in lower, Docker still merges — existence in upper means a drift write.
		return DriftVerdict{IsDrift: true, Reason: "binary present in overlay upperdir"}
	}

	return DriftVerdict{}
}

func looksLikeWritableDrop(filename string) bool {
	lower := strings.ToLower(filename)
	prefixes := []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/"}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}
