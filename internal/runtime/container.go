package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ContainerInfo describes a resolved container.
type ContainerInfo struct {
	ID        string
	Name      string
	Image     string
	Runtime   string // docker | containerd | unknown
	UpperDir  string
	LowerDirs []string
	CgroupID  uint64
	Resolved  time.Time
}

// Resolver maps cgroup IDs / PIDs to container metadata with a short TTL cache.
type Resolver struct {
	dockerSock string
	ttl        time.Duration
	mu         sync.RWMutex
	byCgroup   map[uint64]*ContainerInfo
	byPID      map[uint32]*ContainerInfo
	client     *http.Client
}

// NewResolver constructs a container resolver.
func NewResolver(dockerSock string, ttl time.Duration) *Resolver {
	if dockerSock == "" {
		dockerSock = "/var/run/docker.sock"
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	r := &Resolver{
		dockerSock: dockerSock,
		ttl:        ttl,
		byCgroup:   make(map[uint64]*ContainerInfo),
		byPID:      make(map[uint32]*ContainerInfo),
	}
	r.client = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", r.dockerSock)
			},
		},
		Timeout: 2 * time.Second,
	}
	return r
}

// Resolve returns container metadata for a process, preferring cache hits.
func (r *Resolver) Resolve(cgroupID uint64, pid uint32) (*ContainerInfo, error) {
	r.mu.RLock()
	if info, ok := r.byCgroup[cgroupID]; ok && time.Since(info.Resolved) < r.ttl {
		r.mu.RUnlock()
		return info, nil
	}
	if info, ok := r.byPID[pid]; ok && time.Since(info.Resolved) < r.ttl {
		r.mu.RUnlock()
		return info, nil
	}
	r.mu.RUnlock()

	info, err := r.resolveFresh(cgroupID, pid)
	if err != nil {
		return nil, err
	}

	r.mu.Lock()
	r.byCgroup[cgroupID] = info
	r.byPID[pid] = info
	r.mu.Unlock()
	return info, nil
}

func (r *Resolver) resolveFresh(cgroupID uint64, pid uint32) (*ContainerInfo, error) {
	containerID, runtimeName, err := containerIDFromProc(pid)
	if err != nil {
		return &ContainerInfo{
			ID:       fmt.Sprintf("cgroup-%d", cgroupID),
			Name:     "unknown",
			Runtime:  "unknown",
			CgroupID: cgroupID,
			Resolved: time.Now(),
		}, nil
	}

	info := &ContainerInfo{
		ID:       containerID,
		Name:     shortID(containerID),
		Runtime:  runtimeName,
		CgroupID: cgroupID,
		Resolved: time.Now(),
	}

	if runtimeName == "docker" {
		if err := r.enrichDocker(info); err != nil {
			// Soft-fail: keep ID-only metadata when the socket is unavailable.
			info.Name = shortID(containerID)
		}
	}
	return info, nil
}

func (r *Resolver) enrichDocker(info *ContainerInfo) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/containers/"+info.ID+"/json", nil)
	if err != nil {
		return err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker inspect: status %d", resp.StatusCode)
	}

	var payload struct {
		Name  string `json:"Name"`
		Id    string `json:"Id"`
		Image string `json:"Image"`
		Config struct {
			Image string `json:"Image"`
		} `json:"Config"`
		GraphDriver struct {
			Data map[string]string `json:"Data"`
		} `json:"GraphDriver"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return err
	}

	info.Name = strings.TrimPrefix(payload.Name, "/")
	if payload.Config.Image != "" {
		info.Image = payload.Config.Image
	} else {
		info.Image = payload.Image
	}
	if payload.GraphDriver.Data != nil {
		info.UpperDir = payload.GraphDriver.Data["UpperDir"]
		if lower := payload.GraphDriver.Data["LowerDir"]; lower != "" {
			info.LowerDirs = strings.Split(lower, ":")
		}
	}
	return nil
}

func containerIDFromProc(pid uint32) (id, runtime string, err error) {
	path := filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "cgroup")
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		// cgroup v2: 0::/system.slice/docker-<id>.scope
		// or /docker/<id> or /kubepods/.../cri-containerd-<id>.scope
		if cid := extractDockerID(line); cid != "" {
			return cid, "docker", nil
		}
		if cid := extractContainerdID(line); cid != "" {
			return cid, "containerd", nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", "", err
	}
	return "", "", fmt.Errorf("no container id in cgroup for pid %d", pid)
}

func extractDockerID(line string) string {
	const marker = "docker-"
	idx := strings.Index(line, marker)
	if idx < 0 {
		// classic: /docker/<64hex>
		if i := strings.Index(line, "/docker/"); i >= 0 {
			rest := line[i+len("/docker/"):]
			return takeHex(rest, 64)
		}
		return ""
	}
	rest := line[idx+len(marker):]
	id := takeHex(rest, 64)
	if id == "" {
		id = takeHex(rest, 12)
	}
	return id
}

func extractContainerdID(line string) string {
	const marker = "cri-containerd-"
	idx := strings.Index(line, marker)
	if idx < 0 {
		return ""
	}
	rest := line[idx+len(marker):]
	return takeHex(rest, 64)
}

func takeHex(s string, n int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < n; i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			b.WriteByte(c)
			continue
		}
		break
	}
	if b.Len() < 12 {
		return ""
	}
	return strings.ToLower(b.String())
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
