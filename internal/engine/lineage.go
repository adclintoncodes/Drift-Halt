package engine

import (
	"fmt"
	"strings"
	"sync"
)

var (
	serverComms = map[string]struct{}{
		"nginx": {}, "httpd": {}, "apache2": {}, "caddy": {},
		"node": {}, "nodejs": {}, "python": {}, "python3": {},
		"postgres": {}, "mysqld": {}, "redis-server": {},
		"java": {}, "php-fpm": {}, "uwsgi": {}, "gunicorn": {},
		"ruby": {}, "rails": {}, "beam.smp": {},
	}
	suspiciousComms = map[string]struct{}{
		"sh": {}, "bash": {}, "dash": {}, "zsh": {}, "ash": {},
		"curl": {}, "wget": {}, "nc": {}, "ncat": {}, "netcat": {},
		"python": {}, "python3": {}, "perl": {}, "ruby": {},
		"socat": {}, "busybox": {},
	}
)

// ProcessNode is one observed execution within a container.
type ProcessNode struct {
	PID      uint32
	PPID     uint32
	Comm     string
	Filename string
}

// LineageVerdict is the result of ancestry rule evaluation.
type LineageVerdict struct {
	Suspicious bool
	Chain      string
	Reason     string
}

// LineageEngine keeps a bounded per-container process tree.
type LineageEngine struct {
	mu       sync.Mutex
	maxNodes int
	trees    map[string]map[uint32]*ProcessNode // containerID -> pid -> node
}

// NewLineageEngine creates a process-tree tracker.
func NewLineageEngine(maxNodesPerContainer int) *LineageEngine {
	if maxNodesPerContainer <= 0 {
		maxNodesPerContainer = 4096
	}
	return &LineageEngine{
		maxNodes: maxNodesPerContainer,
		trees:    make(map[string]map[uint32]*ProcessNode),
	}
}

// Observe records an exec and evaluates lineage heuristics.
func (e *LineageEngine) Observe(containerID string, node ProcessNode) LineageVerdict {
	e.mu.Lock()
	defer e.mu.Unlock()

	tree, ok := e.trees[containerID]
	if !ok {
		tree = make(map[uint32]*ProcessNode)
		e.trees[containerID] = tree
	}
	if len(tree) >= e.maxNodes {
		// Drop arbitrary half of entries to bound memory.
		i := 0
		for pid := range tree {
			delete(tree, pid)
			i++
			if i >= e.maxNodes/2 {
				break
			}
		}
	}
	cp := node
	tree[node.PID] = &cp

	chain := e.buildChainLocked(tree, node.PID)
	comm := baseComm(node.Comm)
	if _, bad := suspiciousComms[comm]; !bad {
		return LineageVerdict{Chain: chain}
	}

	// Walk parents for a known server/runtime ancestor.
	seen := map[uint32]struct{}{node.PID: {}}
	cur := node.PPID
	for depth := 0; depth < 16 && cur > 1; depth++ {
		if _, ok := seen[cur]; ok {
			break
		}
		seen[cur] = struct{}{}
		parent, ok := tree[cur]
		if !ok {
			break
		}
		pc := baseComm(parent.Comm)
		if _, isServer := serverComms[pc]; isServer {
			return LineageVerdict{
				Suspicious: true,
				Chain:      chain,
				Reason:     fmt.Sprintf("%s spawned %s", pc, comm),
			}
		}
		cur = parent.PPID
	}
	return LineageVerdict{Chain: chain}
}

func (e *LineageEngine) buildChainLocked(tree map[uint32]*ProcessNode, pid uint32) string {
	var parts []string
	seen := map[uint32]struct{}{}
	for depth := 0; depth < 12; depth++ {
		if _, ok := seen[pid]; ok {
			break
		}
		seen[pid] = struct{}{}
		n, ok := tree[pid]
		if !ok {
			break
		}
		parts = append([]string{fmt.Sprintf("%s(%d)", baseComm(n.Comm), n.PID)}, parts...)
		if n.PPID <= 1 {
			break
		}
		pid = n.PPID
	}
	return strings.Join(parts, " -> ")
}

func baseComm(comm string) string {
	comm = strings.TrimSpace(comm)
	if i := strings.LastIndex(comm, "/"); i >= 0 {
		comm = comm[i+1:]
	}
	return strings.ToLower(comm)
}
