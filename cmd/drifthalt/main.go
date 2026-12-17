package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/adclintoncodes/DriftHalt/internal/bpf"
	"github.com/adclintoncodes/DriftHalt/internal/engine"
	"github.com/adclintoncodes/DriftHalt/internal/runtime"
	"github.com/adclintoncodes/DriftHalt/internal/sink"
)

func main() {
	enforce := flag.Bool("enforce", false, "block drifted/memfd executions via BPF LSM (-EPERM)")
	webhook := flag.String("webhook", "", "POST JSON alerts to this HTTP URL")
	quiet := flag.Bool("quiet", false, "suppress NDJSON on stdout (webhook-only)")
	dockerSock := flag.String("docker-sock", "/var/run/docker.sock", "Docker Engine API unix socket")
	flag.Parse()

	if bpf.RequiresRoot() {
		fmt.Fprintln(os.Stderr, "drifthalt: root privileges required to load eBPF programs")
		os.Exit(1)
	}

	loader, err := bpf.Load(*enforce)
	if err != nil {
		fmt.Fprintf(os.Stderr, "drifthalt: load bpf: %v\n", err)
		os.Exit(1)
	}
	defer loader.Close()

	resolver := runtime.NewResolver(*dockerSock, 0)
	eng := engine.New(*enforce, loader)
	alerts := sink.New(*webhook, *quiet)
	defer alerts.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	mode := "audit"
	if *enforce {
		mode = "enforce"
	}
	fmt.Fprintf(os.Stderr, "drifthalt: running in %s mode (ctrl-c to stop)\n", mode)

	events := make(chan bpf.ExecEvent, 256)
	errCh := make(chan error, 1)
	go func() {
		errCh <- loader.ReadEvents(ctx, events)
	}()

	for {
		select {
		case <-ctx.Done():
			<-errCh
			return
		case err := <-errCh:
			if err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "drifthalt: event reader: %v\n", err)
				os.Exit(1)
			}
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			info, _ := resolver.Resolve(ev.CgroupID, ev.PID)
			for _, a := range eng.Evaluate(ev, info) {
				if err := alerts.Emit(a); err != nil {
					fmt.Fprintf(os.Stderr, "drifthalt: emit: %v\n", err)
				}
			}
		}
	}
}
