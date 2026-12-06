// Command teletap is the per-node agent. It serves an HTTP API for inspecting pod traffic and injecting network faults.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tsaarni/teletap/internal/api"
	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/fault"
	"github.com/tsaarni/teletap/internal/gotls"
	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/profile"
	"github.com/tsaarni/teletap/internal/recording"
	"github.com/tsaarni/teletap/internal/resource"
	"github.com/tsaarni/teletap/internal/trace"
)

var version = "dev"

// main serves the API until SIGTERM or SIGINT. Tracing and profiling are optional: when the kernel
// lacks them, GET / says why and the rest works.
func main() {
	var level slog.Level
	if v := os.Getenv("TELETAP_LOG_LEVEL"); v != "" {
		_ = level.UnmarshalText([]byte(v))
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	node := os.Getenv("NODE_NAME")
	if node == "" {
		node, _ = os.Hostname()
	}
	listen := envOr("TELETAP_LISTEN", "127.0.0.1:9050")
	nriSock := envOr("TELETAP_NRI_SOCKET", "/var/run/nri/nri.sock")

	kube, err := pods.NewKubeClient()
	if err != nil {
		slog.Warn("kube api unavailable; Service and remote peer selectors will not work", "err", err)
	}
	events := event.NewHub()
	s := &api.Server{Pods: pods.NewResolver(node, kube), Events: events, Version: version}

	var onPods func([]*pods.Pod)
	containers := func(sandbox string) pods.ContainerSet { return s.Pods.Containers(context.Background(), sandbox) }
	if t, err := trace.New(events, containers); err != nil {
		slog.Warn("BPF tracing unavailable, no network events, network stats or socket owners in captures", "err", err)
		s.TracingError = err.Error()
	} else {
		s.Tracer, onPods = t, t.Watch
		go t.Run()
	}
	if s.Tracer != nil {
		if g, err := gotls.New(); err != nil {
			slog.Warn("TLS keys of Go programs unavailable", "err", err)
			s.GoTLSError = err.Error()
		} else {
			s.GoTLS = g
		}
	}
	if p, err := profile.New(node); err != nil {
		slog.Warn("CPU profiling unavailable", "err", err)
		s.ProfileError = err.Error()
	} else {
		s.Profiler = p
	}
	s.Faults = fault.New(s.Pods, onPods)
	s.Recordings = recording.New(s.Pods, s.Network, events)
	s.Faults.SetEvents(events)
	s.Faults.CleanupStale()
	s.Pods.SetOnKubeChange(s.Faults.Trigger)
	s.Pods.WatchNodePods()
	defer s.Pods.Close()

	nriCtx, nriCancel := context.WithCancel(context.Background())
	defer nriCancel()
	onPodAdded := func(p *pods.Pod) {
		if s.Tracer != nil {
			s.Tracer.WatchPod(p)
		}
		s.Faults.InstallPod(p)
	}
	nri := pods.NewNRI(node, nriSock, onPodAdded, s.Faults.Trigger, onContainer(events, s.Faults))
	s.Pods.SetNRI(nri)
	go nri.Run(nriCtx)

	go s.Faults.Run(2 * time.Second)

	base, cancelBase := context.WithCancelCause(context.Background())
	srv := &http.Server{
		Addr: listen, Handler: s.Handler(),
		BaseContext: func(net.Listener) context.Context { return base },
	}
	done := make(chan struct{})
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		slog.Info("shutting down, removing faults")
		cancelBase(errShutdown)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		srv.Shutdown(ctx)
		cancel()
		srv.Close()
		s.Faults.Shutdown()
		close(done)
	}()
	slog.Info("teletap started", "node", node, "listen", listen, "version", version)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		slog.Error("http server", "err", err)
		os.Exit(1)
	}
	<-done
}

var errShutdown = errors.New("server shutdown")

// onContainer returns an NRI callback that publishes container start, exit and OOM kill events, and
// applies the cgroup faults to started containers.
func onContainer(events *event.Hub, faults *fault.Manager) func(pods.ContainerChange) {
	oom, err := resource.NewOOMWatcher(func(pod, container string) {
		events.Publish(&event.Event{Time: time.Now().UTC(), Pod: pod, EventName: event.ContainerOOMKill, Container: container})
	})
	if err != nil {
		slog.Warn("no OOM kill events", "err", err)
	} else {
		go oom.Run()
	}
	return func(c pods.ContainerChange) {
		ctr := c.Container
		if c.Stopped {
			// Before the exit event, so that an OOM kill that ended the container comes first.
			var kills uint64
			if oom != nil {
				kills = oom.Remove(ctr.ID)
			}
			events.Publish(&event.Event{
				Time: time.Now().UTC(), Pod: c.Pod, EventName: event.ContainerExit, Container: ctr.Name,
				ExitCode: new(c.ExitCode), Reason: exitReason(c, kills),
			})
			return
		}
		if oom != nil && ctr.Cgroup != "" {
			if err := oom.Add(ctr.ID, c.Pod, ctr.Name, ctr.Cgroup); err != nil {
				slog.Warn("cannot watch OOM kills", "pod", c.Pod, "container", ctr.Name, "err", err)
			}
		}
		faults.Trigger()
		if !c.Existing {
			events.Publish(&event.Event{Time: time.Now().UTC(), Pod: c.Pod, EventName: event.ContainerStart, Container: ctr.Name, PID: ctr.PID})
		}
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// exitReason returns the reason of a stopped container as containerd sets it in the Kubernetes container
// status. NRI does not have it yet when the container stops.
func exitReason(c pods.ContainerChange, oomKills uint64) string {
	switch {
	case c.Reason != "":
		return c.Reason
	case oomKills > 0:
		return "OOMKilled"
	case c.ExitCode == 0:
		return "Completed"
	}
	return "Error"
}
