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
	"github.com/tsaarni/teletap/internal/fault"
	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/recording"
	"github.com/tsaarni/teletap/internal/trace"
)

var version = "dev"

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
	s := &api.Server{Pods: pods.NewResolver(node, kube), Version: version}

	var onPods func([]*pods.Pod)
	if t, err := trace.New(); err != nil {
		slog.Warn("BPF tracing unavailable, no network events or network stats", "err", err)
		s.TracingError = err.Error()
	} else {
		s.Tracer, onPods = t, t.Watch
		go t.Run()
	}
	s.Faults = fault.New(s.Pods, onPods)
	s.Recordings = recording.New(s.Pods, s.Network)
	if s.Tracer != nil {
		s.Faults.SetTracer(s.Tracer)
	}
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
	nri := pods.NewNRI(node, nriSock, onPodAdded, s.Faults.Trigger)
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

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
