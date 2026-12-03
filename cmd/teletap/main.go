// teletap is a privileged per-node daemon for network fault injection,
// inspection and tracing of pods. It runs as one pod per node (DaemonSet) and
// is reached with kubectl port-forward. See internal/api for the API.
//
// Environment:
//
//	TELETAP_LISTEN      API address (default 127.0.0.1:9050)
//	TELETAP_CRI_SOCKET  CRI socket (default /run/containerd/containerd.sock)
//	TELETAP_LOG_LEVEL   debug, info, warn, error (default info)
//	NODE_NAME           node name reported in status (default hostname)
package main

import (
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"

	"teletap/internal/api"
	"teletap/internal/fault"
	"teletap/internal/pods"
	"teletap/internal/trace"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

func main() {
	var level slog.Level
	if err := level.UnmarshalText([]byte(envOr("TELETAP_LOG_LEVEL", "info"))); err != nil {
		level = slog.LevelInfo
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	listen := envOr("TELETAP_LISTEN", "127.0.0.1:9050")
	criSock := envOr("TELETAP_CRI_SOCKET", "/run/containerd/containerd.sock")
	hostname, _ := os.Hostname()
	node := envOr("NODE_NAME", hostname)

	creds := grpc.WithTransportCredentials(insecure.NewCredentials())
	conn, err := grpc.NewClient("unix://"+criSock, creds)
	if err != nil {
		slog.Error("cri client", "err", err)
		os.Exit(1)
	}
	kube, err := pods.NewKubeClient()
	if err != nil {
		slog.Warn("kube API unavailable, Services and remote pods cannot be resolved", "err", err)
	}
	cri := runtimeapi.NewRuntimeServiceClient(conn)
	s := &api.Server{Pods: pods.NewResolver(node, cri, kube), Version: version}

	var onPods func([]*pods.Pod)
	if t, err := trace.New(); err != nil {
		slog.Warn("BPF tracing unavailable, /events and /counters disabled", "err", err)
		s.TracingError = err.Error()
	} else {
		s.Tracer, onPods = t, t.Watch
		go t.Run()
	}
	s.Faults = fault.New(s.Pods, onPods)
	s.Faults.CleanupStale()
	go s.Faults.Run(2 * time.Second)

	srv := &http.Server{Addr: listen, Handler: s.Handler()}
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		slog.Info("shutting down, removing faults")
		s.Faults.Shutdown()
		srv.Close()
	}()
	slog.Info("teletap started", "node", node, "listen", listen, "version", version)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		slog.Error("http server", "err", err)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
