// Demo client: sends steady HTTP load to a URL with the echoclient library, so that
// the effect of teletap faults is visible as application-level latency and
// errors. Metrics are served at /metrics (Prometheus).
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/tsaarni/echoclient/client"
	"github.com/tsaarni/echoclient/metrics"
	"github.com/tsaarni/echoclient/worker"
)

func main() {
	url := flag.String("url", "http://echo/", "URL to request")
	rps := flag.Int("rps", 10, "requests per second (0 = unlimited)")
	concurrency := flag.Int("concurrency", 4, "concurrent workers")
	timeout := flag.Duration("timeout", 5*time.Second, "request timeout")
	listen := flag.String("listen", ":9090", "address for /metrics")
	dump := flag.Duration("dump-interval", 0, "also print metrics to stdout this often (0 = never)")
	keepAlive := flag.Bool("keepalive", true, "reuse connections (false: a new connection and TLS handshake per request)")
	flag.Parse()

	httpClient := http.Client{Transport: client.NewMeasuringRoundTripper(transport(*keepAlive)), Timeout: *timeout}

	load := func(ctx context.Context, wp *worker.WorkerPool) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, *url, nil)
		if err != nil {
			return err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			slog.Debug("request failed", "err", err)
			return nil // keep going: errors are counted in the metrics
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return nil
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	go func() {
		if err := http.ListenAndServe(*listen, mux); err != nil {
			slog.Error("metrics server", "err", err)
			os.Exit(1)
		}
	}()

	if *dump > 0 {
		go func() {
			for range time.Tick(*dump) {
				metrics.DumpMetrics(os.Stdout)
			}
		}()
	}

	opts := []worker.Option{worker.WithConcurrency(*concurrency), worker.WithInfiniteRepetitions()}
	if *rps > 0 {
		opts = append(opts, worker.WithRateLimit(*rps, *rps))
	}
	pool := worker.NewWorkerPool(load, opts...)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	slog.Info("loadgen started", "url", *url, "rps", *rps, "concurrency", *concurrency)
	if err := pool.LaunchWithContext(ctx); err != nil {
		slog.Error("launch", "err", err)
		os.Exit(1)
	}
	if err := pool.Wait(); err != nil && ctx.Err() == nil {
		slog.Error("load", "err", err)
		os.Exit(1)
	}
}

// transport is echoclient's default transport, with keep-alive optional and
// the TLS session keys written to $SSLKEYLOGFILE if set, for decrypting
// captures.
func transport(keepAlive bool) *http.Transport {
	t := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     !keepAlive,
		MaxIdleConnsPerHost:   100,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // the demo's own CA
	}
	if path := os.Getenv("SSLKEYLOGFILE"); path != "" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			slog.Error("SSLKEYLOGFILE", "err", err)
			os.Exit(1)
		}
		t.TLSClientConfig.KeyLogWriter = f
	}
	return t
}
