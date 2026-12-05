package inspect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	queueBytes   = 16 << 20
	queuePackets = 1 << 16
	notesBuffer  = 256
	orderHold    = 20 * time.Millisecond
	statsEvery   = 250 * time.Millisecond
	isbEvery     = 5 * time.Second
)

type tuning struct {
	queueBytes int64
	statsEvery time.Duration
	isbEvery   time.Duration
	hold       time.Duration
}

var defaultTuning = tuning{
	queueBytes: queueBytes, statsEvery: statsEvery, isbEvery: isbEvery, hold: orderHold,
}

type source interface {
	read(buf, oob []byte, snaplen int) (packet, error)
	socketStats() (packets, drops uint32, err error)
}

type streamStats struct {
	start       time.Time
	seen        atomic.Uint64
	received    atomic.Uint64
	kernelDrops atomic.Uint64
	matched     atomic.Uint64
	userDrops   atomic.Uint64
	written     atomic.Uint64
}

type queue struct {
	ch    chan *packet
	bytes atomic.Int64
	max   int64
}

func newQueue(maxBytes int64) *queue {
	return &queue{ch: make(chan *packet, queuePackets), max: maxBytes}
}

func (q *queue) push(p *packet) bool {
	n := int64(len(p.data))
	if q.bytes.Add(n) > q.max {
		q.bytes.Add(-n)
		return false
	}
	select {
	case q.ch <- p:
		return true
	default:
		q.bytes.Add(-n)
		return false
	}
}

func (c *Capture) Stream(
	ctx context.Context, w io.Writer, flush func(), f *Filter, o StreamOptions,
) error {
	return c.stream(ctx, c, w, flush, f, o, defaultTuning)
}

func (c *Capture) stream(
	ctx context.Context, src source, w io.Writer, flush func(), f *Filter, o StreamOptions, tn tuning,
) error {
	if o.Snaplen <= 0 || o.Snaplen > MaxSnaplen {
		o.Snaplen = MaxSnaplen
	}
	if flush == nil {
		flush = func() {}
	}
	annotators := o.Annotators
	defer func() {
		for _, annotator := range slices.Backward(annotators) {
			if annotator.Close != nil {
				annotator.Close()
			}
		}
	}()
	if o.Format == FormatPcap {
		o.Annotators = nil
	} else {
		o.Annotators = append(slices.Clip(o.Annotators), networkCounters(c.pid, c.ifc.Name))
	}
	st := &streamStats{start: time.Now()}
	enc := newEncoder(w, c, f, o)
	if err := enc.begin(); err != nil {
		return err
	}
	flush()

	q := newQueue(tn.queueBytes)
	rctx, stop := context.WithCancel(ctx)
	defer stop()
	notes := make(chan Note, notesBuffer)
	var events sync.WaitGroup
	for _, a := range o.Annotators {
		if a.Events != nil {
			events.Go(func() { a.Events(rctx, notes) })
		}
	}
	werr := make(chan error, 1)
	go func() { werr <- writeLoop(q, notes, enc, flush, st, tn, stop) }()
	reason, err := readLoop(rctx, src, q, f, o, st, tn.statsEvery)
	close(q.ch)
	wErr := <-werr
	stop()
	events.Wait()

	switch {
	case err != nil:
		reason = err.Error()
	case reason == "":
		reason = stopReason(ctx)
	}
	logReason := reason
	switch {
	case wErr != nil:
		logReason = "client write failed: " + wErr.Error()
	case reason == "":
		logReason = "client disconnected"
	default:
		if enc.end(st, reason) == nil {
			flush()
		}
	}
	slog.Info("capture ended", "pod", c.pod.Ref(), "reason", logReason,
		"seen", st.seen.Load(), "written", st.written.Load(),
		"kernel_drops", st.kernelDrops.Load(), "user_drops", st.userDrops.Load())
	return err
}

func stopReason(ctx context.Context) string {
	cause := context.Cause(ctx)
	switch {
	case errors.Is(cause, context.DeadlineExceeded):
		return "duration"
	case cause == nil || errors.Is(cause, context.Canceled):
		return ""
	}
	return cause.Error()
}

func readLoop(
	ctx context.Context, src source, q *queue, f *Filter, o StreamOptions, st *streamStats,
	statsEvery time.Duration,
) (string, error) {
	buf := make([]byte, vlanRoom+o.Snaplen)
	oob := make([]byte, 256)
	var pending uint64
	lastStats := time.Now()
	readStats := func() {
		lastStats = time.Now()
		packets, drops, err := src.socketStats()
		if err != nil {
			return
		}
		st.received.Add(uint64(packets))
		st.kernelDrops.Add(uint64(drops))
		pending += uint64(drops)
	}
	defer readStats()
	queued := 0
	for {
		if ctx.Err() != nil {
			return "", nil
		}
		if o.Count > 0 && queued >= o.Count {
			return "count", nil
		}
		p, err := src.read(buf, oob, o.Snaplen)
		if time.Since(lastStats) >= statsEvery {
			readStats()
		}
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return "", fmt.Errorf("recvmsg: %w", err)
		}
		st.seen.Add(1)
		if !f.match(p.data) {
			continue
		}
		st.matched.Add(1)
		p.data = bytes.Clone(p.data)
		p.drops = pending
		if q.push(&p) {
			pending, queued = 0, queued+1
			continue
		}
		st.userDrops.Add(1)
		pending++
		readStats()
	}
}

// writeLoop writes packets and notes to the encoder in time order. It holds each packet for tn.hold so
// that notes with an earlier time can still arrive and be written first. It also writes interface
// statistics every tn.isbEvery. A write error stops the capture.
func writeLoop(
	q *queue, notes <-chan Note, enc encoder, flush func(), st *streamStats, tn tuning, stop func(),
) error {
	tick := time.NewTicker(tn.isbEvery)
	defer tick.Stop()
	hold := time.NewTimer(time.Hour)
	hold.Stop()
	var pending []Note
	add := func(n Note) {
		i := slices.IndexFunc(pending, func(m Note) bool { return m.Time.After(n.Time) })
		if i < 0 {
			i = len(pending)
		}
		pending = slices.Insert(pending, i, n)
	}
	writeNotes := func(t time.Time) error {
		for len(pending) > 0 && !pending[0].Time.After(t) {
			if err := enc.note(&pending[0]); err != nil {
				return err
			}
			pending = pending[1:]
		}
		return nil
	}
	for {
		var held <-chan time.Time
		if len(pending) > 0 && len(q.ch) == 0 {
			hold.Reset(time.Until(pending[0].Time.Add(tn.hold)))
			held = hold.C
		}
		var err error
		select {
		case p, ok := <-q.ch:
			if !ok {
				if len(pending) == 0 {
					return nil
				}
				if err = writeNotes(pending[len(pending)-1].Time); err == nil {
					flush()
				}
				return err
			}
			q.bytes.Add(-int64(len(p.data)))
			if wait := time.Until(p.ts.Add(tn.hold)); wait > 0 {
				hold.Reset(wait)
				for waiting := true; waiting; {
					select {
					case n := <-notes:
						add(n)
					case <-hold.C:
						waiting = false
					}
				}
			}
			for range len(notes) {
				add(<-notes)
			}
			if err = writeNotes(p.ts); err == nil {
				if err = enc.packet(p); err == nil {
					st.written.Add(1)
				}
			}
		case n := <-notes:
			add(n)
			continue
		case <-held:
			err = writeNotes(time.Now().Add(-tn.hold))
		case <-tick.C:
			err = enc.stats(st)
		}
		if err != nil {
			stop()
			return err
		}
		flush()
	}
}
