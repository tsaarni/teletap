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

// Stream reads the socket in one goroutine and writes to the client in
// another, so a slow client fills a queue instead of stalling reads:
//
//   - The reader runs the filter, copies matching packets and queues them
//     without blocking. A full queue drops the packet (a user drop). It reads
//     PACKET_STATISTICS every statsEvery (checked after each packet and on
//     the read timeout) and after a user drop. Drops not yet reported, kernel
//     and user, go with the next queued packet (epb_dropcount).
//   - The writer encodes and writes queued packets, notes from the
//     annotators' Events goroutines and interface statistics every isbEvery.
//     It writes packets and notes in time order, each once hold old, so that
//     the other, coming by a slower path, can still go before it. It is the
//     only writer to the client. A write error stops the reader. It also
//     calls the other annotator functions, so their lookups never hold up
//     reading.
//
// When the reader stops (ctx done, count packets queued, a read error) it
// closes the queue; the writer writes what is left and returns, and the final
// statistics with the stop reason are written. When the client is gone they
// would not reach it, so then the reason only goes to the log. The Events
// goroutines are stopped once the writer is done, then the annotators closed.

// The stream's limits and intervals.
const (
	// queueBytes is how much captured data may wait for the writer, e.g.
	// for a slow client; more is dropped (user drops). Bytes, not packets:
	// veth GSO frames are often 32-64 KB.
	queueBytes = 16 << 20
	// queuePackets is how many packets may wait for the writer.
	queuePackets = 1 << 16
	// notesBuffer is how many notes may wait for the writer before the
	// annotators' Events goroutines block.
	notesBuffer = 256
	// orderHold is how long the writer holds each packet and note before
	// writing them in time order. Notes come by a slower path than packets
	// (eBPF ring buffer, tracer, annotator), up to a few milliseconds slower
	// as measured; a note later than orderHold goes after newer packets. The
	// stream to the client runs orderHold behind, and queueBytes fills in it
	// only above 6 Gbps.
	orderHold = 20 * time.Millisecond
	// statsEvery is how often the reader reads the socket's
	// PACKET_STATISTICS for drop counts.
	statsEvery = 250 * time.Millisecond
	// isbEvery is how often interface statistics are written.
	isbEvery = 5 * time.Second
)

// tuning are the constants above for one stream; tests shorten them.
type tuning struct {
	queueBytes int64
	statsEvery time.Duration
	isbEvery   time.Duration
	hold       time.Duration
}

var defaultTuning = tuning{
	queueBytes: queueBytes, statsEvery: statsEvery, isbEvery: isbEvery, hold: orderHold,
}

// source is where packets come from: the socket, or a fake in tests.
type source interface {
	read(buf, oob []byte, snaplen int) (packet, error)
	socketStats() (packets, drops uint32, err error)
}

// streamStats are a capture's running totals, shared by the reader and the
// writer.
type streamStats struct {
	start       time.Time
	seen        atomic.Uint64 // packets read from the socket
	received    atomic.Uint64 // tp_packets: received by the socket, including its drops
	kernelDrops atomic.Uint64 // tp_drops
	matched     atomic.Uint64 // passed the filter
	userDrops   atomic.Uint64 // matched, but the queue was full
	written     atomic.Uint64 // written to the client
}

// queue holds packets for the writer, bounded by bytes as well as by count.
// Only the reader pushes.
type queue struct {
	ch    chan *packet
	bytes atomic.Int64
	max   int64
}

func newQueue(maxBytes int64) *queue {
	return &queue{ch: make(chan *packet, queuePackets), max: maxBytes}
}

// push queues p without blocking: false if the queue is full.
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

// Stream writes the packets matching f to w until ctx is done or o.Count
// packets were written. flush, if not nil, is called after each block or
// header written. A client that goes away is not an error.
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
	for _, a := range o.Annotators {
		if a.Close != nil {
			defer a.Close()
		}
	}
	if o.Format == FormatPcap {
		o.Annotators = nil // no place for them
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
	wErr := <-werr // the writer has written what was queued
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

// stopReason tells why ctx is done: "duration", the cause it was cancelled
// with (e.g. server shutdown), or "" for a plain cancel, which is the client
// disconnecting.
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

// readLoop reads, filters and queues packets until ctx is done ("") or
// o.Count packets were queued ("count").
func readLoop(
	ctx context.Context, src source, q *queue, f *Filter, o StreamOptions, st *streamStats,
	statsEvery time.Duration,
) (string, error) {
	buf := make([]byte, vlanRoom+o.Snaplen)
	oob := make([]byte, 256) // SCM_TIMESTAMPNS and PACKET_AUXDATA
	var pending uint64       // drops not yet attributed to a packet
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
	defer readStats() // the final totals
	queued := 0
	for {
		if ctx.Err() != nil {
			return "", nil
		}
		if o.Count > 0 && queued >= o.Count {
			return "count", nil
		}
		p, err := src.read(buf, oob, o.Snaplen)
		// Under sustained traffic reads never time out, so check after
		// every packet too. Drops read here go with this packet at the
		// earliest.
		if time.Since(lastStats) >= statsEvery {
			readStats()
		}
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue // read timeout: re-check ctx
			}
			return "", fmt.Errorf("recvmsg: %w", err)
		}
		st.seen.Add(1)
		if !f.match(p.data) {
			continue
		}
		st.matched.Add(1)
		p.data = bytes.Clone(p.data) // p.data points into buf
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

// writeLoop writes queued packets, notes and statistics every isbEvery, until
// the queue is closed and empty. Packets and notes are written in time order,
// each once tn.hold old: a packet waits for notes arriving with earlier
// times, a note for an earlier packet, or a later one, in the queue. The notes
// left at the end go after the packets. On a write error it stops the reader
// and returns the error.
func writeLoop(
	q *queue, notes <-chan Note, enc encoder, flush func(), st *streamStats, tn tuning, stop func(),
) error {
	tick := time.NewTicker(tn.isbEvery)
	defer tick.Stop()
	hold := time.NewTimer(time.Hour)
	hold.Stop()
	var pending []Note // by Time
	add := func(n Note) {
		i := slices.IndexFunc(pending, func(m Note) bool { return m.Time.After(n.Time) })
		if i < 0 {
			i = len(pending)
		}
		pending = slices.Insert(pending, i, n)
	}
	// writeNotes writes the pending notes up to t.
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
			if !ok { // the reader is done: write the notes left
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
			for range len(notes) { // ones that arrived with p, for writeNotes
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
