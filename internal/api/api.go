// Package api is the HTTP interface of the agent: pods, faults, captures, sockets, conntrack, stats, recordings, trace events and container files.
package api

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/fault"
	"github.com/tsaarni/teletap/internal/gotls"
	"github.com/tsaarni/teletap/internal/inspect"
	"github.com/tsaarni/teletap/internal/pcapng"
	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/profile"
	"github.com/tsaarni/teletap/internal/recording"
	"github.com/tsaarni/teletap/internal/resource"
	"github.com/tsaarni/teletap/internal/trace"
)

//go:embed openapi.yaml
var openapi []byte

// Server holds the agent components behind the HTTP API.
type Server struct {
	Pods         *pods.Resolver
	Faults       *fault.Manager
	Recordings   *recording.Manager
	Tracer       *trace.Tracer
	Profiler     *profile.Profiler
	GoTLS        *gotls.Prober
	Events       *event.Hub
	TracingError string
	GoTLSError   string
	ProfileError string
	Version      string
}

// Handler returns the HTTP handler serving all API routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for pattern, h := range s.routes() {
		mux.HandleFunc(pattern, h)
	}
	return logRequests(mux)
}

func (s *Server) routes() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"GET /{$}":              s.info,
		"GET /openapi.yaml":     serveOpenAPI,
		"GET /pods":             s.listPods,
		"GET /services":         s.listServices,
		"GET /faults":           s.listFaults,
		"PUT /faults":           s.replaceFaults,
		"DELETE /faults":        s.clearFaults,
		"GET /faults/{name}":    s.getFault,
		"PUT /faults/{name}":    s.putFault,
		"DELETE /faults/{name}": s.deleteFault,
		"POST /kill":            s.kill,
		"GET /pcap":             s.pcap,
		"GET /sockets":          s.sockets,
		"GET /conntrack":        s.conntrack,
		"DELETE /conntrack":     s.conntrack,
		"GET /events":           s.events,
		"GET /stats":            s.stats,
		"GET /profile":          s.profile,

		"GET /recordings":                s.listRecordings,
		"DELETE /recordings":             s.clearRecordings,
		"GET /recordings/{name}":         s.getRecording,
		"PUT /recordings/{name}":         s.putRecording,
		"DELETE /recordings/{name}":      s.deleteRecording,
		"GET /recordings/{name}/samples": s.listSamples,
		"GET /recordings/{name}/summary": s.getSummary,

		"GET " + filesPath:    s.getFile,
		"PUT " + filesPath:    s.putFile,
		"PATCH " + filesPath:  s.patchFile,
		"DELETE " + filesPath: s.deleteFile,
	}
}

func serveOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(openapi)
}

// Info is the response of the root endpoint.
type Info struct {
	Node     string   `json:"node"`
	Version  string   `json:"version"`
	Kernel   string   `json:"kernel"`
	Features Features `json:"features"`
}

// Features reports which optional features are available on this node. Socket owners and process
// events are parts of tracing that can fail on their own.
type Features struct {
	Tracing            bool   `json:"tracing"`
	TracingError       string `json:"tracing_error,omitempty"`
	SocketOwners       bool   `json:"socket_owners"`
	SocketOwnersError  string `json:"socket_owners_error,omitempty"`
	ProcessEvents      bool   `json:"process_events"`
	ProcessEventsError string `json:"process_events_error,omitempty"`
	Profile            bool   `json:"profile"`
	ProfileError       string `json:"profile_error,omitempty"`
}

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	f := Features{
		Tracing: s.Tracer != nil, TracingError: s.TracingError,
		Profile: s.Profiler != nil, ProfileError: s.ProfileError,
	}
	f.SocketOwners, f.SocketOwnersError = s.tracingPart((*trace.Tracer).OwnersError)
	f.ProcessEvents, f.ProcessEventsError = s.tracingPart((*trace.Tracer).ProcessError)
	writeJSON(w, 200, Info{Node: s.Pods.Node, Version: s.Version, Kernel: inspect.KernelRelease(), Features: f})
}

// tracingPart reports whether a part of tracing works, and why not.
func (s *Server) tracingPart(failed func(*trace.Tracer) error) (bool, string) {
	if s.Tracer == nil {
		return false, "tracing is unavailable"
	}
	if err := failed(s.Tracer); err != nil {
		return false, err.Error()
	}
	return true, ""
}

func (s *Server) listPods(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Pods.List(r.Context())
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if sel := r.URL.Query()["pods"]; len(sel) > 0 {
		sels, err := pods.ParseSelectors(sel)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		if ps, err = s.Pods.Local(r.Context(), sels, ps); err != nil {
			writeErr(w, 400, err)
			return
		}
	}
	writeJSON(w, 200, ps)
}

func (s *Server) listServices(w http.ResponseWriter, r *http.Request) {
	sels, err := pods.ParseSelectors(r.URL.Query()["services"])
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	svcs, err := s.Pods.Services(r.Context(), sels)
	if err != nil {
		code := 400
		if errors.Is(err, pods.ErrKubeUnavailable) {
			code = 501
		}
		writeErr(w, code, err)
		return
	}
	writeJSON(w, 200, svcs)
}

func (s *Server) listFaults(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.Faults.List())
}

func (s *Server) getFault(w http.ResponseWriter, r *http.Request) {
	f, ok := s.Faults.Get(r.PathValue("name"))
	if !ok {
		writeErr(w, 404, fmt.Errorf("fault %q not found", r.PathValue("name")))
		return
	}
	writeJSON(w, 200, f)
}

func (s *Server) putFault(w http.ResponseWriter, r *http.Request) {
	var spec fault.Spec
	if !decode(w, r, &spec) {
		return
	}
	name := r.PathValue("name")
	if spec.Name != "" && spec.Name != name {
		writeErr(w, 400, fmt.Errorf("name %q in body does not match path", spec.Name))
		return
	}
	spec.Name = name
	f, err := s.Faults.Put(spec)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, f)
}

func (s *Server) replaceFaults(w http.ResponseWriter, r *http.Request) {
	var specs []fault.Spec
	if !decode(w, r, &specs) {
		return
	}
	faults, err := s.Faults.Replace(specs)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, faults)
}

func (s *Server) deleteFault(w http.ResponseWriter, r *http.Request) {
	f, ok := s.Faults.Delete(r.PathValue("name"))
	if !ok {
		writeErr(w, 404, fmt.Errorf("fault %q not found", r.PathValue("name")))
		return
	}
	writeJSON(w, 200, f)
}

func (s *Server) clearFaults(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.Faults.Clear())
}

func (s *Server) kill(w http.ResponseWriter, r *http.Request) {
	var req fault.KillRequest
	if !decode(w, r, &req) {
		return
	}
	killed, err := s.Faults.Kill(r.Context(), req)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, killed)
}

func (s *Server) pcap(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format, err := inspect.ParseFormat(q.Get("format"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	opts := inspect.StreamOptions{Format: format, Snaplen: inspect.MaxSnaplen}
	tlsKeys, err := tlsKeysParam(q.Get("tls_keys"), format)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	pod, err := s.Pods.One(r.Context(), q.Get("pod"))
	if err != nil {
		code := 400
		if errors.Is(err, pods.ErrNoMatch) {
			code = 404
		}
		writeErr(w, code, err)
		return
	}
	mt, err := s.Pods.MatchQuery(r.Context(), q["peers"], q["ports"])
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	flt, err := inspect.NewFilter(mt, q.Get("proto"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if v := q.Get("snaplen"); v != "" {
		opts.Snaplen, err = strconv.Atoi(v)
		if err != nil || opts.Snaplen < 1 || opts.Snaplen > inspect.MaxSnaplen {
			writeErr(w, 400, fmt.Errorf("invalid snaplen %q: 1..%d", v, inspect.MaxSnaplen))
			return
		}
	}
	opts.Count, _ = strconv.Atoi(q.Get("count"))
	ctx, cancel, err := withDuration(r.Context(), q.Get("duration_s"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	defer cancel()
	c, err := inspect.OpenCapture(pod)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	defer c.Close()
	if opts.Format == inspect.FormatPcapng {
		opts.Node, opts.Version, opts.Request = s.Pods.Node, s.Version, queryText(r.URL.RawQuery)
		opts.Annotators = s.annotators(ctx, pod, tlsKeys)
	}
	slog.Info("capture started", "pod", pod.Ref(), "query", r.URL.RawQuery, "rcvbuf", c.RcvBuf)
	w.Header().Set("Content-Type", opts.Format.ContentType())
	w.WriteHeader(200)
	rc := http.NewResponseController(w)
	stopDeadline := context.AfterFunc(ctx, func() { rc.SetWriteDeadline(time.Now().Add(2 * time.Second)) })
	defer stopDeadline()
	if err := c.Stream(ctx, w, flusher(w), flt, opts); err != nil {
		slog.Error("capture failed", "pod", pod.Ref(), "err", err)
	}
}

func tlsKeysParam(v string, f inspect.Format) (bool, error) {
	if v == "" {
		return false, nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid tls_keys %q", v)
	}
	if on && f != inspect.FormatPcapng {
		return false, errors.New("tls_keys needs format=pcapng")
	}
	return on, nil
}

func (s *Server) annotators(ctx context.Context, pod *pods.Pod, tlsKeys bool) []inspect.Annotator {
	ref := pod.Ref()
	as := []inspect.Annotator{
		s.faultAnnotator(ref),
		s.eventAnnotator(ref),
		{Name: s.Pods.NameOf},
		inspect.NAT(s.Pods.IsClusterIP, s.Pods.NameOf),
	}
	owner, why := s.flowOwner(ctx, pod)
	if owner != nil {
		as = append(as, processComments(owner))
	}
	if tlsKeys {
		as = append(as, s.tlsKeysAnnotator(pod, owner, why))
	}
	return as
}

// tlsKeysAnnotator takes TLS keys from the pod's Go programs, probing those it starts during the
// capture, and from the SSLKEYLOGFILE of the sockets' owners.
func (s *Server) tlsKeysAnnotator(
	pod *pods.Pod, owner func(proto uint8, local, remote netip.AddrPort) (inspect.Process, bool), why string,
) inspect.Annotator {
	if s.Tracer == nil {
		return inspect.Annotator{Start: func() []string {
			return []string{"TLS keys: none in this capture, tracing is unavailable: " + s.TracingError}
		}}
	}
	src := inspect.TLSKeySources{Owner: owner, OwnerWhy: why, GoWhy: s.GoTLSError}
	var sess *gotls.Session
	if s.GoTLS != nil {
		var err error
		if sess, err = s.GoTLS.Start(pod.PID); err != nil {
			src.GoWhy = err.Error()
		} else {
			src.Go = sess
		}
	}
	a := inspect.TLSKeys(src)
	if sess == nil {
		return a
	}
	events, ref, closeKeys := s.Events.Subscribe(), pod.Ref(), a.Close
	a.Events = func(ctx context.Context, _ chan<- inspect.Note) {
		for {
			select {
			case <-ctx.Done():
				return
			case e := <-events:
				if e.Pod == ref && e.EventName == event.ProcessExec {
					sess.Probe(e.PID)
				}
			}
		}
	}
	a.Close = func() {
		s.Events.Unsubscribe(events)
		sess.Close()
		closeKeys()
	}
	return a
}

const faultChangesNote = "Injected faults are systemd journal entries (TELETAP_EVENT_NAME=fault.*): one per " +
	"fault active at the start (fault.active), changes during the capture between the packets " +
	"(fault.installed, fault.updated, fault.removed, fault.expired), and the counters at the end " +
	"(fault.counters). TELETAP_FAULT_SPEC is the " +
	"fault as JSON, as in the API. TELETAP_FAULT_COUNTERS is JSON with the totals since the fault " +
	"was created: matched, connections and answered count all pods of the fault on this node, " +
	"installs only this pod."

func (s *Server) faultAnnotator(ref string) inspect.Annotator {
	changes := s.Faults.Subscribe()
	var start []inspect.CounterGroup
	var atStart, atEnd []*fault.Fault
	return inspect.Annotator{
		Start: func() []string {
			all := s.Faults.List()
			start = faultCounters(all, ref)
			atStart = podFaults(all, ref)
			lines := faultLines(all, ref)
			if len(lines) == 0 {
				lines = []string{"injected faults at start: none"}
			}
			return append(lines, faultChangesNote)
		},
		StartNotes: func() []inspect.Note {
			var notes []inspect.Note
			for _, f := range atStart {
				n := faultNote(time.Now(), "active", f, ref)
				addFaultCounters(&n, f, ref)
				notes = append(notes, n)
			}
			return notes
		},
		Events: func(ctx context.Context, out chan<- inspect.Note) {
			forward(ctx, changes, out, func(c fault.Change) (inspect.Note, bool) {
				return faultChangeNote(c, ref), slices.Contains(c.Pods, ref)
			})
		},
		EndNotes: func() []inspect.Note {
			atEnd = podFaults(s.Faults.List(), ref)
			return faultCounterNotes(start, atEnd, ref)
		},
		End: func() []string {
			if atEnd == nil {
				atEnd = podFaults(s.Faults.List(), ref)
			}
			return inspect.CounterDeltas(start, faultCounters(atEnd, ref))
		},
		Close: func() { s.Faults.Unsubscribe(changes) },
	}
}

// faultCounterNotes returns a counters event for each fault at the end of a capture. The message has the
// changes since the start, as in the final statistics comments.
func faultCounterNotes(start []inspect.CounterGroup, atEnd []*fault.Fault, ref string) []inspect.Note {
	before := map[string]inspect.CounterGroup{}
	for _, g := range start {
		before[g.Name] = g
	}
	var notes []inspect.Note
	for _, f := range atEnd {
		if f.Status.Network == nil {
			continue
		}
		end := faultCounters([]*fault.Fault{f}, ref)
		var was []inspect.CounterGroup
		if g, ok := before[end[0].Name]; ok {
			was = []inspect.CounterGroup{g}
		}
		n := faultNote(time.Now(), "counters", f, ref)
		n.Message = strings.Join(inspect.CounterDeltas(was, end), "; ")
		addFaultCounters(&n, f, ref)
		notes = append(notes, n)
	}
	return notes
}

const eventsNote = "Container events (start, exit, OOM kill) and threshold events of recordings " +
	"are systemd journal entries between the packets (Wireshark display filter: systemd_journal). " +
	"Events are written as they arrive, so they can be slightly out of order with the packets."

const tcpEventsNote = "TCP events (connects, retransmits, resets, kernel drops) are journal entries too. " +
	"Other TCP state changes are left out: the TCP flags of the packets show them. Event times are the " +
	"kernel's monotonic clock, converted to wall clock when teletap started, and packet times the " +
	"realtime clock: expect small skew."

func (s *Server) eventAnnotator(ref string) inspect.Annotator {
	events := s.Events.Subscribe()
	var start []inspect.CounterGroup
	counters := func() []inspect.CounterGroup {
		if s.Tracer == nil {
			return nil
		}
		return tracerCounters(s.Tracer.Counters(map[string]bool{ref: true}))
	}
	return inspect.Annotator{
		Start: func() []string {
			start = counters()
			if s.Tracer == nil {
				return []string{eventsNote, "TCP events and process comments: not recorded, tracing is unavailable: " + s.TracingError}
			}
			return []string{eventsNote, tcpEventsNote}
		},
		Events: func(ctx context.Context, out chan<- inspect.Note) {
			forward(ctx, events, out, func(e *event.Event) (inspect.Note, bool) {
				// syscall.error flows only while an /events stream asks for it.
				// tcp.state is most TCP events, and the packets' TCP flags show it.
				if e.Pod != ref || e.EventName == event.SyscallError || e.EventName == event.TCPState {
					return inspect.Note{}, false
				}
				return eventNote(e), true
			})
		},
		End:   func() []string { return inspect.CounterDeltas(start, counters()) },
		Close: func() { s.Events.Unsubscribe(events) },
	}
}

func forward[T any](ctx context.Context, in <-chan T, out chan<- inspect.Note, note func(T) (inspect.Note, bool)) {
	for {
		select {
		case <-ctx.Done():
			return
		case v := <-in:
			n, ok := note(v)
			if !ok {
				continue
			}
			select {
			case out <- n:
			case <-ctx.Done():
				return
			}
		}
	}
}

const processNote = "The first packet of each TCP or UDP flow seen in the capture may have a " +
	"comment with the pod's process owning the socket, recorded when the connection started or " +
	"the socket was bound, or for sockets already open when teletap started, a process holding " +
	"it then (Wireshark display filter: frame.comment)."

func processComments(owner func(proto uint8, local, remote netip.AddrPort) (inspect.Process, bool)) inspect.Annotator {
	return inspect.Annotator{
		Start: func() []string { return []string{processNote} },
		Flow: func(f inspect.Flow) ([]string, bool) {
			local, remote := f.Dst, f.Src
			if f.Out {
				local, remote = f.Src, f.Dst
			}
			if p, ok := owner(f.Proto, local, remote); ok {
				return []string{p.String()}, false
			}
			return nil, false
		},
	}
}

func (s *Server) flowOwner(
	ctx context.Context, pod *pods.Pod,
) (func(proto uint8, local, remote netip.AddrPort) (inspect.Process, bool), string) {
	switch {
	case s.Tracer == nil:
		return nil, "tracing is unavailable: " + s.TracingError
	case s.Tracer.OwnersError() != nil:
		return nil, "socket owners are not traced on this node: " + s.Tracer.OwnersError().Error()
	case pod.HostNetwork:
		return nil, "not looked up for hostNetwork pods"
	}
	ns, err := trace.Netns(pod.PID)
	if err != nil {
		return nil, "the pod's network namespace is unknown: " + err.Error()
	}
	containers := func() pods.ContainerSet { return s.Pods.Containers(ctx, pod.Sandbox) }
	names := pods.NewCgroupNames(pod.PID, containers)
	return func(proto uint8, local, remote netip.AddrPort) (inspect.Process, bool) {
		o, ok := s.Tracer.Owner(ns, proto, local, remote)
		if !ok {
			return inspect.Process{}, false
		}
		return inspect.Process{PID: o.PID, Comm: o.Comm, Container: names.Name(o.CgroupID)}, true
	}, ""
}

func eventNote(e *event.Event) inspect.Note {
	n := inspect.Note{Time: e.Time, Proto: e.Transport, Src: e.Source(), Dst: e.Destination()}
	n.Message = eventMessage(e)
	add := func(name, v string) {
		if v != "" {
			n.Fields = append(n.Fields, pcapng.Field{Name: name, Value: v})
		}
	}
	port := func(p uint16) string {
		if p == 0 {
			return ""
		}
		return strconv.Itoa(int(p))
	}
	add(inspect.FieldEventName, e.EventName)
	add(inspect.FieldTransport, e.Transport)
	add(inspect.FieldSrcAddress, e.SrcAddress)
	add(inspect.FieldSrcPort, port(e.SrcPort))
	add(inspect.FieldDstAddress, e.DstAddress)
	add(inspect.FieldDstPort, port(e.DstPort))
	add(inspect.FieldCommunityID, e.CommunityID)
	add(inspect.FieldTCPState, e.TCPState)
	if e.EventName == event.TCPConnect || e.EventName == event.ThreadResumed {
		add(inspect.FieldDurationMs, strconv.FormatFloat(e.DurationMs, 'f', 3, 64))
	}
	add(inspect.FieldDropReason, e.DropReason)
	add(inspect.FieldContainer, e.Container)
	if e.PID != 0 {
		add(inspect.FieldPID, strconv.Itoa(e.PID))
	}
	if e.TID != 0 {
		add(inspect.FieldTID, strconv.Itoa(e.TID))
	}
	if e.ParentPID != 0 {
		add(inspect.FieldParentPID, strconv.Itoa(e.ParentPID))
	}
	add(inspect.FieldCommand, e.Command)
	add(inspect.FieldExecutable, e.Executable)
	for _, a := range e.Args {
		// Repeated, one per argument; an empty argument is kept so that positions stay right.
		n.Fields = append(n.Fields, pcapng.Field{Name: inspect.FieldArgs, Value: a})
	}
	if e.ExitCode != nil {
		add(inspect.FieldExitCode, strconv.Itoa(*e.ExitCode))
	}
	add(inspect.FieldSignal, e.Signal)
	add(inspect.FieldSyscall, e.Syscall)
	add(inspect.FieldPath, e.Path)
	add(inspect.FieldFaultName, e.FaultName)
	add(inspect.FieldReason, e.Reason)
	add(inspect.FieldRecordingName, e.RecordingName)
	add(inspect.FieldThresholdName, e.ThresholdName)
	add(inspect.FieldMetric, e.Metric)
	add(inspect.FieldMetricValue, number(e.MetricValue))
	add(inspect.FieldThresholdValue, number(e.ThresholdValue))
	return n
}

// number formats v in the shortest form, or "" if v is nil.
func number(v *float64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(*v, 'f', -1, 64)
}

var dropHints = map[string]string{
	"QDISC_DROP":     "netem loss or full queue",
	"NETFILTER_DROP": "firewall rule",
	"NO_SOCKET":      "no socket for the port",
}

func eventMessage(e *event.Event) string {
	if !e.Network() {
		return otherEventMessage(e)
	}
	conn := endpointText(e.SrcAddress, e.SrcPort) + " -> " + endpointText(e.DstAddress, e.DstPort)
	switch e.EventName {
	case event.TCPConnect:
		return "TCP connected " + conn + " in " + strconv.FormatFloat(e.DurationMs, 'f', 1, 64) + " ms"
	case event.TCPRetransmit:
		return "TCP retransmit " + conn + inState(e.TCPState)
	case event.TCPResetSent:
		return "TCP RST sent " + conn + inState(e.TCPState)
	case event.TCPResetReceived:
		return "TCP RST received " + conn + inState(e.TCPState)
	case event.SkbDrop:
		msg := "kernel drop " + strings.ToUpper(e.Transport) + " " + conn + ": " + e.DropReason
		if h, ok := dropHints[e.DropReason]; ok {
			msg += " (" + h + ")"
		}
		return msg
	}
	return e.EventName + " " + e.Transport + " " + conn + inState(e.TCPState)
}

// otherEventMessage returns the message of a container, process or threshold event.
func otherEventMessage(e *event.Event) string {
	switch e.EventName {
	case event.ProcessExec:
		args := strings.Join(e.Args, " ")
		if args == "" {
			args = e.Executable
		}
		return "process exec " + e.Command + " pid " + strconv.Itoa(e.PID) + ": " + args
	case event.ProcessExit:
		msg := "process exit " + e.Command + " pid " + strconv.Itoa(e.PID)
		if e.Signal != "" {
			return msg + ": killed by " + e.Signal
		}
		if e.ExitCode != nil {
			msg += " with code " + strconv.Itoa(*e.ExitCode)
		}
		return msg
	case event.SyscallError:
		return "syscall " + e.Syscall + " failed: " + e.Errno + " (" + e.Command + " pid " + strconv.Itoa(e.PID) + ")"
	case event.ThreadHeld, event.ThreadResumed:
		msg := strings.Replace(e.EventName, ".", " ", 1) + " " + e.Command + " tid " + strconv.Itoa(e.TID) + " at " +
			strings.TrimSpace(e.Syscall+" "+e.Path)
		if e.EventName == event.ThreadResumed {
			msg += " after " + strconv.FormatFloat(e.DurationMs, 'f', 1, 64) + " ms"
		}
		return msg + " (fault " + e.FaultName + ")"
	case event.ContainerStart:
		msg := "container " + e.Container + " started"
		if e.PID != 0 {
			msg += ", pid " + strconv.Itoa(e.PID)
		}
		return msg
	case event.ContainerExit:
		msg := "container " + e.Container + " exited"
		if e.ExitCode != nil {
			msg += " with code " + strconv.Itoa(*e.ExitCode)
		}
		if e.Reason != "" {
			msg += ": " + e.Reason
		}
		return msg
	case event.ContainerOOMKill:
		msg := "OOM killer killed a process in container " + e.Container
		if e.Command != "" {
			msg += ": " + e.Command
		}
		if e.PID != 0 {
			msg += " pid " + strconv.Itoa(e.PID)
		}
		return msg
	case event.ThresholdCrossed, event.ThresholdCleared:
		cmp := ", threshold"
		if e.EventName == event.ThresholdCrossed && e.MetricValue != nil && e.ThresholdValue != nil {
			cmp = " >"
			if *e.MetricValue < *e.ThresholdValue {
				cmp = " <"
			}
		}
		verb := strings.TrimPrefix(e.EventName, "threshold.")
		return "threshold " + e.ThresholdName + " " + verb + ": " + e.Metric + " " + number(e.MetricValue) + cmp + " " +
			number(e.ThresholdValue) + " (recording " + e.RecordingName + ")"
	}
	return e.EventName
}

// endpointText formats an address and port as ip:port, the address alone without a port, or * without
// an address.
func endpointText(addr string, port uint16) string {
	switch {
	case addr == "":
		return "*"
	case port == 0:
		return addr
	}
	return net.JoinHostPort(addr, strconv.Itoa(int(port)))
}

func inState(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

func faultNote(t time.Time, kind string, f *fault.Fault, ref string) inspect.Note {
	spec, _ := json.Marshal(f.Spec)
	return inspect.Note{
		Time:    t,
		Message: "injected fault " + f.Name + " " + kind + ": " + faultDetail(f, ref),
		Fields: []pcapng.Field{
			{Name: inspect.FieldEventName, Value: "fault." + kind},
			{Name: inspect.FieldFaultName, Value: f.Name},
			{Name: inspect.FieldFaultSpec, Value: string(spec)},
		},
	}
}

// faultChangeNote returns the event of a fault change. A removed or expired fault gets its final counters,
// as it will have no counters event at the end.
func faultChangeNote(c fault.Change, ref string) inspect.Note {
	n := faultNote(c.Time, c.Kind, c.Fault, ref)
	if c.Kind == "removed" || c.Kind == "expired" {
		addFaultCounters(&n, c.Fault, ref)
	}
	return n
}

// faultCountersJSON is the TELETAP_FAULT_COUNTERS field: the fault's totals on this node and the
// installs on one pod.
type faultCountersJSON struct {
	Matched     uint64          `json:"matched"`
	Connections uint64          `json:"connections"`
	Answered    uint64          `json:"answered"`
	Installs    []fault.Install `json:"installs"`
}

// syscallCountersJSON is the TELETAP_FAULT_COUNTERS field of a syscall fault: its calls in one pod.
type syscallCountersJSON struct {
	Failed  uint64 `json:"failed"`
	Delayed uint64 `json:"delayed"`
	Held    uint64 `json:"held"`
}

// addFaultCounters adds the TELETAP_FAULT_COUNTERS field to a note of a network or syscall fault. Cgroup
// faults have no counters.
func addFaultCounters(n *inspect.Note, f *fault.Fault, ref string) {
	if f.Action.Syscall != nil {
		b, _ := json.Marshal(syscallCounts(f, ref))
		n.Fields = append(n.Fields, pcapng.Field{Name: inspect.FieldFaultCounters, Value: string(b)})
		return
	}
	st := f.Status.Network
	if st == nil {
		return
	}
	c := faultCountersJSON{Matched: st.Matched, Connections: st.Connections, Answered: st.Answered, Installs: []fault.Install{}}
	for _, in := range st.Installs {
		if in.Pod == ref {
			c.Installs = append(c.Installs, in)
		}
	}
	b, _ := json.Marshal(c)
	n.Fields = append(n.Fields, pcapng.Field{Name: inspect.FieldFaultCounters, Value: string(b)})
}

// syscallCounts sums the calls a syscall fault failed, delayed and held in the processes of one pod.
func syscallCounts(f *fault.Fault, ref string) syscallCountersJSON {
	var c syscallCountersJSON
	for _, p := range f.Status.Syscalls {
		if p.Pod == ref {
			c.Failed += p.Failed
			c.Delayed += p.Delayed
			c.Held += p.Held
		}
	}
	return c
}

func podFaults(all []*fault.Fault, ref string) []*fault.Fault {
	var out []*fault.Fault
	for _, f := range all {
		if slices.Contains(f.Status.Pods, ref) {
			out = append(out, f)
		}
	}
	return out
}

func faultLines(all []*fault.Fault, ref string) []string {
	var lines []string
	for _, f := range podFaults(all, ref) {
		lines = append(lines, "injected fault "+f.Name+": "+faultDetail(f, ref))
	}
	return lines
}

// faultDetail describes a fault for one pod: its summary, where it is installed or what it sets on the
// pod's containers, and its error.
func faultDetail(f *fault.Fault, ref string) string {
	line := f.Summary()
	var where, sets, traces []string
	if st := f.Status.Network; st != nil {
		for _, in := range st.Installs {
			if in.Pod == ref {
				where = append(where, in.Direction+" "+in.Interface)
			}
		}
	}
	for _, c := range f.Status.Cgroups {
		switch {
		case c.Pod != ref:
		case c.HeldBy != "":
			sets = append(sets, c.Container+" "+c.File+" held by "+c.HeldBy)
		default:
			sets = append(sets, c.Container+" "+c.File+"="+c.Value)
		}
	}
	for _, p := range f.Status.Syscalls {
		switch {
		case p.Pod != ref, p.Ended:
		case p.Error != "":
			traces = append(traces, fmt.Sprintf("%s %s pid %d: %s", p.Container, p.Command, p.PID, p.Error))
		default:
			traces = append(traces, fmt.Sprintf("%s %s pid %d", p.Container, p.Command, p.PID))
		}
	}
	if len(where) > 0 {
		line += "; installed " + strings.Join(where, ", ")
	}
	if len(traces) > 0 {
		line += "; traces " + strings.Join(traces, ", ")
	}
	if len(sets) > 0 {
		line += "; sets " + strings.Join(sets, ", ")
	}
	if f.Status.Error != "" {
		line += "; error: " + f.Status.Error
	}
	return line
}

func faultCounters(all []*fault.Fault, ref string) []inspect.CounterGroup {
	var gs []inspect.CounterGroup
	for _, f := range podFaults(all, ref) {
		if f.Action.Syscall != nil {
			c := syscallCounts(f, ref)
			gs = append(gs, inspect.CounterGroup{Name: "injected fault " + f.Name, Tracked: true, Counters: []inspect.Counter{
				{Name: "calls failed", Value: c.Failed}, {Name: "calls delayed", Value: c.Delayed},
				{Name: "calls held", Value: c.Held},
			}})
			continue
		}
		st := f.Status.Network
		if st == nil {
			continue
		}
		g := inspect.CounterGroup{Name: "injected fault " + f.Name, Tracked: true}
		add := func(name string, v uint64) {
			g.Counters = append(g.Counters, inspect.Counter{Name: name, Value: v})
		}
		scope := ""
		if len(f.Status.Pods) > 1 {
			scope = " (all pods)"
		}
		add("matched"+scope, st.Matched)
		for _, in := range st.Installs {
			if in.Pod != ref {
				continue
			}
			at := in.Direction + " " + in.Interface
			switch {
			case in.Interface == "connect":
				add("connections redirected", in.Packets)
			case f.Action.Netem != nil:
				add("netem "+at+" sent", in.Packets)
				add("netem "+at+" dropped", in.Drops)
			case f.Action.Reject:
				add(at+" rejected", in.Packets)
			default:
				add(at+" packets", in.Packets)
			}
		}
		add("connections"+scope, st.Connections)
		add("answered"+scope, st.Answered)
		gs = append(gs, g)
	}
	return gs
}

func tracerCounters(cs []trace.Counters) []inspect.CounterGroup {
	var gs []inspect.CounterGroup
	for _, c := range cs {
		ev := inspect.CounterGroup{Name: "tcp events", Counters: []inspect.Counter{
			{Name: "connects", Value: c.Connects},
			{Name: "retransmits", Value: c.Retransmits},
			{Name: "resets_sent", Value: c.ResetsSent},
			{Name: "resets_received", Value: c.ResetsReceived},
		}}
		drops := inspect.CounterGroup{Name: "kernel drops"}
		for _, reason := range slices.Sorted(maps.Keys(c.Drops)) {
			name := reason
			if reason == "PACKET_SOCK_ERROR" {
				name += " (capture sockets, incl. this one)"
			}
			drops.Counters = append(drops.Counters, inspect.Counter{Name: name, Value: c.Drops[reason]})
		}
		gs = append(gs, ev, drops)
	}
	return gs
}

func queryText(raw string) string {
	var parts []string
	for p := range strings.SplitSeq(raw, "&") {
		if u, err := url.QueryUnescape(p); err == nil {
			p = u
		}
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " ")
}

func (s *Server) sockets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ps, mt, err := s.selection(r.Context(), q)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	rows, err := inspect.Sockets(r.Context(), s.Pods, ps, mt, q.Get("proto"), q["states"])
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, rows)
}

func (s *Server) conntrack(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ps, mt, err := s.selection(r.Context(), q)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	onlyPods := len(q["pods"]) > 0
	if onlyPods && len(ps) == 0 {
		writeJSON(w, 200, []inspect.ConntrackRow{})
		return
	}
	rows, err := inspect.Conntrack(ps, onlyPods, mt, r.Method == http.MethodDelete)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, rows)
}

func (s *Server) selection(ctx context.Context, q url.Values) ([]*pods.Pod, pods.Match, error) {
	sel := pods.Selection{Pods: q["pods"], Peers: q["peers"]}
	for _, p := range q["ports"] {
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil || v == 0 {
			return nil, pods.Match{}, fmt.Errorf("invalid port %q", p)
		}
		sel.Ports = append(sel.Ports, uint16(v))
	}
	if err := sel.Validate(); err != nil {
		return nil, pods.Match{}, err
	}
	local, err := s.Pods.List(ctx)
	if err != nil {
		return nil, pods.Match{}, err
	}
	ps, mt, err := s.Pods.Resolve(ctx, sel, local)
	if err != nil {
		return nil, pods.Match{}, err
	}
	hostNet := func(p *pods.Pod) bool { return p.HostNetwork }
	return slices.DeleteFunc(slices.Clone(ps), hostNet), mt, nil
}

// events streams the events of the selected pods as JSON lines. Selectors are resolved at the start, and
// again when a container of an unknown pod starts. syscall.error is traced only while a stream asks for it.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	_, mt, err := s.selection(r.Context(), q)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	// selection drops host-network pods, but their container and threshold events are wanted.
	podSet, err := s.localPodSet(r.Context(), q["pods"])
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	f := eventFilter{pods: podSet, names: map[string]bool{}, containers: q["containers"], match: mt}
	if err := resource.ValidatePatterns(f.containers); err != nil {
		writeErr(w, 400, err)
		return
	}
	for _, n := range q["event_names"] {
		f.names[n] = true
	}
	if err := s.unavailableEvents(q["event_names"]); err != nil {
		writeErr(w, 501, err)
		return
	}
	ctx, cancel, err := withDuration(r.Context(), q.Get("duration_s"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	defer cancel()
	if !f.names[event.SyscallError] && (len(q["syscalls"]) > 0 || len(q["errnos"]) > 0) {
		writeErr(w, 400, errors.New("syscalls and errnos need syscall.error in event_names"))
		return
	}
	if f.names[event.SyscallError] {
		stop, code, err := s.traceSyscalls(&f, q)
		if err != nil {
			writeErr(w, code, err)
			return
		}
		defer stop()
	}

	ch := s.Events.Subscribe()
	defer s.Events.Unsubscribe(ch)
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(200)
	flush := flusher(w)
	flush()
	enc := json.NewEncoder(w)
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-ch:
			if f.pods != nil && !f.pods[e.Pod] && e.EventName == event.ContainerStart {
				// A new pod may match: the selectors were resolved when the stream started.
				if set, err := s.localPodSet(ctx, q["pods"]); err == nil {
					f.pods = set
				}
			}
			if !f.keep(e) {
				continue
			}
			if enc.Encode(e) != nil {
				return
			}
			flush()
		}
	}
}

// unavailableEvents returns an error for the first event name this node cannot send, so that a stream
// asking for it does not wait for nothing.
func (s *Server) unavailableEvents(names []string) error {
	for _, n := range names {
		process := n == event.ProcessExec || n == event.ProcessExit
		switch {
		case s.Tracer == nil && (process || networkEvents[n]):
			return fmt.Errorf("%s needs tracing, unavailable on this node: %s", n, s.TracingError)
		case process && s.Tracer != nil && s.Tracer.ProcessError() != nil:
			return fmt.Errorf("%s: process events are unavailable on this node: %v", n, s.Tracer.ProcessError())
		}
	}
	return nil
}

var networkEvents = map[string]bool{
	event.TCPConnect: true, event.TCPState: true, event.TCPRetransmit: true,
	event.TCPResetSent: true, event.TCPResetReceived: true, event.SkbDrop: true,
}

// traceSyscalls starts syscall.error events for f's filter from q. Without tracing only the errors of
// syscall faults come. On error it returns the HTTP status.
func (s *Server) traceSyscalls(f *eventFilter, q url.Values) (stop func(), code int, err error) {
	if f.syscalls, err = trace.NewSyscallFilter(q["syscalls"], q["errnos"]); err != nil {
		return nil, 400, err
	}
	if s.Tracer == nil {
		return func() {}, 0, nil
	}
	if stop, err = s.Tracer.TraceSyscalls(f.syscalls); err != nil {
		return nil, 501, err
	}
	return stop, 0, nil
}

// localPodSet returns the refs of the local pods matching sels, host-network pods included, or nil
// without sels.
func (s *Server) localPodSet(ctx context.Context, sels []string) (map[string]bool, error) {
	if len(sels) == 0 {
		return nil, nil
	}
	parsed, err := pods.ParseSelectors(sels)
	if err != nil {
		return nil, err
	}
	local, err := s.Pods.List(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := s.Pods.Local(ctx, parsed, local)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, p := range ps {
		set[p.Ref()] = true
	}
	return set, nil
}

// eventFilter selects the events of /events. Nil pods and empty names or containers keep all.
type eventFilter struct {
	pods       map[string]bool
	names      map[string]bool
	containers []string
	match      pods.Match
	// syscalls is set when syscall.error is asked for: it is left out by default.
	syscalls *trace.SyscallFilter
}

func (f *eventFilter) keep(e *event.Event) bool {
	switch {
	case f.pods != nil && !f.pods[e.Pod], len(f.names) > 0 && !f.names[e.EventName]:
		return false
	case len(f.containers) > 0 && e.Container != "" && !resource.MatchAny(f.containers, e.Container):
		return false
	case e.EventName == event.SyscallError:
		return f.syscalls != nil && f.syscalls.Keep(e)
	case e.Network():
		// Either end of a network event can be the peer.
		src, dst := e.Source().Addr().AsSlice(), e.Destination().Addr().AsSlice()
		return f.match.Matches(dst, e.SrcPort, e.DstPort) || f.match.Matches(src, e.SrcPort, e.DstPort)
	}
	return true
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, 400, fmt.Errorf("invalid request body: %w", err))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func flusher(w http.ResponseWriter) func() {
	if f, ok := w.(http.Flusher); ok {
		return f.Flush
	}
	return func() {}
}

func withDuration(ctx context.Context, v string) (context.Context, context.CancelFunc, error) {
	d := 0.0
	if v != "" {
		var err error
		if d, err = strconv.ParseFloat(v, 64); err != nil || d < 0 {
			return nil, nil, fmt.Errorf("invalid duration_s %q", v)
		}
	}
	if d == 0 {
		ctx, cancel := context.WithCancel(ctx)
		return ctx, cancel, nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(d*float64(time.Second)))
	return ctx, cancel, nil
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slog.Debug("request", "method", r.Method, "uri", r.URL.RequestURI())
		h.ServeHTTP(w, r)
	})
}
