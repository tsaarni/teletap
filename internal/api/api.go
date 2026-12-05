// Package api is teletap's REST API, one instance per node. Responses are
// JSON, /events JSON lines and /pcap pcapng (or pcap). Errors are
// {"error": "..."} with a 4xx/5xx status. openapi.yaml describes the API in
// full.
//
//	GET    /                node, version, kernel, features
//	GET    /openapi.yaml    this API in OpenAPI (openapi.yaml)
//	GET    /pods            pods on this node
//	GET    /services        Kubernetes Services (ClusterIPs, endpoints, ports)
//	GET    /faults          faults in order, with status on this node
//	PUT    /faults          replace all faults (ordered list of specs)
//	DELETE /faults          remove all faults, returns them
//	GET    /faults/{name}
//	PUT    /faults/{name}   create or update a fault (spec)
//	DELETE /faults/{name}   returns the removed fault
//	POST   /kill            reset TCP connections, or close them (fin): {pods, peers, ports, fin}
//	GET    /sockets         sockets of pods with owning process
//	GET    /conntrack       conntrack entries (Service NAT)
//	DELETE /conntrack       delete them
//	GET    /events          stream TCP events and packet drops
//	GET    /counters        per-pod event and drop totals
//	GET    /pcap            stream a pcapng (or format=pcap) of one pod's eth0
//
// Query parameters select the same way everywhere, each repeatable:
//
//	pods=SELECTOR    local pods (default: all with their own network)
//	peers=SELECTOR   the other end
//	ports=N          a port on either end
//	proto=tcp|udp|icmp|icmp6
//	duration=SEC     for streams: stop after SEC seconds (default 0 = until the client disconnects)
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

	"teletap/internal/fault"
	"teletap/internal/inspect"
	"teletap/internal/netinfo"
	"teletap/internal/pcapng"
	"teletap/internal/pods"
	"teletap/internal/trace"
)

//go:embed openapi.yaml
var openapi []byte

type Server struct {
	Pods         *pods.Resolver
	Faults       *fault.Manager
	Tracer       *trace.Tracer // nil when BPF tracing is unavailable
	TracingError string        // why tracing is unavailable
	Version      string
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for pattern, h := range s.routes() {
		mux.HandleFunc(pattern, h)
	}
	return logRequests(mux)
}

// routes are the API's endpoints, as described in openapi.yaml.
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
		"GET /counters":         s.counters,
	}
}

func serveOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(openapi)
}

// Info is what a node's teletap is and can do.
type Info struct {
	Node     string   `json:"node"`
	Version  string   `json:"version"`
	Kernel   string   `json:"kernel"`
	Features Features `json:"features"`
}

type Features struct {
	Tracing      bool   `json:"tracing"` // /events, /counters
	TracingError string `json:"tracing_error,omitempty"`
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, Info{
		Node:     s.Pods.Node,
		Version:  s.Version,
		Kernel:   inspect.KernelRelease(),
		Features: Features{Tracing: s.Tracer != nil, TracingError: s.TracingError},
	})
}

func (s *Server) listPods(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Pods.List(r.Context())
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, ps)
}

func (s *Server) listServices(w http.ResponseWriter, r *http.Request) {
	svcs, err := s.Pods.Services(r.Context(), r.URL.Query().Get("namespace"))
	if err != nil {
		code := 500
		if errors.Is(err, pods.ErrKubeUnavailable) {
			code = 501
		}
		writeErr(w, code, err)
		return
	}
	writeJSON(w, 200, svcs)
}

func (s *Server) listFaults(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) clearFaults(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Faults.Clear())
}

// kill resets the TCP connections of pods to peers: {pods, peers, ports}.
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

// pcap streams a pcapng (format=pcap: legacy pcap) of one pod's eth0.
// pod=SELECTOR must match exactly one pod on this node, 404 if none, as it may
// be on another node. peers, ports and proto filter the packets. count=N stops
// after N packets, snaplen=N keeps N bytes per packet. tls_keys=true (pcapng
// only) adds the TLS keys of the handshakes in the capture.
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
	ctx, cancel, err := withDuration(r.Context(), q.Get("duration"))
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
	// Once the capture is ending, a client that doesn't read gets 2 s to
	// take the rest, so a stalled connection can't hold the stream forever.
	rc := http.NewResponseController(w)
	stopDeadline := context.AfterFunc(ctx, func() { rc.SetWriteDeadline(time.Now().Add(2 * time.Second)) })
	defer stopDeadline()
	if err := c.Stream(ctx, w, flusher(w), flt, opts); err != nil {
		slog.Error("capture failed", "pod", pod.Ref(), "err", err)
	}
}

// tlsKeysParam parses tls_keys, which needs pcapng.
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

// annotators add the pod's faults, TCP events, peer names, Service NAT and
// socket owners to a pcapng capture, and with tlsKeys the TLS keys of its
// handshakes. The capture closes them.
func (s *Server) annotators(ctx context.Context, pod *pods.Pod, tlsKeys bool) []inspect.Annotator {
	ref := pod.Ref()
	as := []inspect.Annotator{
		s.faultAnnotator(ref),
		s.tracerAnnotator(ref),
		{Name: s.Pods.NameOf},
		inspect.NAT(s.Pods.IsClusterIP, s.Pods.NameOf), // its comments before the process
	}
	owner, why := s.flowOwner(ctx, pod)
	if owner != nil {
		as = append(as, processComments(owner))
	}
	if tlsKeys {
		as = append(as, tlsKeysAnnotator(owner, why))
	}
	return as
}

// tlsKeysAnnotator adds the TLS keys of the capture's handshakes, found
// through the sockets' owners, or tells why there are none.
func tlsKeysAnnotator(owner func(proto uint8, local, remote netip.AddrPort) (inspect.Process, bool), why string) inspect.Annotator {
	if owner == nil {
		return inspect.Annotator{Start: func() []string {
			return []string{"TLS keys: none in this capture, the sockets' owning processes are unknown: " + why}
		}}
	}
	return inspect.TLSKeys(owner)
}

// faultChangesNote tells where the fault changes are.
const faultChangesNote = "Changes of injected faults during the capture are systemd journal entries " +
	"between the packets (Wireshark display filter: systemd_journal)."

// faultAnnotator records the faults affecting the pod at start, their
// changes during the capture and the changes of their counters. It subscribes
// now, before the faults at start are listed, so no change falls between.
func (s *Server) faultAnnotator(ref string) inspect.Annotator {
	changes := s.Faults.Subscribe()
	var start []inspect.CounterGroup
	return inspect.Annotator{
		Start: func() []string {
			all := s.Faults.List()
			start = faultCounters(all, ref)
			lines := faultLines(all, ref)
			if len(lines) == 0 {
				lines = []string{"injected faults at start: none"}
			}
			return append(lines, faultChangesNote)
		},
		Events: func(ctx context.Context, out chan<- inspect.Note) {
			forward(ctx, changes, out, func(c fault.Change) (inspect.Note, bool) {
				return faultNote(c, ref), slices.Contains(c.Pods, ref)
			})
		},
		End:   func() []string { return inspect.CounterDeltas(start, faultCounters(s.Faults.List(), ref)) },
		Close: func() { s.Faults.Unsubscribe(changes) },
	}
}

// eventsNote tells where the TCP events are.
const eventsNote = "TCP events (connects, state changes, retransmits, resets, kernel drops) " +
	"matching the filter are systemd journal entries between the packets (Wireshark display " +
	"filter: systemd_journal). Event times are the kernel's monotonic clock, converted to wall " +
	"clock when teletap started, and packet times the realtime clock: expect small skew. Events " +
	"are written as they arrive, so they can be slightly out of order with the packets."

// tracerAnnotator records the pod's TCP events and the changes of its tracer
// counters, or tells why there are none.
func (s *Server) tracerAnnotator(ref string) inspect.Annotator {
	if s.Tracer == nil {
		return inspect.Annotator{Start: func() []string {
			return []string{"TCP events and process comments: not recorded, tracing is unavailable: " + s.TracingError}
		}}
	}
	events := s.Tracer.Subscribe()
	counters := func() []inspect.CounterGroup { return tracerCounters(s.Tracer.Counters(map[string]bool{ref: true})) }
	var start []inspect.CounterGroup
	return inspect.Annotator{
		Start: func() []string { start = counters(); return []string{eventsNote} },
		Events: func(ctx context.Context, out chan<- inspect.Note) {
			forward(ctx, events, out, func(e *trace.Event) (inspect.Note, bool) {
				if e.Pod != ref {
					return inspect.Note{}, false
				}
				return eventNote(e), true
			})
		},
		End:   func() []string { return inspect.CounterDeltas(start, counters()) },
		Close: func() { s.Tracer.Unsubscribe(events) },
	}
}

// forward sends the notes made of what arrives on in to out until ctx is
// done; note's false skips one. A capture that falls behind blocks this, not
// the tracer or the fault manager: they drop for slow subscribers.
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

// processNote tells about the process comments.
const processNote = "The first packet of each TCP or UDP flow seen in the capture may have a " +
	"comment with the pod's process owning the socket, recorded when the connection started or " +
	"the socket was bound, or for sockets already open when teletap started, a process holding " +
	"it then (Wireshark display filter: frame.comment)."

// processComments annotates the first packet of each flow with the pod's
// process owning its socket, from owner (local: the pod's end). A miss is not
// retried.
func processComments(owner func(proto uint8, local, remote netip.AddrPort) (inspect.Process, bool)) inspect.Annotator {
	return inspect.Annotator{
		Start: func() []string { return []string{processNote} },
		Flow: func(f inspect.Flow) ([]string, bool) {
			// The pod's end: the source of what it sends, the destination
			// of what it receives.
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

// flowOwner returns the lookup of the pod's process owning a flow's socket:
// the one connected to remote, or else the one listening or bound on local's
// port. From the tracer, with the container named by its cgroup. nil, and
// why, without tracing or owners, or for a hostNetwork pod.
func (s *Server) flowOwner(
	ctx context.Context, pod *pods.Pod,
) (func(proto uint8, local, remote netip.AddrPort) (inspect.Process, bool), string) {
	switch {
	case s.Tracer == nil:
		return nil, "tracing is unavailable: " + s.TracingError
	case !s.Tracer.Owners():
		return nil, "socket owners are not traced on this node"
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

// eventNote is a TCP event as a note, e.g. MESSAGE "TCP connected
// 10.244.1.5:40000 -> 10.244.2.7:8080 in 1.2 ms" with TELETAP_* fields.
func eventNote(e *trace.Event) inspect.Note {
	n := inspect.Note{Time: e.Time, Proto: e.Proto, Src: addrPort(e.Src), Dst: addrPort(e.Dst)}
	n.Message = eventMessage(e)
	add := func(name, v string) {
		if v != "" {
			n.Fields = append(n.Fields, pcapng.Field{Name: "TELETAP_" + name, Value: v})
		}
	}
	add("TYPE", e.Type)
	add("PROTO", e.Proto)
	add("SRC", addrText(e.Src))
	add("DST", addrText(e.Dst))
	add("STATE", e.State)
	add("OLD_STATE", e.OldState)
	if e.Type == "connect" {
		add("CONNECT_MS", strconv.FormatFloat(e.ConnectMs, 'f', 3, 64))
	}
	add("REASON", e.Reason)
	return n
}

// dropHints explain the kernel drop reasons common with injected faults.
var dropHints = map[string]string{
	"QDISC_DROP":     "netem loss or full queue",
	"NETFILTER_DROP": "firewall rule",
	"NO_SOCKET":      "no socket for the port",
}

// eventMessage is a TCP event in one line, e.g. "TCP connected
// 10.244.1.5:40000 -> 10.244.2.7:8080 in 1.2 ms".
func eventMessage(e *trace.Event) string {
	conn := addrText(e.Src) + " -> " + addrText(e.Dst)
	switch e.Type {
	case "connect":
		return "TCP connected " + conn + " in " + strconv.FormatFloat(e.ConnectMs, 'f', 1, 64) + " ms"
	case "state":
		return "TCP state " + conn + ": " + e.OldState + " -> " + e.State
	case "retransmit":
		return "TCP retransmit " + conn + inState(e.State)
	case "reset_sent":
		return "TCP RST sent " + conn + inState(e.State)
	case "reset_received":
		return "TCP RST received " + conn + inState(e.State)
	case "drop":
		msg := "kernel drop " + strings.ToUpper(e.Proto) + " " + conn + ": " + e.Reason
		if h, ok := dropHints[e.Reason]; ok {
			msg += " (" + h + ")"
		}
		return msg
	}
	return e.Type + " " + e.Proto + " " + conn + inState(e.State)
}

func inState(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

// faultNote is a fault change as a note, e.g. MESSAGE "injected fault slow
// installed: netem delay 50ms; egress; installed egress eth0".
func faultNote(c fault.Change, ref string) inspect.Note {
	return inspect.Note{
		Time:    c.Time,
		Message: "injected fault " + c.Fault.Name + " " + c.Kind + ": " + faultDetail(c.Fault, ref),
		Fields: []pcapng.Field{
			{Name: "TELETAP_TYPE", Value: "fault"},
			{Name: "TELETAP_FAULT", Value: c.Fault.Name},
			{Name: "TELETAP_CHANGE", Value: c.Kind},
		},
	}
}

// addrText is ip:port ([ip]:port for IPv6), the IP alone without a port, "*"
// if unknown.
func addrText(a *netinfo.Addr) string {
	if a == nil {
		return "*"
	}
	if a.Port == 0 {
		return a.IP
	}
	return net.JoinHostPort(a.IP, strconv.Itoa(int(a.Port)))
}

func addrPort(a *netinfo.Addr) netip.AddrPort {
	if a == nil {
		return netip.AddrPort{}
	}
	ip, err := netip.ParseAddr(a.IP)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), a.Port)
}

// podFaults are the faults affecting the pod. Selected by Status.Pods, not by
// Installs: close=fin faults have none.
func podFaults(all []*fault.Fault, ref string) []*fault.Fault {
	var out []*fault.Fault
	for _, f := range all {
		if slices.Contains(f.Status.Pods, ref) {
			out = append(out, f)
		}
	}
	return out
}

// faultLines describe the faults affecting the pod, e.g. "injected fault slow: netem
// delay 100ms; egress; installed egress eth0".
func faultLines(all []*fault.Fault, ref string) []string {
	var lines []string
	for _, f := range podFaults(all, ref) {
		lines = append(lines, "injected fault "+f.Name+": "+faultDetail(f, ref))
	}
	return lines
}

// faultDetail is the fault's spec summary, where it is installed on the pod
// and its error, if any.
func faultDetail(f *fault.Fault, ref string) string {
	line := f.Summary()
	var where []string
	for _, in := range f.Status.Installs {
		if in.Pod == ref {
			where = append(where, in.Direction+" "+in.Interface)
		}
	}
	if len(where) > 0 {
		line += "; installed " + strings.Join(where, ", ")
	}
	if f.Status.Error != "" {
		line += "; error: " + f.Status.Error
	}
	return line
}

// faultCounters are the counters of the faults affecting the pod, one group
// per fault: per install on the pod, and the fault's own totals (over all its
// pods on this node).
func faultCounters(all []*fault.Fault, ref string) []inspect.CounterGroup {
	var gs []inspect.CounterGroup
	for _, f := range podFaults(all, ref) {
		g := inspect.CounterGroup{Name: "injected fault " + f.Name, Tracked: true}
		add := func(name string, v uint64) {
			g.Counters = append(g.Counters, inspect.Counter{Name: name, Value: v})
		}
		scope := ""
		if len(f.Status.Pods) > 1 {
			scope = " (all pods)"
		}
		add("matched"+scope, f.Status.Matched)
		for _, in := range f.Status.Installs {
			if in.Pod != ref {
				continue
			}
			at := in.Direction + " " + in.Interface
			switch {
			case in.Interface == "cgroup":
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
		add("connections"+scope, f.Status.Connections)
		add("answered"+scope, f.Status.Answered)
		gs = append(gs, g)
	}
	return gs
}

// tracerCounters are the tracer's TCP event and kernel drop counters. Drops
// with reason PACKET_SOCK_ERROR are on packet capture sockets (including the
// capture's own, overflowing), not drops of the pod's traffic: labelled so.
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

// queryText is a raw query made readable: unescaped, parameters in their
// order, separated by spaces.
func queryText(raw string) string {
	var parts []string
	for _, p := range strings.Split(raw, "&") {
		if u, err := url.QueryUnescape(p); err == nil {
			p = u
		}
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " ")
}

// sockets lists the sockets of pods. states=NAME keeps TCP states such as
// ESTABLISHED or LISTEN.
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

// conntrack lists (GET) or deletes (DELETE) the node's conntrack entries of
// the pods (all entries without pods=) with the peers and ports.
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

// selection resolves pods, peers and ports query parameters to local pods
// with their own network and the match for the other end.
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

// events streams TCP events and packet drops as JSON lines. types=NAME keeps
// connect, state, retransmit, reset_sent, reset_received or drop.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	if s.Tracer == nil {
		writeErr(w, 501, errors.New("tracing unavailable on this node: "+s.TracingError))
		return
	}
	q := r.URL.Query()
	ps, mt, err := s.selection(r.Context(), q)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	podSet := refSet(ps, len(q["pods"]) > 0)
	types := map[string]bool{}
	for _, t := range q["types"] {
		types[t] = true
	}
	ctx, cancel, err := withDuration(r.Context(), q.Get("duration"))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	defer cancel()

	ch := s.Tracer.Subscribe()
	defer s.Tracer.Unsubscribe(ch)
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
			if podSet != nil && !podSet[e.Pod] || len(types) > 0 && !types[e.Type] || !e.Matches(mt) {
				continue
			}
			if enc.Encode(e) != nil {
				return
			}
			flush()
		}
	}
}

// counters returns per-pod event totals since teletap started.
func (s *Server) counters(w http.ResponseWriter, r *http.Request) {
	if s.Tracer == nil {
		writeErr(w, 501, errors.New("tracing unavailable on this node: "+s.TracingError))
		return
	}
	q := r.URL.Query()
	ps, _, err := s.selection(r.Context(), q)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, s.Tracer.Counters(refSet(ps, len(q["pods"]) > 0)))
}

// refSet is the set of pod references, or nil (all) if not selective.
func refSet(ps []*pods.Pod, selective bool) map[string]bool {
	if !selective {
		return nil
	}
	set := map[string]bool{}
	for _, p := range ps {
		set[p.Ref()] = true
	}
	return set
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

// flusher returns a function that flushes w to the client, for streaming.
func flusher(w http.ResponseWriter) func() {
	if f, ok := w.(http.Flusher); ok {
		return f.Flush
	}
	return func() {}
}

// withDuration limits ctx to the duration in seconds given as a query
// parameter. Empty or 0 means no limit.
func withDuration(ctx context.Context, v string) (context.Context, context.CancelFunc, error) {
	d := 0.0
	if v != "" {
		var err error
		if d, err = strconv.ParseFloat(v, 64); err != nil || d < 0 {
			return nil, nil, fmt.Errorf("invalid duration %q", v)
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
