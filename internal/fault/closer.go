package fault

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"teletap/internal/inspect"
	"teletap/internal/netinfo"
	"teletap/internal/netns"
	"teletap/internal/trace"
)

// close="fin" faults are carried out by teletap itself, on sockets: each
// matching connection is closed like Kill with Fin, at once or after_s after
// the fault first saw it. Connections are found when the fault is
// reconciled (on changes and every few seconds) and, with tracing, as soon
// as they are established.
//
// Not supported: close=fin at a byte position (after_bytes). Data beyond N
// is already queued when teletap could act, and the FIN follows it. Tried
// and working in a prototype: a sockops program adds new connections to a
// SOCKHASH, an sk_msg program passes the first N bytes (bpf_msg_apply_bytes)
// and swallows the rest (bpf_msg_pop_data, SK_PASS), then teletap shuts the
// socket down as here. Exact, but only for connections set up after the
// fault; the prototype delivered 7 bytes too many, unexplained.

// connKey identifies a connection from the pod's side.
type connKey struct {
	pod           string
	local, remote netip.AddrPort
}

// finConn is a connection a close="fin" fault has picked.
type finConn struct {
	pid   int // pod's sandbox process, for its network namespace
	first time.Time
	timer *time.Timer
}

// finState is the progress of one close="fin" fault.
type finState struct {
	conns  map[connKey]*finConn
	closed uint64
	err    string // last error closing a connection
}

func (s *finState) stop() {
	for _, c := range s.conns {
		if c.timer != nil {
			c.timer.Stop()
		}
	}
}

func addrPort(ip net.IP, port uint16) netip.AddrPort {
	a, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(a.Unmap(), port)
}

// connPicked reports whether connections_pct picks the connection. The hash
// is filter.c's conn_bucket, so that close="fin" picks the same connections
// as packet faults with the same share.
func connPicked(pct int, local, remote netip.AddrPort) bool {
	if pct <= 0 || pct >= 100 {
		return true
	}
	h := endHash(local) ^ endHash(remote)
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return h%100 < uint64(pct)
}

// endHash is filter.c's end_hash: FNV-1a over the address as the filter
// stores it (IPv4 in the first 4 of 16 bytes) and the port in network order.
func endHash(ap netip.AddrPort) uint64 {
	var b [16]byte
	if a := ap.Addr(); a.Is4() {
		v4 := a.As4()
		copy(b[:], v4[:])
	} else {
		b = a.As16()
	}
	h := uint64(0xcbf29ce484222325)
	for _, c := range b {
		h = (h ^ uint64(c)) * 0x100000001b3
	}
	p := ap.Port()
	h = (h ^ uint64(p>>8)) * 0x100000001b3
	h = (h ^ uint64(p&0xff)) * 0x100000001b3
	return h
}

// syncFin finds the established connections of a close="fin" fault's pods
// and picks the new ones. Called with m.mu held.
func (m *Manager) syncFin(name string, e *faultEntry, installs []install) {
	st := m.fin[name]
	if st == nil {
		st = &finState{conns: map[connKey]*finConn{}}
		m.fin[name] = st
	}
	present := map[connKey]bool{}
	for _, in := range installs {
		p := in.pod
		var socks []*netlink.Socket
		err := netns.Do(p.PID, func() error {
			for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
				s, err := netlink.SocketDiagTCP(fam)
				if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
					return err
				}
				socks = append(socks, s...)
			}
			return nil
		})
		if err != nil {
			st.err = err.Error()
			continue
		}
		for _, sk := range socks {
			if netinfo.TCPStates[sk.State] != "ESTABLISHED" {
				continue
			}
			id := sk.ID
			if !in.mt.Matches(id.Destination, id.SourcePort, id.DestinationPort) {
				continue
			}
			k := connKey{p.Ref(), addrPort(id.Source, id.SourcePort), addrPort(id.Destination, id.DestinationPort)}
			present[k] = true
			m.pickFin(name, e, st, k, p.PID, time.Now())
		}
	}
	for k, c := range st.conns {
		if !present[k] {
			if c.timer != nil {
				c.timer.Stop()
			}
			delete(st.conns, k) // closed meanwhile
		}
	}
}

// pickFin starts the countdown of a connection the fault has not seen yet.
// Called with m.mu held.
func (m *Manager) pickFin(name string, e *faultEntry, st *finState, k connKey, pid int, first time.Time) {
	if _, ok := st.conns[k]; ok {
		return
	}
	pct, after := 0, 0.0
	if mt := e.spec.Match; mt != nil {
		pct, after = mt.ConnectionsPct, mt.AfterS
	}
	if !connPicked(pct, k.local, k.remote) {
		st.conns[k] = &finConn{pid: pid, first: first} // seen, not picked
		return
	}
	c := &finConn{pid: pid, first: first}
	st.conns[k] = c
	wait := time.Until(first.Add(time.Duration(after * float64(time.Second))))
	c.timer = time.AfterFunc(max(wait, 0), func() { m.closeFin(name, st, k, c) })
}

// closeFin closes a picked connection: its sending side is shut down
// through the owning process, so the peer sees a FIN after the data sent.
func (m *Manager) closeFin(name string, st *finState, k connKey, c *finConn) {
	m.mu.Lock()
	if m.fin[name] != st || st.conns[k] != c {
		m.mu.Unlock()
		return // fault changed or connection gone
	}
	m.mu.Unlock()

	err := shutdownConn(c.pid, k)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fin[name] != st {
		return
	}
	if err != nil {
		st.err = err.Error()
		slog.Warn("close fin failed", "fault", name, "pod", k.pod, "local", k.local, "remote", k.remote, "err", err)
		return
	}
	st.closed++
}

// shutdownConn finds the socket of the connection in the pod's network
// namespace and shuts down its sending side.
func shutdownConn(pid int, k connKey) error {
	var inode uint32
	err := netns.Do(pid, func() error {
		for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
			socks, err := netlink.SocketDiagTCP(fam)
			if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
				return err
			}
			for _, sk := range socks {
				id := sk.ID
				if addrPort(id.Source, id.SourcePort) == k.local && addrPort(id.Destination, id.DestinationPort) == k.remote {
					inode = sk.INode
					return nil
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if inode == 0 {
		return nil // closed meanwhile
	}
	return shutdownSocket(inspect.SocketOwners([]uint32{inode}), inode)
}

// SetTracer makes close="fin" faults pick new connections as soon as the
// tracer reports them established, not only on the next reconcile.
func (m *Manager) SetTracer(t *trace.Tracer) {
	ch := t.Subscribe()
	go func() {
		for ev := range ch {
			if ev.State != "ESTABLISHED" || ev.Src == nil || ev.Dst == nil {
				continue
			}
			m.finEvent(ev)
		}
	}()
}

func (m *Manager) finEvent(ev *trace.Event) {
	local, err1 := netip.ParseAddr(ev.Src.IP)
	remote, err2 := netip.ParseAddr(ev.Dst.IP)
	if err1 != nil || err2 != nil {
		return
	}
	k := connKey{ev.Pod, netip.AddrPortFrom(local.Unmap(), ev.Src.Port), netip.AddrPortFrom(remote.Unmap(), ev.Dst.Port)}
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, st := range m.fin {
		e := m.faults[name]
		if e == nil {
			continue
		}
		for _, in := range e.last {
			if in.pod.Ref() == ev.Pod && in.mt.Matches(net.IP(remote.AsSlice()), k.local.Port(), k.remote.Port()) {
				m.pickFin(name, e, st, k, in.pod.PID, ev.Time)
			}
		}
	}
}

// isFin reports whether the fault is carried out on sockets by teletap.
func (s Spec) isFin() bool { return s.Action.Close == "fin" }
