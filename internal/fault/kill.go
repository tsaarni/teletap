package fault

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"teletap/internal/inspect"
	"teletap/internal/netinfo"
	"teletap/internal/netns"
	"teletap/internal/pods"
)

// KilledConn is a connection that Kill reset or closed, or tried to.
type KilledConn struct {
	Pod    string        `json:"pod"`
	Local  *netinfo.Addr `json:"local,omitempty"`
	Remote *netinfo.Addr `json:"remote,omitempty"`
	State  string        `json:"state,omitempty"`
	Error  string        `json:"error,omitempty"`
}

// killable reports whether a socket is a live connection: not a listener and
// not already closed.
func killable(state uint8) bool {
	switch netinfo.TCPStates[state] {
	case "LISTEN", "TIME_WAIT", "CLOSE":
		return false
	}
	return true
}

// KillRequest selects the connections to kill. With Fin they are closed
// cleanly instead of reset.
type KillRequest struct {
	pods.Selection
	Fin bool `json:"fin,omitempty"`
}

type killTarget struct {
	pod  *pods.Pod
	fam  uint8
	sock *netlink.Socket
}

// Kill ends the TCP connections (IPv4 and IPv6, also IPv4-mapped) of the
// selected pods that have a matching remote end.
//
// Without Fin the sockets are destroyed, like ss -K: the local application
// gets ECONNABORTED and the peer a reset. With Fin, teletap takes a copy of
// the socket from the process holding it (pidfd_getfd) and shuts down its
// sending side: the kernel sends a FIN after the data already queued, the
// peer sees a normal close, and the local application notices only when it
// writes again (EPIPE) or reads the peer's close.
func (m *Manager) Kill(ctx context.Context, req KillRequest) ([]KilledConn, error) {
	sel := req.Selection
	if len(sel.Pods) == 0 {
		return nil, errors.New("pods is required")
	}
	if err := sel.Validate(); err != nil {
		return nil, err
	}
	local, err := m.r.List(ctx)
	if err != nil {
		return nil, err
	}
	targets, mt, err := m.r.Resolve(ctx, sel, local)
	if err != nil {
		return nil, err
	}
	killed := []KilledConn{}
	var found []killTarget
	for _, p := range targets {
		if p.HostNetwork {
			continue
		}
		err := netns.Do(p.PID, func() error {
			for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
				socks, err := netlink.SocketDiagTCP(fam)
				if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
					return err
				}
				for _, sk := range socks {
					id := sk.ID
					if killable(sk.State) && mt.Matches(id.Destination, id.SourcePort, id.DestinationPort) {
						found = append(found, killTarget{p, fam, sk})
					}
				}
			}
			return nil
		})
		if err != nil {
			killed = append(killed, KilledConn{Pod: p.Ref(), Error: err.Error()})
		}
	}

	var owners map[uint32][2]int
	if req.Fin {
		inodes := make([]uint32, len(found))
		for i, t := range found {
			inodes[i] = t.sock.INode
		}
		owners = inspect.SocketOwners(inodes)
	}
	for _, t := range found {
		id := t.sock.ID
		k := KilledConn{
			Pod:    t.pod.Ref(),
			Local:  netinfo.NewAddr(id.Source, id.SourcePort),
			Remote: netinfo.NewAddr(id.Destination, id.DestinationPort),
			State:  netinfo.TCPStates[t.sock.State],
		}
		if req.Fin {
			err = shutdownSocket(owners, t.sock.INode)
		} else {
			err = netns.Do(t.pod.PID, func() error { return destroySocket(t.fam, id) })
		}
		if err != nil {
			k.Error = err.Error()
		}
		killed = append(killed, k)
	}
	return killed, nil
}

// shutdownSocket shuts down the sending side of the socket with this inode
// through a copy of the descriptor of the process holding it.
func shutdownSocket(owners map[uint32][2]int, inode uint32) error {
	o, ok := owners[inode]
	if !ok {
		return errors.New("no process holds the socket")
	}
	pidfd, err := unix.PidfdOpen(o[0], 0)
	if err != nil {
		return fmt.Errorf("pidfd_open %d: %w", o[0], err)
	}
	defer unix.Close(pidfd)
	fd, err := unix.PidfdGetfd(pidfd, o[1], 0)
	if err != nil {
		return fmt.Errorf("pidfd_getfd %d/%d: %w", o[0], o[1], err)
	}
	defer unix.Close(fd)
	// The descriptor may have been closed and reused since /proc was read.
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Ino != uint64(inode) {
		return errors.New("socket closed meanwhile")
	}
	if err := unix.Shutdown(fd, unix.SHUT_WR); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// destroySocket destroys a TCP socket with SOCK_DESTROY, in the current
// network namespace. The netlink library's SocketDestroy handles IPv4 only.
func destroySocket(fam uint8, id netlink.SocketID) error {
	req := nl.NewNetlinkRequest(nl.SOCK_DESTROY, unix.NLM_F_ACK)
	req.AddData(&diagReq{fam: fam, id: id})
	_, err := req.Execute(unix.NETLINK_INET_DIAG, 0)
	return err
}

// diagReq is struct inet_diag_req_v2 identifying one socket.
type diagReq struct {
	fam uint8
	id  netlink.SocketID
}

func (r *diagReq) Len() int { return 56 }

func (r *diagReq) Serialize() []byte {
	b := make([]byte, 56)
	b[0], b[1] = r.fam, unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(b[4:], 0xfff) // all states
	binary.BigEndian.PutUint16(b[8:], r.id.SourcePort)
	binary.BigEndian.PutUint16(b[10:], r.id.DestinationPort)
	src, dst := r.id.Source, r.id.Destination
	if r.fam == unix.AF_INET {
		src, dst = src.To4(), dst.To4()
	} else {
		src, dst = src.To16(), dst.To16()
	}
	copy(b[12:28], src)
	copy(b[28:44], dst)
	binary.NativeEndian.PutUint32(b[44:], r.id.Interface)
	binary.NativeEndian.PutUint32(b[48:], r.id.Cookie[0])
	binary.NativeEndian.PutUint32(b[52:], r.id.Cookie[1])
	return b
}
