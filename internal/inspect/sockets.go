// Package inspect looks into pods' networking: sockets with their owning
// processes, conntrack entries, and packet capture.
package inspect

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"teletap/internal/netinfo"
	"teletap/internal/netns"
	"teletap/internal/pods"
)

// SocketRow is one socket of a pod, lsof style: which process holds it and,
// for TCP, the kernel's view of the connection.
type SocketRow struct {
	Pod       string        `json:"pod"`
	Container string        `json:"container"`
	Command   string        `json:"command"`
	PID       int           `json:"pid"` // in the node's PID namespace
	FD        int           `json:"fd"`
	Proto     string        `json:"proto"`
	Local     *netinfo.Addr `json:"local"`
	Remote    *netinfo.Addr `json:"remote"` // null when not connected
	State     string        `json:"state"`
	RecvQ     uint32        `json:"recv_q"`
	SendQ     uint32        `json:"send_q"`
	TCP       *TCPStats     `json:"tcp,omitempty"`
}

type TCPStats struct {
	RTTMs        float64 `json:"rtt_ms"`
	RTTVarMs     float64 `json:"rttvar_ms"`
	MinRTTMs     float64 `json:"min_rtt_ms"`
	Cwnd         uint32  `json:"cwnd"`
	Retrans      uint32  `json:"retrans"`       // currently unacknowledged retransmits
	TotalRetrans uint32  `json:"total_retrans"` // over the connection's lifetime
	Lost         uint32  `json:"lost"`
	BytesSent    uint64  `json:"bytes_sent"`
	BytesAcked   uint64  `json:"bytes_acked"`
	BytesRecv    uint64  `json:"bytes_received"`
	BytesRetrans uint64  `json:"bytes_retrans"`
	DeliveryRate uint64  `json:"delivery_rate_bps"`
}

// Sockets lists the TCP and UDP sockets of the given pods with the processes
// holding them. mt filters by remote address and port, proto by "tcp" or
// "udp", states by TCP state name.
func Sockets(ctx context.Context, r *pods.Resolver, ps []*pods.Pod, mt pods.Match,
	proto string, states []string,
) ([]SocketRow, error) {
	want := map[string]bool{}
	for _, st := range states {
		want[strings.ToUpper(st)] = true
	}
	owners := socketOwners()
	rows := []SocketRow{}
	for _, p := range ps {
		containers := r.Containers(ctx, p.Sandbox)
		socks, err := podSockets(p.PID, proto)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.Ref(), err)
		}
		for _, sk := range socks {
			if len(want) > 0 && !want[sk.State] {
				continue
			}
			if !mt.Matches(sk.remoteIP, sk.localPort, sk.remotePort) {
				continue
			}
			row := sk.SocketRow
			row.Pod, row.Command, row.Container = p.Ref(), "-", "-"
			if o, ok := owners[sk.inode]; ok {
				row.PID, row.FD, row.Command = o.pid, o.fd, o.comm
				row.Container = containers.Lookup(o.pid)
			}
			rows = append(rows, row)
		}
	}
	return rows, nil
}

type podSocket struct {
	SocketRow
	inode      uint32
	remoteIP   net.IP
	localPort  uint16
	remotePort uint16
}

// podSockets reads TCP (with tcp_info) and UDP sockets in the pod's netns
// through the sock_diag netlink interface, like ss.
func podSockets(pid int, proto string) ([]podSocket, error) {
	var out []podSocket
	err := netns.Do(pid, func() error {
		for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
			suffix := ""
			if fam == unix.AF_INET6 {
				suffix = "6"
			}
			if proto == "" || proto == "tcp" {
				resps, err := netlink.SocketDiagTCPInfo(fam)
				if err != nil {
					return fmt.Errorf("sock_diag tcp: %w", err)
				}
				for _, r := range resps {
					ps := newPodSocket(r.InetDiagMsg, "tcp"+suffix, netinfo.TCPStates[r.InetDiagMsg.State])
					if ti := r.TCPInfo; ti != nil {
						ps.TCP = &TCPStats{
							RTTMs:        float64(ti.Rtt) / 1000,
							RTTVarMs:     float64(ti.Rttvar) / 1000,
							MinRTTMs:     float64(ti.Min_rtt) / 1000,
							Cwnd:         ti.Snd_cwnd,
							Retrans:      ti.Retrans,
							TotalRetrans: ti.Total_retrans,
							Lost:         ti.Lost,
							BytesSent:    ti.Bytes_sent,
							BytesAcked:   ti.Bytes_acked,
							BytesRecv:    ti.Bytes_received,
							BytesRetrans: ti.Bytes_retrans,
							DeliveryRate: ti.Delivery_rate,
						}
					}
					out = append(out, ps)
				}
			}
			if proto == "" || proto == "udp" {
				socks, err := netlink.SocketDiagUDP(fam)
				if err != nil {
					return fmt.Errorf("sock_diag udp: %w", err)
				}
				for _, sk := range socks {
					state := "UNCONN"
					if sk.State == 1 {
						state = "ESTABLISHED"
					}
					out = append(out, newPodSocket(sk, "udp"+suffix, state))
				}
			}
		}
		return nil
	})
	return out, err
}

func newPodSocket(sk *netlink.Socket, proto, state string) podSocket {
	id := sk.ID
	ps := podSocket{
		SocketRow: SocketRow{
			Proto: proto,
			Local: netinfo.NewAddr(id.Source, id.SourcePort),
			State: state,
			RecvQ: sk.RQueue,
			SendQ: sk.WQueue,
		},
		inode:     sk.INode,
		localPort: id.SourcePort,
	}
	if !id.Destination.IsUnspecified() || id.DestinationPort != 0 {
		ps.Remote = netinfo.NewAddr(id.Destination, id.DestinationPort)
		ps.remoteIP, ps.remotePort = id.Destination, id.DestinationPort
	}
	return ps
}

type socketOwner struct {
	pid  int
	fd   int
	comm string
}

// SocketOwners returns the process (node PID) and file descriptor holding
// each of the socket inodes, if any.
func SocketOwners(inodes []uint32) map[uint32][2]int {
	out := map[uint32][2]int{}
	if len(inodes) == 0 {
		return out
	}
	all := socketOwners()
	for _, ino := range inodes {
		if o, ok := all[ino]; ok {
			out[ino] = [2]int{o.pid, o.fd}
		}
	}
	return out
}

// socketOwners maps socket inodes to the processes holding them, by reading
// /proc/<pid>/fd of all processes on the node (hostPID).
func socketOwners() map[uint32]socketOwner {
	owners := map[uint32]socketOwner{}
	procs, _ := os.ReadDir("/proc")
	for _, pe := range procs {
		pid, err := strconv.Atoi(pe.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("/proc", pe.Name(), "fd")
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		comm := ""
		for _, fe := range fds {
			link, err := os.Readlink(filepath.Join(dir, fe.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			num := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			inode, err := strconv.ParseUint(num, 10, 32)
			if err != nil {
				continue
			}
			if _, seen := owners[uint32(inode)]; seen {
				continue // shared after fork: keep the first (lowest pid)
			}
			if comm == "" {
				b, _ := os.ReadFile(filepath.Join("/proc", pe.Name(), "comm"))
				comm = strings.TrimSpace(string(b))
			}
			fd, _ := strconv.Atoi(fe.Name())
			owners[uint32(inode)] = socketOwner{pid: pid, fd: fd, comm: comm}
		}
	}
	return owners
}
