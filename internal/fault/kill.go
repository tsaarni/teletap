package fault

import (
	"context"
	"errors"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"teletap/internal/netinfo"
	"teletap/internal/netns"
	"teletap/internal/pods"
)

// KilledConn is a connection that Kill reset, or tried to.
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

// Kill destroys the TCP sockets (IPv4) of the selected pods that have a
// matching remote end, like ss -K. The local application gets ECONNABORTED
// and the peer a reset.
func (m *Manager) Kill(ctx context.Context, sel pods.Selection) ([]KilledConn, error) {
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
	for _, p := range targets {
		if p.HostNetwork {
			continue
		}
		err := netns.Do(p.PID, func() error {
			socks, err := netlink.SocketDiagTCP(unix.AF_INET)
			if err != nil {
				return err
			}
			for _, sk := range socks {
				id := sk.ID
				if !killable(sk.State) || !mt.Matches(id.Destination, id.SourcePort, id.DestinationPort) {
					continue
				}
				k := KilledConn{
					Pod:    p.Ref(),
					Local:  netinfo.NewAddr(id.Source, id.SourcePort),
					Remote: netinfo.NewAddr(id.Destination, id.DestinationPort),
					State:  netinfo.TCPStates[sk.State],
				}
				local := &net.TCPAddr{IP: id.Source, Port: int(id.SourcePort)}
				remote := &net.TCPAddr{IP: id.Destination, Port: int(id.DestinationPort)}
				if err := netlink.SocketDestroy(local, remote); err != nil {
					k.Error = err.Error()
				}
				killed = append(killed, k)
			}
			return nil
		})
		if err != nil {
			killed = append(killed, KilledConn{Pod: p.Ref(), Error: err.Error()})
		}
	}
	return killed, nil
}
