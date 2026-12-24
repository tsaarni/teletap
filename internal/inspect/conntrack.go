package inspect

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/netinfo"
	"github.com/tsaarni/teletap/internal/pods"
)

// ConntrackRow is a connection tracking entry. DNAT and SNAT are set when the reply tuple differs from the original.
type ConntrackRow struct {
	Pods     []string      `json:"pods"`
	Proto    string        `json:"proto"`
	State    string        `json:"state,omitempty"`
	Original netinfo.Flow  `json:"original"`
	Reply    netinfo.Flow  `json:"reply"`
	DNAT     *netinfo.Addr `json:"dnat,omitempty"`
	SNAT     *netinfo.Addr `json:"snat,omitempty"`
	TimeoutS uint32        `json:"timeout_s"`
	Packets  Directions    `json:"packets"`
	Bytes    Directions    `json:"bytes"`
}

// Directions holds a counter for each direction.
type Directions struct {
	Original uint64 `json:"original"`
	Reply    uint64 `json:"reply"`
}

var conntrackTCPStates = []string{"NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT",
	"CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2"}

// Conntrack lists conntrack entries that match mt and, if onlyPods, involve one of the pods. With del it
// also deletes them, and returns the first error after trying all.
func Conntrack(ps []*pods.Pod, onlyPods bool, mt pods.Match, del bool) ([]ConntrackRow, error) {
	podByIP := map[netip.Addr]string{}
	for _, p := range ps {
		for _, ip := range p.IPs {
			if a, err := netip.ParseAddr(ip); err == nil {
				podByIP[a] = p.Ref()
			}
		}
	}
	c, err := conntrack.Dial(nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	flows, err := c.Dump(nil)
	if err != nil {
		return nil, err
	}
	var failed error
	rows := []ConntrackRow{}
	for _, f := range flows {
		o, rp := f.TupleOrig, f.TupleReply
		addrs := []netip.Addr{
			o.IP.SourceAddress, o.IP.DestinationAddress,
			rp.IP.SourceAddress, rp.IP.DestinationAddress,
		}
		var involved []string
		for _, a := range addrs {
			if p, ok := podByIP[a.Unmap()]; ok && !slices.Contains(involved, p) {
				involved = append(involved, p)
			}
		}
		if onlyPods && len(involved) == 0 {
			continue
		}
		peer := func(a netip.Addr) bool { return mt.MatchesAddr(net.IP(a.Unmap().AsSlice())) }
		if !slices.ContainsFunc(addrs, peer) {
			continue
		}
		ports := []uint16{
			o.Proto.SourcePort, o.Proto.DestinationPort,
			rp.Proto.SourcePort, rp.Proto.DestinationPort,
		}
		if !mt.MatchesPorts(ports...) {
			continue
		}
		if del {
			err := c.Delete(f)
			// The entry expired since the dump.
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			if err != nil {
				if failed == nil {
					failed = fmt.Errorf("delete conntrack entry: %w", err)
				}
				continue
			}
		}
		rows = append(rows, conntrackRow(f, involved))
	}
	if failed != nil {
		return nil, failed
	}
	return rows, nil
}

func conntrackRow(f conntrack.Flow, pods []string) ConntrackRow {
	o, rp := f.TupleOrig, f.TupleReply
	row := ConntrackRow{
		Pods:  pods,
		Proto: netinfo.ProtoName(o.Proto.Protocol),
		Original: netinfo.Flow{
			Src: netinfo.AddrFrom(o.IP.SourceAddress, o.Proto.SourcePort),
			Dst: netinfo.AddrFrom(o.IP.DestinationAddress, o.Proto.DestinationPort),
		},
		Reply: netinfo.Flow{
			Src: netinfo.AddrFrom(rp.IP.SourceAddress, rp.Proto.SourcePort),
			Dst: netinfo.AddrFrom(rp.IP.DestinationAddress, rp.Proto.DestinationPort),
		},
		TimeoutS: f.Timeout,
		Packets:  Directions{f.CountersOrig.Packets, f.CountersReply.Packets},
		Bytes:    Directions{f.CountersOrig.Bytes, f.CountersReply.Bytes},
	}
	if row.Pods == nil {
		row.Pods = []string{}
	}
	if f.ProtoInfo.TCP != nil && int(f.ProtoInfo.TCP.State) < len(conntrackTCPStates) {
		row.State = conntrackTCPStates[f.ProtoInfo.TCP.State]
	}
	if row.Original.Dst != row.Reply.Src {
		a := row.Reply.Src
		row.DNAT = &a
	}
	if row.Original.Src != row.Reply.Dst {
		a := row.Reply.Dst
		row.SNAT = &a
	}
	return row
}
