// Package fault injects network faults into pod traffic: delay, loss, rate limits, rejects, DNS answers, resets and redirects.
package fault

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
)

const maxDNSName = 128

func dnsWire(name string) ([]byte, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return nil, errors.New("empty dns name")
	}
	var b []byte
	for l := range strings.SplitSeq(name, ".") {
		if len(l) == 0 || len(l) > 63 {
			return nil, fmt.Errorf("invalid dns name %q", name)
		}
		b = append(append(b, byte(len(l))), l...)
	}
	b = append(b, 0)
	if len(b) > maxDNSName {
		return nil, fmt.Errorf("dns name %q too long (max %d bytes in wire format)", name, maxDNSName)
	}
	return b, nil
}

func nameHash(wire []byte) uint64 {
	h := uint64(0xcbf29ce484222325)
	for _, w := range slices.Backward(wire) {
		h = (h ^ uint64(w)) * 0x100000001b3
	}
	return h
}

type classifyState struct {
	flows, counters *ebpf.Map
}

func (s *classifyState) close() {
	if s != nil {
		s.flows.Close()
		s.counters.Close()
	}
}

func (s *classifyState) counts(fault uint32) (c classifyCounter) {
	if s != nil {
		s.counters.Lookup(fault, &c)
	}
	return c
}

func newClassifier(entries []tcEntry, peerIsSrc bool, st *classifyState) (*classifyObjects, *classifyState, error) {
	opts := &ebpf.CollectionOptions{}
	if st != nil {
		opts.MapReplacements = map[string]*ebpf.Map{"flows": st.flows, "counters": st.counters}
	}
	objs := &classifyObjects{}
	if err := loadClassifyObjects(objs, opts); err != nil {
		return nil, nil, fmt.Errorf("load classifier: %w", err)
	}
	if err := fillClassify(objs, entries, peerIsSrc); err != nil {
		objs.Close()
		return nil, nil, err
	}
	if st == nil {
		flows, err := objs.Flows.Clone()
		if err != nil {
			objs.Close()
			return nil, nil, err
		}
		counters, err := objs.Counters.Clone()
		if err != nil {
			flows.Close()
			objs.Close()
			return nil, nil, err
		}
		st = &classifyState{flows: flows, counters: counters}
	}
	return objs, st, nil
}

// fillClassify writes the rules of the tc entries into the classifier BPF maps. Rule i is entry i.
// Peer networks, ports and DNS names go to separate maps keyed by the rule index. The names map holds
// a bit mask of rules per name, so several rules can match the same name.
func fillClassify(objs *classifyObjects, entries []tcEntry, peerIsSrc bool) error {
	names := map[classifyNameKey]uint32{}
	for i, e := range entries {
		r := classifyRule{
			Used:    1,
			Fault:   e.ID,
			PeerSrc: b2u8(peerIsSrc),
			AnyPeer: b2u8(len(e.Match.Nets) == 0),
			AnyPort: b2u8(len(e.Match.Ports) == 0),
		}
		if e.Netem != (NetemSpec{}) {
			r.ClassMinor = uint32(minBand + i)
		}
		m := e.Cond
		if m == nil {
			m = &PacketMatch{}
		}
		if len(m.TCPFlags) > 0 || m.AfterBytes > 0 || m.AfterS > 0 || m.ConnectionsPct > 0 || e.Close != "" {
			r.Tcp = 1
			for _, f := range m.TCPFlags {
				r.TcpKinds |= tcpKinds[f]
			}
			if m.AfterBytes > 0 {
				r.HasAfter, r.AfterBytes = 1, m.AfterBytes
			}
			r.AfterNs = uint64(m.AfterS * 1e9)
			if m.ConnectionsPct < 100 {
				r.ConnPct = uint8(m.ConnectionsPct)
			}
			r.CloseReset = b2u8(e.Close == "reset")
		}
		if len(m.DNSNames) > 0 {
			r.Dns = 1
			if e.DNSAnswer != "" {
				r.DnsAnswer, r.DnsRcode = 1, dnsRcodes[e.DNSAnswer]
			}
			for _, n := range m.DNSNames {
				wire, _ := dnsWire(n)
				names[classifyNameKey{Len: uint32(len(wire)), Hash: nameHash(wire)}] |= 1 << i
			}
		}
		if err := objs.Rules.Put(uint32(i), r); err != nil {
			return fmt.Errorf("classifier rule: %w", err)
		}
		for _, n := range e.Match.Nets {
			if err := objs.Peers.Put(peerKey(uint32(i), n), uint8(1)); err != nil {
				return fmt.Errorf("classifier peers: %w", err)
			}
		}
		for _, p := range e.Match.Ports {
			if err := objs.Ports.Put(classifyPortKey{Rule: uint32(i), Port: uint32(p)}, uint8(1)); err != nil {
				return fmt.Errorf("classifier ports: %w", err)
			}
		}
	}
	for k, mask := range names {
		if err := objs.DnsNames.Put(k, mask); err != nil {
			return fmt.Errorf("classifier dns names: %w", err)
		}
	}
	return nil
}

func peerKey(rule uint32, n *net.IPNet) classifyPeerKey {
	ones, _ := n.Mask.Size()
	k := classifyPeerKey{Rule: rule}
	if v4 := n.IP.To4(); v4 != nil && len(n.Mask) == 4 {
		copy(k.Addr[:], v4.To16())
		k.Prefixlen = 32 + 96 + uint32(ones)
	} else {
		copy(k.Addr[:], n.IP.To16())
		k.Prefixlen = 32 + uint32(ones)
	}
	return k
}

func b2u8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}
