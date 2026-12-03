package fault

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

const maxDNSName = 128 // wire format, as handled by filter.c

// dnsWire encodes a name in DNS wire format, lowercased.
func dnsWire(name string) ([]byte, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return nil, errors.New("empty dns name")
	}
	var b []byte
	for _, l := range strings.Split(name, ".") {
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

// nameHash is FNV-1a over the wire format from the last byte backwards, as
// computed by filter.c.
func nameHash(wire []byte) uint64 {
	h := uint64(0xcbf29ce484222325)
	for i := len(wire) - 1; i >= 0; i-- {
		h = (h ^ uint64(wire[i])) * 0x100000001b3
	}
	return h
}

// condProg is the BPF program of one fault's packet condition, attached as
// a tc action on the fault's filters on every interface.
type condProg struct {
	objs filterObjects
}

func loadCond(spec Spec) (*condProg, error) {
	m := spec.Match
	if m == nil {
		return nil, nil
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	cs, err := loadFilter()
	if err != nil {
		return nil, err
	}
	var cfg filterConfig
	if len(m.TCPFlags) > 0 || m.AfterBytes > 0 {
		cfg.Tcp = 1
		for _, f := range m.TCPFlags {
			cfg.TcpKinds |= tcpKinds[f]
		}
		if m.AfterBytes > 0 {
			cfg.HasAfter, cfg.AfterBytes = 1, m.AfterBytes
		}
	}
	if len(m.DNSNames) > 0 {
		cfg.Dns = 1
		if a := spec.Action.DNSAnswer; a != "" {
			cfg.DnsAnswer, cfg.DnsRcode = 1, dnsRcodes[a]
		}
	}
	if err := cs.Variables["cfg"].Set(cfg); err != nil {
		return nil, err
	}
	p := &condProg{}
	if err := cs.LoadAndAssign(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load BPF condition: %w", err) // %v keeps only the end of a verifier log
	}
	for _, n := range m.DNSNames {
		wire, _ := dnsWire(n)
		key := filterNameKey{Len: uint32(len(wire)), Hash: nameHash(wire)}
		if err := p.objs.DnsNames.Put(key, uint8(1)); err != nil {
			p.close()
			return nil, err
		}
	}
	return p, nil
}

func (p *condProg) close() {
	if p != nil {
		p.objs.Close()
	}
}

func (p *condProg) prog() *ebpf.Program {
	if p == nil {
		return nil
	}
	return p.objs.FaultCond
}

// hits returns how many packets matched and how many DNS queries were answered.
func (p *condProg) hits() (matched, answered uint64) {
	if p == nil {
		return 0, 0
	}
	p.objs.Hits.Lookup(uint32(0), &matched)
	p.objs.Hits.Lookup(uint32(1), &answered)
	return matched, answered
}
