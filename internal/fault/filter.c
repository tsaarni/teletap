// SPDX-License-Identifier: GPL-2.0
// Packet conditions for faults: a tc action on the fault's u32 filters, which
// already matched peer and ports. Returning NO_MATCH makes the u32 filter
// treat the packet as not matched, TC_ACT_OK keeps the classification into
// the fault's netem class. DNS answers are made by turning the query around
// into a response and sending it back in the other direction.
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define ACT_OK   0
#define ACT_SHOT 2
#define NO_MATCH 99 // unknown verdict: act_bpf returns TC_ACT_UNSPEC

#define ETH_HLEN   14
#define P_IP       0x0800
#define P_IPV6     0x86DD
#define F_INGRESS  1    // BPF_F_INGRESS
#define F_MANGLED0 0x20 // BPF_F_MARK_MANGLED_0
#define CSUM_SIZE2 2

// TCP segment kinds
#define K_SYN    1
#define K_SYNACK 2
#define K_FIN    4
#define K_RST    8

#define QMAX 128 // longest DNS question name handled, wire format

struct config {
	__u8 tcp;         // condition on TCP segments
	__u8 tcp_kinds;   // K_* bitmask, 0 = any segment
	__u8 has_after;   // only payload beyond after_bytes of the flow
	__u8 dns;         // condition on DNS messages by question name
	__u8 dns_answer;  // answer queries with dns_rcode instead of passing them
	__u8 dns_rcode;
	__u8 pad[2];
	__u64 after_bytes;
};

volatile const struct config cfg = {};

// Names are looked up by length and FNV-1a hash of the wire format,
// computed from the last byte backwards, so that every suffix of the
// question name can be looked up in one pass.
struct name_key {
	__u32 len;
	__u32 pad;
	__u64 hash;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct name_key);
	__type(value, __u8);
} dns_names SEC(".maps");

struct flow_key {
	__u8 saddr[16];
	__u8 daddr[16];
	__be16 sport;
	__be16 dport;
};

// First sequence number seen per flow, for counting bytes.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, __u32);
} flows SEC(".maps");

// [0] packets matched, [1] DNS queries answered
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} hits SEC(".maps");

struct pkt {
	__u32 l4off;
	__u8 proto;
	__u8 v6;
	__u8 saddr[16];
	__u8 daddr[16];
};

static __always_inline void count(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&hits, &i);
	if (v)
		__sync_fetch_and_add(v, 1);
}

static __always_inline int parse(struct __sk_buff *skb, struct pkt *p)
{
	__be16 proto;
	if (bpf_skb_load_bytes(skb, 12, &proto, 2))
		return -1;
	if (proto == bpf_htons(P_IP)) {
		struct iphdr ip;
		if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip, sizeof(ip)))
			return -1;
		if (ip.frag_off & bpf_htons(0x3fff))
			return -1; // fragment
		p->proto = ip.protocol;
		p->l4off = ETH_HLEN + ip.ihl * 4;
		__builtin_memcpy(p->saddr, &ip.saddr, 4);
		__builtin_memcpy(p->daddr, &ip.daddr, 4);
		return 0;
	}
	if (proto == bpf_htons(P_IPV6)) {
		struct ipv6hdr ip6;
		if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip6, sizeof(ip6)))
			return -1;
		p->v6 = 1;
		p->proto = ip6.nexthdr; // extension headers are not followed
		p->l4off = ETH_HLEN + sizeof(ip6);
		__builtin_memcpy(p->saddr, &ip6.saddr, 16);
		__builtin_memcpy(p->daddr, &ip6.daddr, 16);
		return 0;
	}
	return -1;
}

static __always_inline int tcp_match(struct __sk_buff *skb, struct pkt *p)
{
	struct tcphdr th;
	if (p->proto != IPPROTO_TCP || bpf_skb_load_bytes(skb, p->l4off, &th, sizeof(th)))
		return 0;
	if (cfg.tcp_kinds) {
		__u8 k = 0;
		if (th.syn)
			k |= th.ack ? K_SYNACK : K_SYN;
		if (th.fin)
			k |= K_FIN;
		if (th.rst)
			k |= K_RST;
		if (!(k & cfg.tcp_kinds))
			return 0;
	}
	if (cfg.has_after) {
		struct flow_key key = {};
		__builtin_memcpy(key.saddr, p->saddr, 16);
		__builtin_memcpy(key.daddr, p->daddr, 16);
		key.sport = th.source;
		key.dport = th.dest;
		__u32 seq = bpf_ntohl(th.seq), base;
		if (th.syn) {
			base = seq + 1;
			bpf_map_update_elem(&flows, &key, &base, BPF_ANY);
			return 0;
		}
		__u32 *b = bpf_map_lookup_elem(&flows, &key);
		if (b) {
			base = *b;
		} else {
			base = seq; // flow older than the fault: count from now
			bpf_map_update_elem(&flows, &key, &base, BPF_NOEXIST);
		}
		__u32 hdr = p->l4off + th.doff * 4;
		if (skb->len <= hdr)
			return 0; // no payload
		__u64 end = (__u64)(__u32)(seq - base) + (skb->len - hdr);
		if (end <= cfg.after_bytes)
			return 0;
	}
	return 1;
}

// Question name scan state, for bpf_loop callbacks: the verifier checks a
// callback once instead of every loop iteration.
struct qscan {
	__u8 q[QMAX];
	__u64 starts_lo, starts_hi; // label start offsets
	__u64 h;
	__u32 pos, qlen;
	int found;
};

// label_step follows one label and stops at the root label.
static long label_step(__u64 n, void *ctx)
{
	struct qscan *s = ctx;
	if (s->pos >= QMAX)
		return 1;
	__u32 pos = s->pos & (QMAX - 1);
	__u8 l = s->q[pos];
	if (pos < 64)
		s->starts_lo |= 1ULL << pos;
	else
		s->starts_hi |= 1ULL << ((pos - 64) & 63);
	if (l == 0) {
		s->qlen = pos + 1;
		return 1;
	}
	if (l > 63)
		return 1; // compression pointer or invalid
	s->pos = pos + l + 1;
	return 0;
}

// hash_step hashes one more byte from the end. At a label start the suffix
// from there is looked up.
static long hash_step(__u64 n, void *ctx)
{
	struct qscan *s = ctx;
	if (n >= s->qlen)
		return 1;
	__u32 i = (s->qlen - 1 - (__u32)n) & (QMAX - 1);
	__u8 c = s->q[i];
	if (c >= 'A' && c <= 'Z')
		c += 'a' - 'A';
	s->h = (s->h ^ c) * 0x100000001b3ULL;
	__u64 bit = i < 64 ? (s->starts_lo >> i) : (s->starts_hi >> ((i - 64) & 63));
	if (bit & 1) {
		struct name_key k = {.len = s->qlen - i, .hash = s->h};
		if (bpf_map_lookup_elem(&dns_names, &k)) {
			s->found = 1;
			return 1;
		}
	}
	return 0;
}

// dns_match reports whether the packet is a DNS message over UDP whose
// question name is one of the names or below one of them.
static __always_inline int dns_match(struct __sk_buff *skb, struct pkt *p,
				     __u32 *dns_off, __be16 *flags)
{
	struct udphdr uh;
	if (p->proto != IPPROTO_UDP || bpf_skb_load_bytes(skb, p->l4off, &uh, sizeof(uh)))
		return 0;
	if (uh.dest != bpf_htons(53) && uh.source != bpf_htons(53))
		return 0;
	__u32 off = p->l4off + sizeof(uh);
	__be16 hdr[6]; // id, flags, qdcount, ancount, nscount, arcount
	if (bpf_skb_load_bytes(skb, off, hdr, sizeof(hdr)) || hdr[2] != bpf_htons(1))
		return 0;
	*dns_off = off;
	*flags = hdr[1];

	struct qscan s = {.h = 0xcbf29ce484222325ULL};
	__u32 qoff = off + sizeof(hdr);
	if (skb->len <= qoff)
		return 0;
	__u32 avail = skb->len - qoff; // at least 1
	if (avail > QMAX)
		avail = QMAX;
	// Bound it to 1..QMAX in a way the verifier can follow.
	__u64 n = avail - 1;
	asm volatile("%[n] &= %[m]" : [n] "+r"(n) : [m] "i"(QMAX - 1));
	if (bpf_skb_load_bytes(skb, qoff, s.q, n + 1))
		return 0;
	bpf_loop(64, label_step, &s, 0);
	if (s.qlen < 2)
		return 0;
	bpf_loop(QMAX, hash_step, &s, 0);
	return s.found;
}

// answer turns the query around into a response with cfg.dns_rcode and no
// records, and sends it back. The query is dropped.
static __always_inline int answer(struct __sk_buff *skb, struct pkt *p, __u32 dns_off, __be16 flags)
{
	__u8 mac[12], sw[12];
	if (bpf_skb_load_bytes(skb, 0, mac, 12))
		return NO_MATCH;
	__builtin_memcpy(sw, mac + 6, 6);
	__builtin_memcpy(sw + 6, mac, 6);
	bpf_skb_store_bytes(skb, 0, sw, 12, 0);

	// Swapping addresses and ports leaves the checksums unchanged.
	if (p->v6) {
		__u8 a[32];
		__builtin_memcpy(a, p->daddr, 16);
		__builtin_memcpy(a + 16, p->saddr, 16);
		bpf_skb_store_bytes(skb, ETH_HLEN + 8, a, 32, 0);
	} else {
		__u8 a[8];
		__builtin_memcpy(a, p->daddr, 4);
		__builtin_memcpy(a + 4, p->saddr, 4);
		bpf_skb_store_bytes(skb, ETH_HLEN + 12, a, 8, 0);
	}
	__be16 ports[2];
	if (bpf_skb_load_bytes(skb, p->l4off, ports, 4))
		return NO_MATCH;
	__be16 swp[2] = {ports[1], ports[0]};
	bpf_skb_store_bytes(skb, p->l4off, swp, 4, 0);

	// QR, opcode and RD from the query, RA, rcode.
	__u16 f = bpf_ntohs(flags);
	__be16 nf = bpf_htons(0x8000 | (f & 0x7900) | 0x0080 | (cfg.dns_rcode & 0xf));
	bpf_l4_csum_replace(skb, p->l4off + 6, flags, nf, CSUM_SIZE2 | (p->v6 ? 0 : F_MANGLED0));
	bpf_skb_store_bytes(skb, dns_off + 2, &nf, 2, 0);

	bpf_clone_redirect(skb, skb->ifindex, F_INGRESS);
	count(1);
	return ACT_SHOT;
}

SEC("action")
int fault_cond(struct __sk_buff *skb)
{
	struct pkt p = {};
	if (parse(skb, &p))
		return NO_MATCH;
	if (cfg.tcp) {
		if (!tcp_match(skb, &p))
			return NO_MATCH;
		count(0);
		return ACT_OK;
	}
	if (cfg.dns) {
		__u32 dns_off = 0;
		__be16 flags = 0;
		if (!dns_match(skb, &p, &dns_off, &flags))
			return NO_MATCH;
		if (cfg.dns_answer) {
			if (bpf_ntohs(flags) & 0x8000)
				return NO_MATCH; // a response
			count(0);
			return answer(skb, &p, dns_off, flags);
		}
		count(0);
		return ACT_OK;
	}
	return NO_MATCH;
}
