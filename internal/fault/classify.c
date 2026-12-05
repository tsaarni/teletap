// SPDX-License-Identifier: GPL-2.0
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define TCX_NEXT -1
#define TCX_DROP 2

#define ETH_HLEN   14
#define P_IP       0x0800
#define P_IPV6     0x86DD
#define F_INGRESS  1
#define F_MANGLED0 0x20
#define CSUM_SIZE2 2

#define ROOT_MAJOR 0x7474
#define MAX_RULES  15

#define K_SYN    1
#define K_SYNACK 2
#define K_FIN    4
#define K_RST    8

#define QMAX 128

struct rule {
	__u32 used;
	__u32 fault;
	__u32 class_minor;
	__u8 peer_src;
	__u8 any_peer;
	__u8 any_port;
	__u8 tcp;
	__u8 tcp_kinds;
	__u8 has_after;
	__u8 conn_pct;
	__u8 close_reset;
	__u8 dns;
	__u8 dns_answer;
	__u8 dns_rcode;
	__u8 pad;
	__u64 after_bytes;
	__u64 after_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_RULES);
	__type(key, __u32);
	__type(value, struct rule);
} rules SEC(".maps");

struct peer_key {
	__u32 prefixlen;
	__u32 rule;
	__u8 addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct peer_key);
	__type(value, __u8);
} peers SEC(".maps");

struct port_key {
	__u32 rule;
	__u32 port;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct port_key);
	__type(value, __u8);
} ports SEC(".maps");

struct name_key {
	__u32 len;
	__u32 pad;
	__u64 hash;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct name_key);
	__type(value, __u32);
} dns_names SEC(".maps");


struct flow_key {
	__u32 fault;
	__u8 saddr[16];
	__u8 daddr[16];
	__be16 sport;
	__be16 dport;
};

struct flow_state {
	__u64 first_ns;
	__u32 base;
	__u32 matched;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_state);
} flows SEC(".maps");

struct counter {
	__u64 matched;
	__u64 answered;
	__u64 flows;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct counter);
} counters SEC(".maps");

struct pkt {
	__u32 l4off;
	__u8 proto;
	__u8 v6;
	__u8 frag;
	__u8 has_ports;
	__be16 sport, dport;
	__u8 saddr[16];
	__u8 daddr[16];
	__u8 peer[16];
};

static __always_inline struct counter *counter(__u32 fault)
{
	struct counter *c = bpf_map_lookup_elem(&counters, &fault);
	if (c)
		return c;
	struct counter zero = {};
	bpf_map_update_elem(&counters, &fault, &zero, BPF_NOEXIST);
	return bpf_map_lookup_elem(&counters, &fault);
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
		p->proto = ip.protocol;
		p->l4off = ETH_HLEN + ip.ihl * 4;
		p->frag = (ip.frag_off & bpf_htons(0x1fff)) != 0;
		__builtin_memcpy(p->saddr, &ip.saddr, 4);
		__builtin_memcpy(p->daddr, &ip.daddr, 4);
	} else if (proto == bpf_htons(P_IPV6)) {
		struct ipv6hdr ip6;
		if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip6, sizeof(ip6)))
			return -1;
		p->v6 = 1;
		p->proto = ip6.nexthdr;
		p->l4off = ETH_HLEN + sizeof(ip6);
		__builtin_memcpy(p->saddr, &ip6.saddr, 16);
		__builtin_memcpy(p->daddr, &ip6.daddr, 16);
	} else {
		return -1;
	}
	if (!p->frag && (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP)) {
		__be16 ports[2];
		if (bpf_skb_load_bytes(skb, p->l4off, ports, 4) == 0) {
			p->sport = ports[0];
			p->dport = ports[1];
			p->has_ports = 1;
		}
	}
	return 0;
}

static __always_inline void set_peer(struct pkt *p, int src)
{
	const __u8 *a = src ? p->saddr : p->daddr;
	if (p->v6) {
		__builtin_memcpy(p->peer, a, 16);
	} else {
		__builtin_memset(p->peer, 0, 10);
		p->peer[10] = 0xff;
		p->peer[11] = 0xff;
		__builtin_memcpy(p->peer + 12, a, 4);
	}
}

static __always_inline __u64 end_hash(const __u8 *addr, __be16 port)
{
	__u64 h = 0xcbf29ce484222325ULL;
	for (int i = 0; i < 16; i++)
		h = (h ^ addr[i]) * 0x100000001b3ULL;
	h = (h ^ (port & 0xff)) * 0x100000001b3ULL;
	h = (h ^ (port >> 8)) * 0x100000001b3ULL;
	return h;
}

static __always_inline __u32 conn_bucket(struct pkt *p)
{
	__u64 h = end_hash(p->saddr, p->sport) ^ end_hash(p->daddr, p->dport);
	h ^= h >> 33;
	h *= 0xff51afd7ed558ccdULL;
	h ^= h >> 33;
	return h % 100;
}

static __noinline int tcp_match(struct __sk_buff *skb, struct pkt *p, struct rule *r)
{
	struct tcphdr th;
	if (p->proto != IPPROTO_TCP || p->frag || bpf_skb_load_bytes(skb, p->l4off, &th, sizeof(th)))
		return 0;
	if (r->tcp_kinds) {
		__u8 k = 0;
		if (th.syn)
			k |= th.ack ? K_SYNACK : K_SYN;
		if (th.fin)
			k |= K_FIN;
		if (th.rst)
			k |= K_RST;
		if (!(k & r->tcp_kinds))
			return 0;
	}
	if (r->conn_pct && conn_bucket(p) >= r->conn_pct)
		return 0;
	int progress = r->has_after || r->after_ns || r->close_reset;

	struct flow_key key = {.fault = r->fault, .sport = th.source, .dport = th.dest};
	__builtin_memcpy(key.saddr, p->saddr, 16);
	__builtin_memcpy(key.daddr, p->daddr, 16);
	__u32 seq = bpf_ntohl(th.seq);
	__u64 now = bpf_ktime_get_ns();
	struct flow_state *st;
	if (th.syn) {
		struct flow_state init = {.first_ns = now, .base = seq + 1};
		bpf_map_update_elem(&flows, &key, &init, BPF_ANY);
		if (progress)
			return 0;
		st = bpf_map_lookup_elem(&flows, &key);
	} else {
		st = bpf_map_lookup_elem(&flows, &key);
		if (!st) {
			struct flow_state init = {.first_ns = now, .base = seq};
			bpf_map_update_elem(&flows, &key, &init, BPF_NOEXIST);
			st = bpf_map_lookup_elem(&flows, &key);
		}
	}
	if (!st)
		return 0;
	if (r->after_ns && now - st->first_ns < r->after_ns)
		return 0;
	if (r->has_after) {
		__u32 hdr = p->l4off + th.doff * 4;
		if (skb->len <= hdr)
			return 0;
		__u64 end = (__u64)(__u32)(seq - st->base) + (skb->len - hdr);
		if (end <= r->after_bytes)
			return 0;
	}
	if (!st->matched) {
		st->matched = 1;
		struct counter *c = counter(r->fault);
		if (c)
			__sync_fetch_and_add(&c->flows, 1);
		if (r->close_reset && !th.rst) {
			__be16 old, new;
			if (bpf_skb_load_bytes(skb, p->l4off + 12, &old, 2) == 0) {
				new = (old & bpf_htons(0xff00)) | bpf_htons(0x0014);
				bpf_skb_store_bytes(skb, p->l4off + 12, &new, 2, 0);
				bpf_l4_csum_replace(skb, p->l4off + 16, old, new, CSUM_SIZE2);
			}
		}
		return 2;
	}
	return 1;
}

struct qscan {
	__u8 q[QMAX];
	__u64 starts_lo, starts_hi;
	__u64 h;
	__u32 pos, qlen;
	__u32 rules;
};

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
		return 1;
	s->pos = pos + l + 1;
	return 0;
}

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
		__u32 *rules = bpf_map_lookup_elem(&dns_names, &k);
		if (rules)
			s->rules |= *rules;
	}
	return 0;
}

struct dnsq {
	__u32 off;
	__be16 flags;
	__u32 rules;
};

static __noinline int dns_scan(struct __sk_buff *skb, struct pkt *p, struct dnsq *d)
{
	if (p->proto != IPPROTO_UDP || !p->has_ports)
		return 0;
	if (p->dport != bpf_htons(53) && p->sport != bpf_htons(53))
		return 0;
	__u32 off = p->l4off + sizeof(struct udphdr);
	__be16 hdr[6];
	if (bpf_skb_load_bytes(skb, off, hdr, sizeof(hdr)) || hdr[2] != bpf_htons(1))
		return 0;
	d->off = off;
	d->flags = hdr[1];

	struct qscan s = {.h = 0xcbf29ce484222325ULL};
	__u32 qoff = off + sizeof(hdr);
	if (skb->len <= qoff)
		return 0;
	__u32 avail = skb->len - qoff;
	if (avail > QMAX)
		avail = QMAX;
	__u64 n = avail - 1;
	asm volatile("%[n] &= %[m]" : [n] "+r"(n) : [m] "i"(QMAX - 1));
	if (bpf_skb_load_bytes(skb, qoff, s.q, n + 1))
		return 0;
	bpf_loop(64, label_step, &s, 0);
	if (s.qlen < 2)
		return 0;
	bpf_loop(QMAX, hash_step, &s, 0);
	d->rules = s.rules;
	return 0;
}

static __noinline int answer(struct __sk_buff *skb, struct pkt *p, struct dnsq *d, __u32 rcode)
{
	__u8 mac[12], sw[12];
	if (bpf_skb_load_bytes(skb, 0, mac, 12))
		return TCX_NEXT;
	__builtin_memcpy(sw, mac + 6, 6);
	__builtin_memcpy(sw + 6, mac, 6);
	bpf_skb_store_bytes(skb, 0, sw, 12, 0);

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
	__be16 swp[2] = {p->dport, p->sport};
	bpf_skb_store_bytes(skb, p->l4off, swp, 4, 0);

	__u16 f = bpf_ntohs(d->flags);
	__be16 nf = bpf_htons(0x8000 | (f & 0x7900) | 0x0080 | (rcode & 0xf));
	bpf_l4_csum_replace(skb, p->l4off + 6, d->flags, nf, CSUM_SIZE2 | (p->v6 ? 0 : F_MANGLED0));
	bpf_skb_store_bytes(skb, d->off + 2, &nf, 2, 0);

	bpf_clone_redirect(skb, skb->ifindex, F_INGRESS);
	return TCX_DROP;
}

static __always_inline int rule_matches(struct pkt *p, struct rule *r, __u32 k)
{
	if (!r->any_port) {
		if (!p->has_ports)
			return 0;
		struct port_key a = {.rule = k, .port = bpf_ntohs(p->sport)};
		struct port_key b = {.rule = k, .port = bpf_ntohs(p->dport)};
		if (!bpf_map_lookup_elem(&ports, &a) && !bpf_map_lookup_elem(&ports, &b))
			return 0;
	}
	if (!r->any_peer) {
		set_peer(p, r->peer_src);
		struct peer_key pk = {.prefixlen = 32 + 128, .rule = k};
		__builtin_memcpy(pk.addr, p->peer, 16);
		if (!bpf_map_lookup_elem(&peers, &pk))
			return 0;
	}
	return 1;
}

SEC("tcx/egress")
int classify(struct __sk_buff *skb)
{
	struct pkt p = {};
	if (parse(skb, &p))
		return TCX_NEXT;
	struct dnsq d = {};
	int dns_done = 0;
	__u32 i;
	bpf_for(i, 0, MAX_RULES) {
		__u32 k = i;
		struct rule *r = bpf_map_lookup_elem(&rules, &k);
		if (!r || !r->used)
			break;
		if (!rule_matches(&p, r, k))
			continue;
		if (r->tcp && !tcp_match(skb, &p, r))
			continue;
		if (r->dns) {
			if (!dns_done) {
				dns_scan(skb, &p, &d);
				dns_done = 1;
			}
			if (!(d.rules & (1U << (k & 31))))
				continue;
			if (r->dns_answer && (bpf_ntohs(d.flags) & 0x8000))
				continue;
		}
		struct counter *c = counter(r->fault);
		if (c)
			__sync_fetch_and_add(&c->matched, 1);
		if (r->dns && r->dns_answer) {
			if (c)
				__sync_fetch_and_add(&c->answered, 1);
			return answer(skb, &p, &d, r->dns_rcode);
		}
		if (r->class_minor)
			skb->priority = (ROOT_MAJOR << 16) | r->class_minor;
		return TCX_NEXT;
	}
	return TCX_NEXT;
}
