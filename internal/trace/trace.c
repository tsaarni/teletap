// SPDX-License-Identifier: GPL-2.0
// TCP events and packet drops of watched network namespaces (the pods).
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define FAMILY_INET  2
#define FAMILY_INET6 10
#define ST_ESTABLISHED 1
#define ST_SYN_SENT    2
#define ST_CLOSE       7

enum event_type {
	EV_STATE = 1,
	EV_RETRANSMIT = 2,
	EV_RESET_SENT = 3,
	EV_RESET_RECEIVED = 4,
	EV_DROP = 5,
};

struct event {
	__u64 ts;
	__u64 duration_ns; // SYN_SENT -> ESTABLISHED
	__u32 netns;
	__u32 reason;      // drop reason
	__s32 old_state;
	__s32 new_state;   // also the socket state for other events
	__u16 sport;       // host byte order, for sockets the local end
	__u16 dport;
	__u8 type;
	__u8 family;
	__u8 proto;
	__u8 pad;
	__u8 saddr[16];
	__u8 daddr[16];
};

// Referenced so that bpf2go emits the Go type.
const struct event *unused_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

// Network namespace inodes to report, maintained by userspace.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u8);
} watched SEC(".maps");

// Connect start time per socket.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u64);
} connect_start SEC(".maps");

static __always_inline int is_watched(__u32 ns)
{
	return bpf_map_lookup_elem(&watched, &ns) != NULL;
}

static __always_inline __u32 sk_netns(const struct sock *sk)
{
	return BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
}

static __always_inline struct event *new_event(__u8 type, __u32 ns)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return NULL;
	__builtin_memset(e, 0, sizeof(*e));
	e->ts = bpf_ktime_get_ns();
	e->type = type;
	e->netns = ns;
	return e;
}

static __always_inline void fill_sock(struct event *e, const struct sock *sk)
{
	e->proto = IPPROTO_TCP;
	e->family = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	e->new_state = BPF_CORE_READ(sk, __sk_common.skc_state);
	if (e->family == FAMILY_INET) {
		__be32 s = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__be32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(e->saddr, &s, 4);
		__builtin_memcpy(e->daddr, &d, 4);
	} else {
		BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
}

// fill_skb reads addresses and ports from the packet headers.
static __always_inline void fill_skb(struct event *e, const struct sk_buff *skb)
{
	unsigned char *head = BPF_CORE_READ(skb, head);
	__u16 nh = BPF_CORE_READ(skb, network_header);
	__u16 proto = bpf_ntohs(BPF_CORE_READ(skb, protocol));
	unsigned char *l4;

	if (nh == (__u16)~0U)
		return;
	if (proto == 0x0800) {
		struct iphdr ip;
		if (bpf_probe_read_kernel(&ip, sizeof(ip), head + nh))
			return;
		e->family = FAMILY_INET;
		e->proto = ip.protocol;
		__builtin_memcpy(e->saddr, &ip.saddr, 4);
		__builtin_memcpy(e->daddr, &ip.daddr, 4);
		l4 = head + nh + ip.ihl * 4;
	} else if (proto == 0x86DD) {
		struct ipv6hdr ip6;
		if (bpf_probe_read_kernel(&ip6, sizeof(ip6), head + nh))
			return;
		e->family = FAMILY_INET6;
		e->proto = ip6.nexthdr;
		__builtin_memcpy(e->saddr, &ip6.saddr, 16);
		__builtin_memcpy(e->daddr, &ip6.daddr, 16);
		l4 = head + nh + sizeof(ip6);
	} else {
		return;
	}
	if (e->proto == IPPROTO_TCP || e->proto == IPPROTO_UDP) {
		__be16 ports[2];
		if (bpf_probe_read_kernel(ports, sizeof(ports), l4) == 0) {
			e->sport = bpf_ntohs(ports[0]);
			e->dport = bpf_ntohs(ports[1]);
		}
	}
}

static __always_inline __u32 skb_netns(const struct sk_buff *skb)
{
	struct net_device *dev = BPF_CORE_READ(skb, dev);
	if (dev)
		return BPF_CORE_READ(dev, nd_net.net, ns.inum);
	struct sock *sk = BPF_CORE_READ(skb, sk);
	if (sk)
		return sk_netns(sk);
	return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_state, const struct sock *sk, const int old_state, const int new_state)
{
	if (BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
		return 0;
	__u32 ns = sk_netns(sk);
	if (!is_watched(ns))
		return 0;

	__u64 key = (__u64)sk, now = bpf_ktime_get_ns(), duration = 0;
	if (new_state == ST_SYN_SENT) {
		bpf_map_update_elem(&connect_start, &key, &now, BPF_ANY);
	} else if (new_state == ST_ESTABLISHED && old_state == ST_SYN_SENT) {
		__u64 *start = bpf_map_lookup_elem(&connect_start, &key);
		if (start)
			duration = now - *start;
		bpf_map_delete_elem(&connect_start, &key);
	} else if (new_state == ST_CLOSE) {
		bpf_map_delete_elem(&connect_start, &key);
	}

	struct event *e = new_event(EV_STATE, ns);
	if (!e)
		return 0;
	fill_sock(e, sk);
	e->old_state = old_state;
	e->new_state = new_state;
	e->duration_ns = duration;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(on_retransmit, const struct sock *sk, const struct sk_buff *skb)
{
	__u32 ns = sk_netns(sk);
	if (!is_watched(ns))
		return 0;
	struct event *e = new_event(EV_RETRANSMIT, ns);
	if (!e)
		return 0;
	fill_sock(e, sk);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/tcp_send_reset")
int BPF_PROG(on_send_reset, const struct sock *sk, const struct sk_buff *skb)
{
	// Without a socket the reset answers a packet to a closed port: report
	// that packet, whose source receives the reset.
	__u32 ns = sk ? sk_netns(sk) : skb_netns(skb);
	if (!is_watched(ns))
		return 0;
	struct event *e = new_event(EV_RESET_SENT, ns);
	if (!e)
		return 0;
	if (sk) {
		fill_sock(e, sk);
	} else {
		fill_skb(e, skb);
		e->new_state = -1;
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/tcp_receive_reset")
int BPF_PROG(on_receive_reset, struct sock *sk)
{
	__u32 ns = sk_netns(sk);
	if (!is_watched(ns))
		return 0;
	struct event *e = new_event(EV_RESET_RECEIVED, ns);
	if (!e)
		return 0;
	fill_sock(e, sk);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/kfree_skb")
int BPF_PROG(on_drop, struct sk_buff *skb, void *location, enum skb_drop_reason reason)
{
	if (reason <= SKB_DROP_REASON_NOT_SPECIFIED)
		return 0; // consumed, or no reason to tell
	__u32 ns = skb_netns(skb);
	if (!is_watched(ns))
		return 0;
	struct event *e = new_event(EV_DROP, ns);
	if (!e)
		return 0;
	e->reason = reason;
	e->new_state = -1;
	fill_skb(e, skb);
	if (!e->family) {
		bpf_ringbuf_discard(e, 0); // not an IP packet, e.g. netlink
		return 0;
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}
