// SPDX-License-Identifier: GPL-2.0
// Redirect faults: cgroup connect4/connect6 hooks on a pod's cgroup that
// rewrite the destination of the pod's TCP connect() calls. One instance per
// pod, with that pod's redirect faults as rules in fault order: the first
// matching rule wins.
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_RULES 16
#define ALLOW     1

struct rule {
	__u32 used;
	__u32 pct;      // share of connections, 1..100
	__u32 any_peer; // no peer conditions
	__u32 any_port; // no port conditions
	__u32 has4;     // target has an IPv4 address
	__u32 has6;     // target has an IPv6 address
	__u8 to4[4];    // target, network order
	__u8 to6[16];
	__u16 to_port;  // host order, 0 = keep the port
	__u16 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_RULES);
	__type(key, __u32);
	__type(value, struct rule);
} rules SEC(".maps");

// Peer networks per rule. Addresses are IPv6, IPv4 as ::ffff:a.b.c.d.
struct peer_key {
	__u32 prefixlen; // 32 for the rule, then address bits
	__u32 rule;
	__u8 addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct peer_key);
	__type(value, __u8);
} peers SEC(".maps");

struct port_key {
	__u32 rule;
	__u32 port; // host order
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct port_key);
	__type(value, __u8);
} ports SEC(".maps");

// Per rule: [2*i] connects to its peers and ports, [2*i+1] redirected.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2 * MAX_RULES);
	__type(key, __u32);
	__type(value, __u64);
} counts SEC(".maps");

static __always_inline void count(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&counts, &i);
	if (v)
		__sync_fetch_and_add(v, 1);
}

// match returns the index of the first rule that takes the connection to
// addr (IPv6 or IPv4-mapped) and port, or -1.
static __always_inline int match(const __u8 *addr, __u32 port)
{
	__u32 i;
	bpf_for(i, 0, MAX_RULES) {
		__u32 k = i;
		struct rule *r = bpf_map_lookup_elem(&rules, &k);
		if (!r || !r->used)
			return -1;
		if (!r->any_peer) {
			struct peer_key pk = {.prefixlen = 32 + 128, .rule = k};
			__builtin_memcpy(pk.addr, addr, 16);
			if (!bpf_map_lookup_elem(&peers, &pk))
				continue;
		}
		if (!r->any_port) {
			struct port_key pt = {.rule = k, .port = port};
			if (!bpf_map_lookup_elem(&ports, &pt))
				continue;
		}
		count(2 * k);
		if (r->pct < 100 && bpf_get_prandom_u32() % 100 >= r->pct)
			continue;
		return k;
	}
	return -1;
}

SEC("cgroup/connect4")
int redirect4(struct bpf_sock_addr *ctx)
{
	if (ctx->protocol != IPPROTO_TCP)
		return ALLOW;
	__u8 addr[16] = {[10] = 0xff, [11] = 0xff};
	__u32 ip = ctx->user_ip4;
	__builtin_memcpy(addr + 12, &ip, 4);
	int i = match(addr, bpf_ntohs(ctx->user_port));
	if (i < 0)
		return ALLOW;
	__u32 k = i;
	struct rule *r = bpf_map_lookup_elem(&rules, &k);
	if (!r || !r->has4)
		return ALLOW;
	__u32 to;
	__builtin_memcpy(&to, r->to4, 4);
	ctx->user_ip4 = to;
	if (r->to_port)
		ctx->user_port = bpf_htons(r->to_port);
	count(2 * k + 1);
	return ALLOW;
}

SEC("cgroup/connect6")
int redirect6(struct bpf_sock_addr *ctx)
{
	if (ctx->protocol != IPPROTO_TCP)
		return ALLOW;
	__u32 a[4] = {ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3]};
	int i = match((const __u8 *)a, bpf_ntohs(ctx->user_port));
	if (i < 0)
		return ALLOW;
	__u32 k = i;
	struct rule *r = bpf_map_lookup_elem(&rules, &k);
	if (!r)
		return ALLOW;
	// An IPv4 peer reached through a dual-stack socket keeps its mapped form.
	int mapped = a[0] == 0 && a[1] == 0 && a[2] == bpf_htonl(0xffff);
	if (mapped) {
		if (!r->has4)
			return ALLOW;
		__u32 to;
		__builtin_memcpy(&to, r->to4, 4);
		ctx->user_ip6[3] = to;
	} else {
		if (!r->has6)
			return ALLOW;
		__u32 to[4];
		__builtin_memcpy(to, r->to6, 16);
		ctx->user_ip6[0] = to[0];
		ctx->user_ip6[1] = to[1];
		ctx->user_ip6[2] = to[2];
		ctx->user_ip6[3] = to[3];
	}
	if (r->to_port)
		ctx->user_port = bpf_htons(r->to_port);
	count(2 * k + 1);
	return ALLOW;
}
