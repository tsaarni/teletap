// SPDX-License-Identifier: GPL-2.0
// TCP events and packet drops of watched network namespaces (the pods), and
// the processes owning their sockets.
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
#define ST_LISTEN      10
#define SOCK_STREAM_   1
#define SOCK_DGRAM_    2
#define S_IFMT_        00170000
#define S_IFSOCK_      0140000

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

// A socket's owner is recorded in process context when the connection
// starts (TCP connect and accept, a UDP datagram sent) or the socket is bound
// for receiving (TCP listen, UDP bind): by the connection's tuple, or for
// bound sockets the local address and port with a zero remote. Sockets
// already open when the pod's netns gets watched (set up before teletap
// started) are recorded once by the on_task_file iterator; a socket opened and
// closed while teletap wasn't running is not known. Entries are not deleted
// on close: the LRU evicts old ones, and a new connection on the same tuple
// overwrites.
struct owner_key {
	__u32 netns;
	__u16 lport;    // host byte order
	__u16 rport;
	__u8 proto;
	__u8 pad[3];
	__u8 laddr[16]; // IPv4 as IPv4-mapped IPv6; unspecified if bound to all
	__u8 raddr[16];
};

struct owner {
	__u64 cgroup_id; // cgroup v2 ID, the inode of the cgroup's directory
	__u32 tgid;      // in teletap's PID namespace (the node's, with hostPID)
	char comm[16];
	__u32 pad;
};

// Referenced so that bpf2go emits the Go types.
const struct owner_key *unused_owner_key __attribute__((unused));
const struct owner *unused_owner __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct owner_key);
	__type(value, struct owner);
} owners SEC(".maps");

// teletap's PID namespace, by its inode set by userspace before loading.
// Owner PIDs are recorded as teletap sees them in /proc: in kind the node is a
// container with a PID namespace of its own. Its level (depth below the root
// namespace) can't be learned in userspace, which only sees the namespaces
// below its own: ns_tgid finds it in the first process visible to teletap,
// then remembers it, plus one (0: not found yet). Each program group finds
// it for itself, the same.
const volatile __u32 pidns_inum = 0;
__u32 pidns_level1 = 0;

#define MAX_PIDNS_LEVEL 32 // the kernel's MAX_PID_NS_LEVEL

// ns_tgid returns the ID of task's thread group (process) in teletap's PID
// namespace, or 0 if the process is not visible in it.
static __always_inline __u32 ns_tgid(struct task_struct *task)
{
	struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
	if (!pid)
		return 0;
	__u32 top = BPF_CORE_READ(pid, level), lo = 0, hi = top, known = pidns_level1;
	if (known) {
		lo = hi = known - 1;
		if (top < lo)
			return 0;
	}
	for (__u32 n = 0; n < MAX_PIDNS_LEVEL; n++) {
		__u32 l = lo + n;
		if (l > hi)
			break;
		l &= MAX_PIDNS_LEVEL - 1; // numbers is a flexible array
		struct upid up;
		if (bpf_core_read(&up, sizeof(up), &pid->numbers[l]))
			return 0;
		if (BPF_CORE_READ(up.ns, ns.inum) == pidns_inum) {
			if (!known)
				pidns_level1 = l + 1;
			return up.nr;
		}
	}
	return 0;
}

static __always_inline __u32 current_tgid(void)
{
	return ns_tgid((struct task_struct *)bpf_get_current_task());
}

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

// map_v4 stores an IPv4 address as IPv4-mapped IPv6.
static __always_inline void map_v4(__u8 *dst, __be32 a)
{
	dst[10] = 0xff;
	dst[11] = 0xff;
	__builtin_memcpy(dst + 12, &a, 4);
}

static __always_inline int is_v4_mapped(const __u8 *a)
{
	__u32 w[3];
	__builtin_memcpy(w, a, sizeof(w));
	return w[0] == 0 && w[1] == 0 && w[2] == bpf_htonl(0xffff);
}

// sock_key fills the key with a socket's local and, if remote, remote end.
// An IPv6 socket talking IPv4 (IPv4-mapped addresses) uses the IPv4 fields:
// in tcp_connect its IPv6 local address is not set yet.
static __always_inline void sock_key(struct owner_key *k, const struct sock *sk, __u8 proto, int remote)
{
	__builtin_memset(k, 0, sizeof(*k));
	k->netns = sk_netns(sk);
	k->proto = proto;
	k->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (remote)
		k->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (BPF_CORE_READ(sk, __sk_common.skc_family) == FAMILY_INET6) {
		BPF_CORE_READ_INTO(&k->laddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		if (remote)
			BPF_CORE_READ_INTO(&k->raddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
		if (!is_v4_mapped(k->laddr) && !is_v4_mapped(k->raddr))
			return;
		__builtin_memset(k->laddr, 0, sizeof(k->laddr));
		__builtin_memset(k->raddr, 0, sizeof(k->raddr));
	}
	map_v4(k->laddr, BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
	if (remote)
		map_v4(k->raddr, BPF_CORE_READ(sk, __sk_common.skc_daddr));
}

// record_owner records the current process, tgid in teletap's PID namespace,
// as the owner of the key's socket. A process not visible to teletap (tgid 0)
// is not recorded.
static __always_inline void record_owner(const struct owner_key *k, __u32 tgid)
{
	if (!tgid)
		return;
	struct owner o = {};
	o.cgroup_id = bpf_get_current_cgroup_id();
	o.tgid = tgid;
	bpf_get_current_comm(o.comm, sizeof(o.comm));
	bpf_map_update_elem(&owners, k, &o, BPF_ANY);
}

// record_task records task as the owner of the key's socket unless an owner
// is recorded already (the hooks' records are newer) or the task is not
// visible in teletap's PID namespace. It returns whether it recorded. The cgroup ID is what bpf_get_current_cgroup_id returns for the
// task: its default hierarchy (v2) cgroup's kernfs ID.
static __always_inline int record_task(const struct owner_key *k, struct task_struct *task)
{
	struct owner o = {};
	o.tgid = ns_tgid(task);
	if (!o.tgid)
		return 0; // not visible to teletap
	o.cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
	BPF_CORE_READ_INTO(&o.comm, task, comm);
	return bpf_map_update_elem(&owners, k, &o, BPF_NOEXIST) == 0;
}

static __always_inline void record_sock(const struct sock *sk, __u8 proto, int remote)
{
	struct owner_key k;
	if (!sk || !is_watched(sk_netns(sk)))
		return;
	sock_key(&k, sk, proto, remote);
	record_owner(&k, current_tgid());
}

// TCP client: the source port is assigned, the SYN not sent yet.
SEC("fentry/tcp_connect")
int BPF_PROG(on_connect, struct sock *sk)
{
	record_sock(sk, IPPROTO_TCP, 1);
	return 0;
}

// TCP server. The return value is read with bpf_get_func_ret: the arguments
// after sk changed in 6.10.
SEC("fexit/inet_csk_accept")
int BPF_PROG(on_accept, struct sock *sk)
{
	__u64 ret = 0;
	if (bpf_get_func_ret(ctx, &ret))
		return 0;
	record_sock((const struct sock *)ret, IPPROTO_TCP, 1);
	return 0;
}

// TCP listener: owns the connections not accepted yet. Not inet_listen:
// MPTCP sockets (Go listens with MPTCP by default) listen through their TCP
// subflow without it. The return value is read with bpf_get_func_ret: a
// backlog argument was dropped in newer kernels.
SEC("fexit/inet_csk_listen_start")
int BPF_PROG(on_listen, struct sock *sk)
{
	__u64 ret = 1;
	if (bpf_get_func_ret(ctx, &ret) == 0 && (int)ret == 0)
		record_sock(sk, IPPROTO_TCP, 0);
	return 0;
}

static __always_inline void bound(struct socket *sock, int ret)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (ret == 0 && sk && BPF_CORE_READ(sk, sk_protocol) == IPPROTO_UDP)
		record_sock(sk, IPPROTO_UDP, 0);
}

// UDP server: the bound local address and port.
SEC("fexit/inet_bind")
int BPF_PROG(on_bind, struct socket *sock, struct sockaddr *uaddr, int addr_len, int ret)
{
	bound(sock, ret);
	return 0;
}

SEC("fexit/inet6_bind")
int BPF_PROG(on_bind6, struct socket *sock, struct sockaddr *uaddr, int addr_len, int ret)
{
	bound(sock, ret);
	return 0;
}

// udp_sent records the sender of a UDP datagram, connected or not, unless
// already recorded for the tuple: this runs for every datagram.
static __always_inline void udp_sent(struct owner_key *k, const struct sock *sk)
{
	if (!sk || BPF_CORE_READ(sk, sk_protocol) != IPPROTO_UDP)
		return;
	k->netns = sk_netns(sk);
	if (!is_watched(k->netns))
		return;
	k->proto = IPPROTO_UDP;
	__u32 tgid = current_tgid();
	struct owner *o = bpf_map_lookup_elem(&owners, k);
	if (o && o->tgid == tgid)
		return;
	record_owner(k, tgid);
}

SEC("fentry/udp_send_skb")
int BPF_PROG(on_udp_send, struct sk_buff *skb, struct flowi4 *fl4)
{
	struct owner_key k;
	__builtin_memset(&k, 0, sizeof(k));
	map_v4(k.laddr, BPF_CORE_READ(fl4, saddr));
	map_v4(k.raddr, BPF_CORE_READ(fl4, daddr));
	k.lport = bpf_ntohs(BPF_CORE_READ(fl4, uli.ports.sport));
	k.rport = bpf_ntohs(BPF_CORE_READ(fl4, uli.ports.dport));
	udp_sent(&k, BPF_CORE_READ(skb, sk));
	return 0;
}

SEC("fentry/udp_v6_send_skb")
int BPF_PROG(on_udp6_send, struct sk_buff *skb, struct flowi6 *fl6)
{
	struct owner_key k;
	__builtin_memset(&k, 0, sizeof(k));
	BPF_CORE_READ_INTO(&k.laddr, fl6, saddr.in6_u.u6_addr8);
	BPF_CORE_READ_INTO(&k.raddr, fl6, daddr.in6_u.u6_addr8);
	k.lport = bpf_ntohs(BPF_CORE_READ(fl6, uli.ports.sport));
	k.rport = bpf_ntohs(BPF_CORE_READ(fl6, uli.ports.dport));
	udp_sent(&k, BPF_CORE_READ(skb, sk));
	return 0;
}

// Sockets open when it runs, for those set up before teletap started or
// before their pod's netns was watched: TCP listeners and UDP sockets bound
// but not connected by the local address and port, connected ones by the
// tuple. Run by userspace after adding netns to watched. The kernel skips
// threads that share the files of their thread group leader. Writes a byte
// per owner recorded.
SEC("iter/task_file")
int on_task_file(struct bpf_iter__task_file *ctx)
{
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	if (!task || !file)
		return 0;
	if ((BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT_) != S_IFSOCK_)
		return 0;
	struct socket *sock = BPF_CORE_READ(file, private_data);
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk || !is_watched(sk_netns(sk)))
		return 0;
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != FAMILY_INET && family != FAMILY_INET6)
		return 0;

	// MPTCP sockets (Go listens with MPTCP) have the addresses of their
	// first TCP subflow, or are plain TCP after a fallback.
	__u16 type = BPF_CORE_READ(sk, sk_type), proto = BPF_CORE_READ(sk, sk_protocol);
	int connected = BPF_CORE_READ(sk, __sk_common.skc_dport) != 0;
	struct owner_key k;
	if (type == SOCK_STREAM_ && (proto == IPPROTO_TCP || proto == IPPROTO_MPTCP)) {
		if (BPF_CORE_READ(sk, __sk_common.skc_state) == ST_LISTEN)
			sock_key(&k, sk, IPPROTO_TCP, 0);
		else if (connected)
			sock_key(&k, sk, IPPROTO_TCP, 1);
		else
			return 0;
	} else if (type == SOCK_DGRAM_ && proto == IPPROTO_UDP) {
		if (!connected && BPF_CORE_READ(sk, __sk_common.skc_num) == 0)
			return 0; // not bound
		sock_key(&k, sk, IPPROTO_UDP, connected);
	} else {
		return 0;
	}
	if (record_task(&k, task))
		bpf_seq_write(ctx->meta->seq, "o", 1);
	return 0;
}
