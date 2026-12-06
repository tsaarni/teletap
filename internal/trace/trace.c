// SPDX-License-Identifier: GPL-2.0
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "../bpf/pidns.h"

char LICENSE[] SEC("license") = "GPL";

#define FAMILY_INET  2
#define FAMILY_INET6 10
#define ST_ESTABLISHED 1
#define ST_SYN_SENT    2
#define ST_TIME_WAIT   6
#define ST_CLOSE       7
#define ST_LISTEN      10
#define ST_NEW_SYN_RECV 12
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
	__u64 duration_ns;
	__u32 netns;
	__u32 reason;
	__s32 old_state;
	__s32 new_state;
	__u16 sport;
	__u16 dport;
	__u8 type;
	__u8 family;
	__u8 proto;
	__u8 pad;
	__u8 saddr[16];
	__u8 daddr[16];
};

const struct event *unused_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u8);
} watched SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u64);
} connect_start SEC(".maps");

struct owner_key {
	__u32 netns;
	__u16 lport;
	__u16 rport;
	__u8 proto;
	__u8 pad[3];
	__u8 laddr[16];
	__u8 raddr[16];
};

struct owner {
	__u64 cgroup_id;
	__u32 tgid;
	char comm[16];
	__u32 pad;
};

const struct owner_key *unused_owner_key __attribute__((unused));
const struct owner *unused_owner __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct owner_key);
	__type(value, struct owner);
} owners SEC(".maps");

// Process events go to their own ring buffer: an exec event with its arguments is 4 KB.
enum proc_event_type {
	PROC_EXEC = 1,
	PROC_EXIT = 2,
	PROC_SYSCALL_ERROR = 3,
};

#define FILENAME_SIZE 256
#define ARGS_SIZE     4096
#define MAX_ERRNO     4095

struct proc_record {
	__u64 ts;
	__u64 cgroup_id;
	__u64 pod_cgroup_id;
	__u32 pid;
	__u32 parent_pid;
	// The wait(2) status for PROC_EXIT, the errno for PROC_SYSCALL_ERROR.
	__u32 code;
	__u32 syscall;
	__u8 type;
	__u8 pad[3];
	char comm[16];
};

struct exec_record {
	struct proc_record h;
	__u32 args_size;
	char filename[FILENAME_SIZE];
	char args[ARGS_SIZE];
};

const struct proc_record *unused_proc_event __attribute__((unused));
const struct exec_record *unused_exec_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} proc_events SEC(".maps");

// pod_cgroups holds the cgroup IDs of the watched pods. Their containers are child cgroups.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} pod_cgroups SEC(".maps");

// syscall_filter and errno_filter are 1 for the syscall numbers and errnos to report.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} syscall_filter SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_ERRNO + 1);
	__type(key, __u32);
	__type(value, __u8);
} errno_filter SEC(".maps");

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
	// inet_put_port() clears skc_num before the move to CLOSE, but inet_sport keeps the port.
	// Only full sockets are an inet_sock: time-wait and request sockets are smaller.
	if (e->sport == 0 && e->new_state != ST_TIME_WAIT && e->new_state != ST_NEW_SYN_RECV)
		e->sport = bpf_ntohs(BPF_CORE_READ((const struct inet_sock *)sk, inet_sport));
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
		return 0;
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
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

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

static __always_inline int record_task(const struct owner_key *k, struct task_struct *task)
{
	struct owner o = {};
	o.tgid = ns_tgid(task);
	if (!o.tgid)
		return 0;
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

SEC("fentry/tcp_connect")
int BPF_PROG(on_connect, struct sock *sk)
{
	record_sock(sk, IPPROTO_TCP, 1);
	return 0;
}

SEC("fexit/inet_csk_accept")
int BPF_PROG(on_accept, struct sock *sk)
{
	__u64 ret = 0;
	if (bpf_get_func_ret(ctx, &ret))
		return 0;
	record_sock((const struct sock *)ret, IPPROTO_TCP, 1);
	return 0;
}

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
			return 0;
		sock_key(&k, sk, IPPROTO_UDP, connected);
	} else {
		return 0;
	}
	if (record_task(&k, task))
		bpf_seq_write(ctx->meta->seq, "o", 1);
	return 0;
}

// pod_cgroup returns the ID of the watched pod cgroup that task is in: its own cgroup is a container's,
// or a child cgroup of one. 0 if the task is in no watched pod.
static __always_inline __u64 pod_cgroup(struct task_struct *task)
{
	struct cgroup *cg = BPF_CORE_READ(task, cgroups, dfl_cgrp);
	for (int i = 0; i < 3 && cg; i++) {
		__u64 id = BPF_CORE_READ(cg, kn, id);
		if (bpf_map_lookup_elem(&pod_cgroups, &id))
			return id;
		cg = BPF_CORE_READ(cg, self.parent, cgroup);
	}
	return 0;
}

static __always_inline void fill_proc(struct proc_record *e, __u8 type, struct task_struct *task, __u64 pod)
{
	__builtin_memset(e, 0, sizeof(*e));
	e->ts = bpf_ktime_get_ns();
	e->type = type;
	e->pod_cgroup_id = pod;
	e->cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
	e->pid = ns_tgid(task);
	BPF_CORE_READ_INTO(&e->comm, task, group_leader, comm);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	__u64 pod = pod_cgroup(p);
	if (!pod)
		return 0;
	struct exec_record *e = bpf_ringbuf_reserve(&proc_events, sizeof(*e), 0);
	if (!e)
		return 0;
	fill_proc(&e->h, PROC_EXEC, p, pod);
	e->h.parent_pid = ns_tgid(BPF_CORE_READ(p, real_parent));
	e->filename[0] = 0;
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), BPF_CORE_READ(bprm, filename));
	// The new program's arguments are on its stack by now, between arg_start and arg_end.
	struct mm_struct *mm = BPF_CORE_READ(p, mm);
	unsigned long start = BPF_CORE_READ(mm, arg_start), end = BPF_CORE_READ(mm, arg_end);
	__u32 n = end > start ? end - start : 0;
	if (n > ARGS_SIZE)
		n = ARGS_SIZE;
	if (bpf_probe_read_user(e->args, n, (const void *)start))
		n = 0;
	e->args_size = n;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p)
{
	// The tracepoint fires for every thread. do_exit() counts the thread out of signal->live before it,
	// so 0 means the last thread of the process, even when the leader ended first.
	if (BPF_CORE_READ(p, signal, live.counter) != 0)
		return 0;
	__u64 pod = pod_cgroup(p);
	if (!pod)
		return 0;
	struct proc_record *e = bpf_ringbuf_reserve(&proc_events, sizeof(*e), 0);
	if (!e)
		return 0;
	fill_proc(e, PROC_EXIT, p, pod);
	e->code = BPF_CORE_READ(p, exit_code);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// The syscall number is in a different pt_regs field on each architecture.
struct pt_regs___x86 {
	unsigned long orig_ax;
} __attribute__((preserve_access_index));

struct pt_regs___arm64 {
	int syscallno;
} __attribute__((preserve_access_index));

static __always_inline __u32 syscall_nr(struct pt_regs *regs)
{
	if (bpf_core_field_exists(((struct pt_regs___x86 *)0)->orig_ax))
		return BPF_CORE_READ((struct pt_regs___x86 *)regs, orig_ax);
	return BPF_CORE_READ((struct pt_regs___arm64 *)regs, syscallno);
}

#define ETIMEDOUT_ 110

// skip_futex_nr is the futex syscall number while no stream wants its ETIMEDOUT errors, which Go, Java
// and C++ runtimes cause many times a second in timed waits. 0 while one does.
__u32 skip_futex_nr = 0;

// on_sys_exit runs at the end of every syscall on the node, so it is attached only while someone wants
// syscall.error events. The cheap filters come first.
SEC("tp_btf/sys_exit")
int BPF_PROG(on_sys_exit, struct pt_regs *regs, long ret)
{
	if (ret >= 0 || ret < -MAX_ERRNO)
		return 0;
	__u32 nr = syscall_nr(regs), err = -ret;
	__u8 *want = bpf_map_lookup_elem(&syscall_filter, &nr);
	if (!want || !*want)
		return 0;
	want = bpf_map_lookup_elem(&errno_filter, &err);
	if (!want || !*want)
		return 0;
	if (err == ETIMEDOUT_ && skip_futex_nr && nr == skip_futex_nr)
		return 0;
	struct task_struct *task = bpf_get_current_task_btf();
	__u64 pod = pod_cgroup(task);
	if (!pod)
		return 0;
	struct proc_record *e = bpf_ringbuf_reserve(&proc_events, sizeof(*e), 0);
	if (!e)
		return 0;
	fill_proc(e, PROC_SYSCALL_ERROR, task, pod);
	e->syscall = nr;
	e->code = err;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
