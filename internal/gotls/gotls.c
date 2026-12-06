// SPDX-License-Identifier: GPL-2.0
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "../bpf/pidns.h"

char LICENSE[] SEC("license") = "GPL";

#define LABEL_SIZE  32
#define RANDOM_SIZE 32
#define SECRET_SIZE 64

// The label is a Go string constant. It is sent as its address: its page of the binary may not be in
// memory, as nothing reads it without a KeyLogWriter, and a uprobe cannot fault it in.
struct key_record {
	__u64 pod_cgroup_id;
	__u64 label;
	__u32 pid;
	__u8 label_len;
	__u8 secret_len;
	__u8 pad[2];
	__u8 random[RANDOM_SIZE];
	__u8 secret[SECRET_SIZE];
};

const struct key_record *unused_key_record __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
} keys SEC(".maps");

// pod_cgroups holds the cgroup IDs of the pods being captured. Their containers are child cgroups.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} pod_cgroups SEC(".maps");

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

// Go's register ABI passes integer arguments in AX, BX, CX, DI, SI, R8, R9, R10, R11 on amd64 and in
// R0 to R15 on arm64. The field names differ per architecture: CO-RE picks the node's.
struct pt_regs___x86 {
	unsigned long ax, bx, cx, di, si, r8, r9, r10, r11;
} __attribute__((preserve_access_index));

struct pt_regs___arm64 {
	__u64 regs[31];
} __attribute__((preserve_access_index));

struct go_args {
	__u64 label, label_len, random, random_len, secret, secret_len;
};

static __always_inline void read_args(struct pt_regs *ctx, struct go_args *a)
{
	if (bpf_core_field_exists(((struct pt_regs___x86 *)0)->ax)) {
		struct pt_regs___x86 *r = (void *)ctx;
		a->label = BPF_CORE_READ(r, bx);
		a->label_len = BPF_CORE_READ(r, cx);
		a->random = BPF_CORE_READ(r, di);
		a->random_len = BPF_CORE_READ(r, si);
		a->secret = BPF_CORE_READ(r, r9);
		a->secret_len = BPF_CORE_READ(r, r10);
	} else {
		struct pt_regs___arm64 *r = (void *)ctx;
		a->label = BPF_CORE_READ(r, regs[1]);
		a->label_len = BPF_CORE_READ(r, regs[2]);
		a->random = BPF_CORE_READ(r, regs[3]);
		a->random_len = BPF_CORE_READ(r, regs[4]);
		a->secret = BPF_CORE_READ(r, regs[6]);
		a->secret_len = BPF_CORE_READ(r, regs[7]);
	}
}

// on_write_key_log runs at the entry of crypto/tls.(*Config).writeKeyLog(label string, clientRandom,
// secret []byte), before its check for a nil KeyLogWriter, so it sees the keys of every handshake.
SEC("uprobe")
int on_write_key_log(struct pt_regs *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 pod = pod_cgroup(task);
	if (!pod)
		return 0;
	struct go_args a;
	read_args(ctx, &a);
	// Labels are up to 31 bytes, secrets up to 48.
	if (a.random_len != RANDOM_SIZE || a.label_len == 0 || a.label_len >= LABEL_SIZE || a.secret_len == 0 ||
	    a.secret_len >= SECRET_SIZE)
		return 0;
	// The verifier needs the bound as a mask: the barrier stops clang from dropping it after the check.
	__u32 secret_len = a.secret_len;
	barrier_var(secret_len);
	secret_len &= SECRET_SIZE - 1;
	struct key_record *e = bpf_ringbuf_reserve(&keys, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->pod_cgroup_id = pod;
	e->pid = ns_tgid(task);
	if (bpf_probe_read_user(e->random, RANDOM_SIZE, (void *)a.random) ||
	    bpf_probe_read_user(e->secret, secret_len, (void *)a.secret)) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	e->label = a.label;
	e->label_len = a.label_len;
	e->secret_len = secret_len;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
