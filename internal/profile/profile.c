// SPDX-License-Identifier: GPL-2.0
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "../bpf/pidns.h"

char LICENSE[] SEC("license") = "GPL";

#define MAX_STACK_DEPTH 127
#define EFAULT 14

struct sample_key {
	__u64 cgroup;
	__u32 pid;
	__s32 user_stack;
	__s32 kernel_stack;
	__u32 pad;
};

// Cgroup IDs of the profiled containers and their child cgroups.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct sample_key);
	__type(value, __u64);
} samples SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, 16384);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, MAX_STACK_DEPTH * sizeof(__u64));
} stacks SEC(".maps");

// Samples per cgroup that could not be stored.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u64);
} lost SEC(".maps");

static __always_inline int add(void *map, void *key)
{
	__u64 one = 1;
	__u64 *n = bpf_map_lookup_elem(map, key);

	if (n) {
		__sync_fetch_and_add(n, 1);
		return 0;
	}
	if (bpf_map_update_elem(map, key, &one, BPF_NOEXIST) == 0)
		return 0;
	// Another CPU may have added the key since the lookup.
	n = bpf_map_lookup_elem(map, key);
	if (n) {
		__sync_fetch_and_add(n, 1);
		return 0;
	}
	return -1;
}

// -EFAULT means no stack of that kind (a sample in user mode has no kernel stack); other errors, such
// as -EEXIST for a stack hashing to a bucket held by another stack, lose the sample.
static __always_inline bool stack_lost(__s32 id)
{
	return id < 0 && id != -EFAULT;
}

SEC("perf_event")
int on_sample(struct bpf_perf_event_data *ctx)
{
	__u64 cgroup = bpf_get_current_cgroup_id();

	if (!bpf_map_lookup_elem(&cgroups, &cgroup))
		return 0;

	struct sample_key key;
	__builtin_memset(&key, 0, sizeof(key));
	key.cgroup = cgroup;
	key.pid = current_tgid();
	key.kernel_stack = bpf_get_stackid(ctx, &stacks, 0);
	key.user_stack = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);

	if (stack_lost(key.kernel_stack) || stack_lost(key.user_stack) || add(&samples, &key))
		add(&lost, &cgroup);
	return 0;
}
