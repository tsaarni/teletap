// SPDX-License-Identifier: GPL-2.0
// PIDs as teletap sees them. A kind node is a container itself, so the root PID namespace of
// bpf_get_current_pid_tgid() is not teletap's: set pidns_inum to the inode of teletap's.

#pragma once

const volatile __u32 pidns_inum = 0;
__u32 pidns_level1 = 0;

#define MAX_PIDNS_LEVEL 32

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
		l &= MAX_PIDNS_LEVEL - 1;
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
