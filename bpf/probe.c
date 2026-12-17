// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// DriftHalt eBPF probe: sched_process_exec telemetry + LSM enforcement.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define FILENAME_LEN 256
#define COMM_LEN 16
#define EPERM 1
#define OVERLAYFS_SUPER_MAGIC 0x794c7630

struct exec_event {
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 pad;
	__u64 cgroup_id;
	__u64 inode;
	__u32 device;
	__u8 is_memfd;
	__u8 is_overlay;
	__u8 reserved[2];
	char comm[COMM_LEN];
	char filename[FILENAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); /* 16 MiB */
} events SEC(".maps");

/* Key: inode number. Value: 1 = deny execution (enforce mode). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, __u8);
} deny_inodes SEC(".maps");

/* Key: 0. Value: 1 = enforce mode enabled from userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} enforce_cfg SEC(".maps");

static __always_inline int is_container_cgroup(__u64 cgroup_id)
{
	/* Host init / root cgroup typically maps to id 1. Skip host noise. */
	return cgroup_id > 1;
}

static __always_inline int starts_with_memfd(const char *s)
{
	char p[6];

	if (bpf_probe_read_kernel_str(p, sizeof(p), s) < 0)
		return 0;
	return p[0] == 'm' && p[1] == 'e' && p[2] == 'm' &&
	       p[3] == 'f' && p[4] == 'd' && p[5] == ':';
}

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct task_struct *task;
	struct task_struct *parent;
	struct exec_event *e;
	struct file *exe;
	struct inode *inode;
	__u64 cgroup_id;
	__u32 fname_off;
	const char *filename;

	cgroup_id = bpf_get_current_cgroup_id();
	if (!is_container_cgroup(cgroup_id))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	__builtin_memset(e, 0, sizeof(*e));

	task = (struct task_struct *)bpf_get_current_task();
	e->pid = BPF_CORE_READ(task, tgid);
	parent = BPF_CORE_READ(task, real_parent);
	if (parent)
		e->ppid = BPF_CORE_READ(parent, tgid);
	e->uid = (__u32)BPF_CORE_READ(task, cred, uid.val);
	e->cgroup_id = cgroup_id;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	fname_off = ctx->__data_loc_filename & 0xFFFF;
	filename = (const char *)((void *)ctx + fname_off);
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), filename);
	e->is_memfd = starts_with_memfd(e->filename);

	exe = BPF_CORE_READ(task, mm, exe_file);
	if (exe) {
		inode = BPF_CORE_READ(exe, f_inode);
		if (inode) {
			e->inode = BPF_CORE_READ(inode, i_ino);
			e->device = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
			if (BPF_CORE_READ(inode, i_sb, s_magic) == OVERLAYFS_SUPER_MAGIC)
				e->is_overlay = 1;
		}
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(bprm_check_security, struct linux_binprm *bprm)
{
	__u32 key = 0;
	__u8 *enforce;
	__u64 cgroup_id;
	__u64 ino;
	__u8 *denied;
	struct file *file;
	struct inode *inode;
	const unsigned char *name;
	char dname[8];

	enforce = bpf_map_lookup_elem(&enforce_cfg, &key);
	if (!enforce || !*enforce)
		return 0;

	cgroup_id = bpf_get_current_cgroup_id();
	if (!is_container_cgroup(cgroup_id))
		return 0;

	file = BPF_CORE_READ(bprm, file);
	if (!file)
		return 0;

	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return 0;

	ino = BPF_CORE_READ(inode, i_ino);
	denied = bpf_map_lookup_elem(&deny_inodes, &ino);
	if (denied && *denied)
		return -EPERM;

	/* Block anonymous memfd execution in enforce mode. */
	name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	if (name && bpf_probe_read_kernel_str(dname, sizeof(dname), name) > 0) {
		if (dname[0] == 'm' && dname[1] == 'e' && dname[2] == 'm' &&
		    dname[3] == 'f' && dname[4] == 'd')
			return -EPERM;
	}

	return 0;
}
