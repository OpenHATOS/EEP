// SPDX-License-Identifier: MIT OR Apache-2.0
// CO-RE eBPF process execution & lineage telemetry program for OpenHATOS EEP.
// Attaches to standard Linux kernel sched tracepoints with zero custom kernel modules.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual MIT/Apache-2.0";

enum eep_proc_event_kind {
    EEP_PROC_EXEC = 1,
    EEP_PROC_FORK = 2,
    EEP_PROC_EXIT = 3,
};

struct eep_proc_event {
    __u32 kind;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u64 timestamp_ns;
    char comm[16];
    char filename[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} eep_proc_events SEC(".maps");

static __always_inline void fill_task_ids(struct eep_proc_event *ev)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    ev->pid = (__u32)(pid_tgid >> 32);
    ev->uid = (__u32)bpf_get_current_uid_gid();
    ev->timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (task) {
        ev->ppid = BPF_CORE_READ(task, real_parent, tgid);
    }
}

SEC("tp/sched/sched_process_exec")
int handle_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct eep_proc_event *ev = bpf_ringbuf_reserve(&eep_proc_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    ev->kind = EEP_PROC_EXEC;
    fill_task_ids(ev);

    unsigned short fname_off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_str(ev->filename, sizeof(ev->filename), (const char *)ctx + fname_off);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tp/sched/sched_process_fork")
int handle_sched_process_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    struct eep_proc_event *ev = bpf_ringbuf_reserve(&eep_proc_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    ev->kind = EEP_PROC_FORK;
    ev->pid = (__u32)ctx->child_pid;
    ev->ppid = (__u32)ctx->parent_pid;
    ev->uid = (__u32)bpf_get_current_uid_gid();
    ev->timestamp_ns = bpf_ktime_get_ns();
    __builtin_memcpy(ev->comm, ctx->child_comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tp/sched/sched_process_exit")
int handle_sched_process_exit(struct trace_event_raw_sched_process_template *ctx)
{
    struct eep_proc_event *ev = bpf_ringbuf_reserve(&eep_proc_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    ev->kind = EEP_PROC_EXIT;
    ev->pid = (__u32)ctx->pid;
    ev->timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}
