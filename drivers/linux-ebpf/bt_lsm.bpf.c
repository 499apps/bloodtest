// BloodTest Linux CO-RE eBPF LSM Driver (zero signing fees!).
// Hooks: bprm_check_security, file_open, socket_connect.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../include/bt_driver_abi.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} bt_events SEC(".maps");

SEC("lsm/bprm_check_security")
int BPF_PROG(bt_bprm_check, struct linux_binprm *bprm) {
    struct bt_kernel_event *ev = bpf_ringbuf_reserve(&bt_events, sizeof(*ev), 0);
    if (!ev) return 0;
    ev->abi_version = BT_ABI_VERSION;
    ev->event_kind = BT_EV_PROC_CREATE;
    ev->pid = bpf_get_current_pid_tgid() >> 32;
    ev->timestamp_ns = bpf_ktime_get_ns();
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(bt_file_open, struct file *file) {
    (void)file;
    return 0;
}
