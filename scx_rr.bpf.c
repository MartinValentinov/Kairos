#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

void BPF_STRUCT_OPS(rr_enqueue, struct task_struct *p, u64 enq_flags) {
    scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(rr_exit, struct scx_exit_info *ei) {
    UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(rr_ops,
    .enqueue    = (void *)rr_enqueue,
    .exit       = (void *)rr_exit,
    .timeout_ms = 10000,
    .name       = "rr"
);