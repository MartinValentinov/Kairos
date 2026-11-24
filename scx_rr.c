#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <bpf/bpf.h>
#include <scx/common.h>
#include "scx_rr.bpf.skel.h"

static volatile int exit_req;

static void sigint_handler(int sig) {
    exit_req = 1;
}

int main(int argc, char **argv) {
    struct scx_rr *skel;
    struct bpf_link *link;

    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    skel = SCX_OPS_OPEN(rr_ops, scx_rr);
    SCX_OPS_LOAD(skel, rr_ops, scx_rr, uei);
    link = SCX_OPS_ATTACH(skel, rr_ops, scx_rr);

    printf("scx_rr running, Ctrl+C to stop\n");
    while (!exit_req && !UEI_EXITED(skel, uei)) {
        sleep(1);
    }

    bpf_link__destroy(link);
    UEI_REPORT(skel, uei);
    scx_rr__destroy(skel);
    return 0;
}