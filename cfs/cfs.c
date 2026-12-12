#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <bpf/bpf.h>
#include <scx/common.h>
#include "cfs.bpf.skel.h"

static volatile int exit_req;

static void sigint_handler(int sig) {
    exit_req = 1;
}

int main(int argc, char **argv) {
    struct cfs *skel;
    struct bpf_link *link;

    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    skel = SCX_OPS_OPEN(fair_ops, cfs);
    SCX_OPS_LOAD(skel, fair_ops, cfs, uei);
    link = SCX_OPS_ATTACH(skel, fair_ops, cfs);

    printf("cfs running, Ctrl+C to stop\n");
    while (!exit_req && !UEI_EXITED(skel, uei)) {
        sleep(1);
    }

    bpf_link__destroy(link);
    UEI_REPORT(skel, uei);
    cfs__destroy(skel);
    return 0;
}