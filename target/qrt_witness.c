/*
 * qrt_witness.c - QNX 8.0 request/response workload for the independent deadline witness (M13).
 *
 * Sections: 1. protocol  2. worker (native QNX message passing)  3. network front end (bounded by -n and -T)
 *
 * A host client sends a request over TCP. The front-end thread stamps guest_rx, forwards the job to a
 * SCHED_FIFO worker thread with MsgSend() (native QNX IPC), the worker stamps exec_start, busy-executes
 * work_us + delay_us (delay is the host-selected injected slowdown), stamps exec_end and MsgReply()s;
 * the front end stamps ipc_done and guest_tx, then replies. All stamps are raw ClockCycles(); guest_rx
 * is also taken as CLOCK_MONOTONIC so the host can compare both guest clocks across a VM pause.
 *
 * Request  (16 B): magic u32 "QRTW", seq u32, work_us u32, delay_us u32
 * Reply    (88 B): magic u32, seq u32, cps u64, guest_rx u64, ipc_send u64, exec_start u64, exec_end u64,
 *                  ipc_done u64, guest_tx u64, guest_rx_mono_ns u64, pid u32, worker_tid u32, worker_prio u32, pad u32
 * Little-endian (x86_64 guest). Nothing is logged between guest_rx and guest_tx.
 *
 * Build: qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra -o qrt_witness qrt_witness.c -lsocket
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/socket.h>
#include <sys/syspage.h>
#include <time.h>
#include <unistd.h>

/* --- 1. protocol --------------------------------------------------------------------------------- */
#define MAGIC 0x57545251u /* "QRTW" */
struct req { uint32_t magic, seq, work_us, delay_us; };
struct rep {
    uint32_t magic, seq;
    uint64_t cps, rx, ipc_send, exec_start, exec_end, ipc_done, tx, rx_mono_ns;
    uint32_t pid, worker_tid, worker_prio, pad;
};
struct job { uint32_t work_us, delay_us; };
struct done { uint64_t exec_start, exec_end; uint32_t tid, prio; };

static uint64_t g_cps;
static int g_chid;

/* --- 2. worker ---------------------------------------------------------------------------------- */
static void *worker(void *arg)
{
    (void)arg;
    for (;;) {
        struct job j;
        int rcvid = MsgReceive(g_chid, &j, sizeof j, NULL);
        if (rcvid <= 0) continue;                       /* pulses / errors carry no job */
        struct done d;
        d.exec_start = ClockCycles();
        uint64_t us = (uint64_t)j.work_us + j.delay_us;
        uint64_t end = d.exec_start + us * g_cps / 1000000u;
        while (ClockCycles() < end) { }                  /* busy execution: the measured work */
        d.exec_end = ClockCycles();
        struct sched_param sp; int pol;
        pthread_getschedparam(pthread_self(), &pol, &sp);
        d.tid = (uint32_t)pthread_self(); d.prio = (uint32_t)sp.sched_priority;
        MsgReply(rcvid, 0, &d, sizeof d);
    }
    return NULL;
}

/* --- 3. network front end ------------------------------------------------------------------------ */
static int io_all(int fd, void *p, size_t n, int rx)
{
    char *c = p;
    while (n) {
        ssize_t r = rx ? recv(fd, c, n, 0) : send(fd, c, n, 0);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return -1; }
        c += r; n -= (size_t)r;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int port = 7070, prio = 30, wprio = 40, maxn = 100000, life = 300, o;
    while ((o = getopt(argc, argv, "p:P:W:n:T:")) != -1) {
        switch (o) {
        case 'p': port = atoi(optarg); break;
        case 'P': prio = atoi(optarg); break;
        case 'W': wprio = atoi(optarg); break;
        case 'n': maxn = atoi(optarg); break;
        case 'T': life = atoi(optarg); break;
        default: fprintf(stderr, "usage: qrt_witness [-p port] [-P net_prio] [-W worker_prio] [-n max_requests] [-T max_seconds]\n"); return 2;
        }
    }
    if (prio < 1 || prio > 63 || wprio < 1 || wprio > 63 || maxn < 1 || life < 1 || life > 3600 || port < 1024 || port > 65535) return 2;
    g_cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    struct sched_param sp = {.sched_priority = prio};
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp)) { perror("sched"); return 1; }
    alarm((unsigned)life); /* default SIGALRM action terminates: never lingers */

    g_chid = ChannelCreate(0);
    if (g_chid < 0) { perror("ChannelCreate"); return 1; }
    pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setinheritsched(&at, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&at, SCHED_FIFO);
    struct sched_param wp = {.sched_priority = wprio};
    pthread_attr_setschedparam(&at, &wp);
    pthread_t wt;
    if (pthread_create(&wt, &at, worker, NULL)) { perror("pthread_create"); return 1; }
    int coid = ConnectAttach(0, 0, g_chid, _NTO_SIDE_CHANNEL, 0);
    if (coid < 0) { perror("ConnectAttach"); return 1; }

    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_ANY)};
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 1)) { perror("bind/listen"); return 1; }
    printf("qrt_witness listening on %d (net prio %d, worker prio %d, max %d, %d s)\n", port, prio, wprio, maxn, life);
    fflush(stdout);
    int fd = accept(ls, 0, 0);
    if (fd < 0) { perror("accept"); return 1; }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);

    int served = 0;
    while (served < maxn) {
        struct req q;
        if (io_all(fd, &q, sizeof q, 1)) break;
        uint64_t rx = ClockCycles();
        struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
        if (q.magic != MAGIC || (uint64_t)q.work_us + q.delay_us > 1000000u) break;
        struct rep r; memset(&r, 0, sizeof r);
        r.magic = MAGIC; r.seq = q.seq; r.cps = g_cps; r.rx = rx;
        r.rx_mono_ns = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
        struct job j = {q.work_us, q.delay_us};
        struct done d;
        r.ipc_send = ClockCycles();
        if (MsgSend(coid, &j, sizeof j, &d, sizeof d) < 0) { perror("MsgSend"); break; }
        r.ipc_done = ClockCycles();
        r.exec_start = d.exec_start; r.exec_end = d.exec_end; r.worker_tid = d.tid; r.worker_prio = d.prio;
        r.pid = (uint32_t)getpid();
        r.tx = ClockCycles();
        if (io_all(fd, &r, sizeof r, 0)) break;
        served++;
    }
    printf("served %d requests\n", served);
    close(fd); close(ls);
    return 0;
}
