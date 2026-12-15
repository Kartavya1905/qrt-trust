/*
 * qrt_syncd.c - QRT-Trust guest clock-sync responder for QNX Neutrino.
 *
 * Sections: 1. protocol  2. helpers  3. serve loop (bounded by -n exchanges and -T seconds)
 *
 * Request  (host -> guest, 16 bytes): magic u32, seq u32, pad u64
 * Reply    (guest -> host, 32 bytes): magic u32, seq u32, cycles_per_sec u64, guest_rx u64, guest_tx u64
 *   guest_rx = ClockCycles() read immediately after the request was received
 *   guest_tx = ClockCycles() read immediately before the reply is sent
 * All integers little-endian (x86_64 guest). No logging happens between guest_rx and guest_tx.
 *
 * Build: qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra -o qrt_syncd qrt_syncd.c -lsocket
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/socket.h>
#include <sys/syspage.h>
#include <unistd.h>

#define MAGIC 0x51525453u /* "QRTS" */

struct req { uint32_t magic, seq; uint64_t pad; };
struct rep { uint32_t magic, seq; uint64_t cps, rx, tx; };

static int recv_all(int fd, void *p, size_t n)
{
    char *c = p;
    while (n) {
        ssize_t r = recv(fd, c, n, 0);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return -1; }
        c += r; n -= (size_t)r;
    }
    return 0;
}

static int send_all(int fd, const void *p, size_t n)
{
    const char *c = p;
    while (n) {
        ssize_t r = send(fd, c, n, 0);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return -1; }
        c += r; n -= (size_t)r;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int port = 7070, prio = 30, maxn = 100000, life = 120, o;
    while ((o = getopt(argc, argv, "p:P:n:T:")) != -1) {
        switch (o) {
        case 'p': port = atoi(optarg); break;
        case 'P': prio = atoi(optarg); break;
        case 'n': maxn = atoi(optarg); break;
        case 'T': life = atoi(optarg); break;
        default: fprintf(stderr, "usage: qrt_syncd [-p port] [-P prio 1..63] [-n max_exchanges] [-T max_seconds]\n"); return 2;
        }
    }
    if (prio < 1 || prio > 63 || maxn < 1 || life < 1 || life > 3600 || port < 1024 || port > 65535) return 2;
    struct sched_param sp = {.sched_priority = prio};
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp)) { perror("sched"); return 1; }
    alarm((unsigned)life); /* default SIGALRM action terminates: the daemon can never linger */

    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_ANY)};
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 1)) { perror("bind/listen"); return 1; }
    printf("qrt_syncd listening on %d (prio %d, max %d exchanges, %d s)\n", port, prio, maxn, life);
    fflush(stdout);

    int fd = accept(ls, 0, 0);
    if (fd < 0) { perror("accept"); return 1; }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    int served = 0;
    while (served < maxn) {
        struct req q;
        if (recv_all(fd, &q, sizeof q)) break;
        uint64_t rx = ClockCycles();
        if (q.magic != MAGIC) break;
        struct rep r = {MAGIC, q.seq, cps, rx, 0};
        r.tx = ClockCycles();
        if (send_all(fd, &r, sizeof r)) break;
        served++;
    }
    printf("served %d exchanges\n", served);
    close(fd); close(ls);
    return 0;
}
