/*
 * qrt_workload.c - QRT-Trust periodic real-time workload for QNX Neutrino 8.0.
 *
 * Sections:
 *   1. Configuration + argument validation (all loops are bounded)
 *   2. Clock helpers (ClockCycles <-> CLOCK_MONOTONIC base pair, no assumed epochs)
 *   3. Trace markers (TraceEvent user events, optional)
 *   4. Measured loop: absolute release -> start -> bounded busy work -> completion
 *   5. Export AFTER the measured loop (JSON Lines), nothing is written inside it
 *
 * Timestamps are raw ClockCycles(); the exporter records cycles_per_sec and a
 * (cycles, CLOCK_MONOTONIC) base pair so the host can convert and validate.
 *
 * Build: qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra -o qrt_workload qrt_workload.c
 */
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <sys/trace.h>
#include <sys/utsname.h>

#define MAX_JOBS 100000u
#define MARK_START    (_NTO_TRACE_USERFIRST + 1u)  /* a = job index, b = low 32 bits of start cycles */
#define MARK_COMPLETE (_NTO_TRACE_USERFIRST + 2u)  /* a = job index, b = low 32 bits of end cycles   */
#define NS 1000000000ull

/* ---- 1. configuration ------------------------------------------------- */
struct cfg {
    uint32_t period_us, deadline_us, work_us, jobs, prio, cpu;
    uint32_t delay_us, delay_every;  /* intentional application delay (experiment D) */
    int markers;
    const char *out;
};

struct sample { uint64_t release, start, end, deadline, injected; };
static struct sample samples[MAX_JOBS];

static void usage(void)
{
    fprintf(stderr,
        "usage: qrt_workload [-p period_us] [-d deadline_us] [-w work_us] [-n jobs] [-P prio]\n"
        "                    [-c cpu] [-D delay_us -E every_n] [-M] [-o file]\n"
        "  defaults: p=10000 d=p w=2000 n=200 P=20 c=0 o=/tmp/qrt_samples.jsonl; -M disables markers\n"
        "  limits: period 100us..10s, work+delay < 1s, jobs <= %u, prio 1..63\n", MAX_JOBS);
}

static int parse(int argc, char **argv, struct cfg *c)
{
    int o;
    *c = (struct cfg){10000, 0, 2000, 200, 20, 0, 0, 0, 1, "/tmp/qrt_samples.jsonl"};
    while ((o = getopt(argc, argv, "p:d:w:n:P:c:D:E:Mo:")) != -1) {
        switch (o) {
        case 'p': c->period_us = strtoul(optarg, 0, 10); break;
        case 'd': c->deadline_us = strtoul(optarg, 0, 10); break;
        case 'w': c->work_us = strtoul(optarg, 0, 10); break;
        case 'n': c->jobs = strtoul(optarg, 0, 10); break;
        case 'P': c->prio = strtoul(optarg, 0, 10); break;
        case 'c': c->cpu = strtoul(optarg, 0, 10); break;
        case 'D': c->delay_us = strtoul(optarg, 0, 10); break;
        case 'E': c->delay_every = strtoul(optarg, 0, 10); break;
        case 'M': c->markers = 0; break;
        case 'o': c->out = optarg; break;
        default: return -1;
        }
    }
    if (!c->deadline_us) c->deadline_us = c->period_us;
    if (c->period_us < 100 || c->period_us > 10000000u) return -1;
    if (c->jobs < 1 || c->jobs > MAX_JOBS) return -1;
    if (c->prio < 1 || c->prio > 63) return -1;
    if ((uint64_t)c->work_us + c->delay_us >= 1000000u) return -1;
    if (c->delay_us && !c->delay_every) return -1;
    if (c->cpu >= (uint32_t)_syspage_ptr->num_cpu) return -1;
    return 0;
}

/* ---- 2. clocks ---------------------------------------------------------- */
static uint64_t mono_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * NS + (uint64_t)t.tv_nsec;
}

/* Tightest (cycles, monotonic) pair over several tries; window = cycles spent between the two reads. */
static void base_pair(uint64_t *cyc, uint64_t *mono, uint64_t *window)
{
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < 64; i++) {
        uint64_t c0 = ClockCycles(), m = mono_ns(), c1 = ClockCycles();
        if (c1 - c0 < best) { best = c1 - c0; *cyc = c0 + (c1 - c0) / 2; *mono = m; }
    }
    *window = best;
}

static uint64_t ns_to_cycles(uint64_t ns, uint64_t cps)
{
    return (uint64_t)(((unsigned __int128)ns * cps) / NS);
}

/* ---- 3. markers ----------------------------------------------------------- */
static inline void mark(int on, unsigned code, uint32_t job, uint64_t cycles)
{
    if (on) TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, code, (int)job, (int)(uint32_t)cycles);
}

/* ---- 5. export ------------------------------------------------------------ */
static int export_samples(const struct cfg *c, uint64_t cps, uint64_t bc, uint64_t bm, uint64_t bw, uint64_t first_rel_mono)
{
    struct utsname u;
    FILE *f = fopen(c->out, "w");
    if (!f) { perror("fopen"); return -1; }
    uname(&u);
    fprintf(f, "{\"type\":\"header\",\"format\":\"qrt-workload-export/1\",\"cycles_per_sec\":%" PRIu64
               ",\"base_cycles\":%" PRIu64 ",\"base_mono_ns\":%" PRIu64 ",\"base_window_cycles\":%" PRIu64
               ",\"first_release_mono_ns\":%" PRIu64 ",\"pid\":%d,\"tid\":%d,\"pinned_cpu\":%u,\"num_cpus\":%u"
               ",\"priority\":%u,\"policy\":\"SCHED_FIFO\",\"period_us\":%u,\"deadline_us\":%u,\"work_us\":%u"
               ",\"jobs\":%u,\"delay_us\":%u,\"delay_every\":%u,\"markers\":%s,\"sysname\":\"%s\",\"release\":\"%s\"}\n",
            cps, bc, bm, bw, first_rel_mono, (int)getpid(), (int)pthread_self(), c->cpu,
            (unsigned)_syspage_ptr->num_cpu, c->prio, c->period_us, c->deadline_us, c->work_us, c->jobs,
            c->delay_us, c->delay_every, c->markers ? "true" : "false", u.sysname, u.release);
    for (uint32_t i = 0; i < c->jobs; i++)
        fprintf(f, "{\"type\":\"job\",\"i\":%u,\"release\":%" PRIu64 ",\"start\":%" PRIu64 ",\"end\":%" PRIu64
                   ",\"deadline\":%" PRIu64 ",\"injected_cycles\":%" PRIu64 "}\n",
                i, samples[i].release, samples[i].start, samples[i].end, samples[i].deadline, samples[i].injected);
    return fclose(f);
}

/* ---- 4. main / measured loop ------------------------------------------------ */
int main(int argc, char **argv)
{
    struct cfg c;
    if (parse(argc, argv, &c)) { usage(); return 2; }

    if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)(1u << c.cpu)) == -1) { perror("runmask"); return 1; }
    struct sched_param sp = {.sched_priority = (int)c.prio};
    int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    if (rc) { fprintf(stderr, "setschedparam: %s\n", strerror(rc)); return 1; }

    uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    uint64_t period_ns = (uint64_t)c.period_us * 1000u;
#ifndef QRT_CANDIDATE_EXTRA_US
#define QRT_CANDIDATE_EXTRA_US 0   /* M14: candidate build adds per-job computation (a real code change, not an input) */
#endif
    uint64_t work_cyc = ns_to_cycles(((uint64_t)c.work_us + QRT_CANDIDATE_EXTRA_US) * 1000u, cps);
    uint64_t dl_cyc = ns_to_cycles((uint64_t)c.deadline_us * 1000u, cps);
    uint64_t delay_cyc = ns_to_cycles((uint64_t)c.delay_us * 1000u, cps);

    uint64_t bc = 0, bm = 0, bw = 0;
    base_pair(&bc, &bm, &bw);
    uint64_t first = bm + 50u * 1000000u; /* first release 50 ms after setup */

    for (uint32_t i = 0; i < c.jobs; i++) {
        uint64_t rel_mono = first + (uint64_t)i * period_ns;
        struct timespec ts = {.tv_sec = (time_t)(rel_mono / NS), .tv_nsec = (long)(rel_mono % NS)};
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR) {}

        uint64_t start = ClockCycles();                         /* actual execution start */
        uint64_t rel = bc + ns_to_cycles(rel_mono - bm, cps);   /* scheduled release, cycles domain */
        mark(c.markers, MARK_START, i, start);

        uint64_t inj = (c.delay_every && (i % c.delay_every) == c.delay_every - 1u) ? delay_cyc : 0;
        uint64_t target = start + work_cyc + inj;               /* bounded busy work */
        while (ClockCycles() < target) {}

        uint64_t end = ClockCycles();                           /* completion */
        mark(c.markers, MARK_COMPLETE, i, end);
        samples[i] = (struct sample){rel, start, end, rel + dl_cyc, inj};
    }

    /* ---- export outside the measured interval ---- */
    if (export_samples(&c, cps, bc, bm, bw, first)) return 1;
    uint32_t miss = 0;
    uint64_t maxlat = 0;
    for (uint32_t i = 0; i < c.jobs; i++) {
        miss += samples[i].end > samples[i].deadline;
        if (samples[i].start - samples[i].release > maxlat) maxlat = samples[i].start - samples[i].release;
    }
    printf("jobs=%u misses=%u max_release_to_start_ns=%" PRIu64 " out=%s pid=%d tid=%d\n", c.jobs, miss,
           (uint64_t)(((unsigned __int128)maxlat * NS) / cps), c.out, (int)getpid(), (int)pthread_self());
    return 0;
}
