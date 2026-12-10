//
//  hosttest.c
//  Runs the phone's UAT memory logic on the PC, under ASan and UBSan.
//
//  Built and run by tools/hosttest.sh. The code under test is lara/kexploit/uat_core.h,
//  the same header lara/kexploit/utils.m includes, so a bad write here is a bad write on
//  the phone.
//
//    hosttest [seconds]     run the churn for N seconds (default 5), exit 2 on a problem
//    hosttest --inject      write into memory that was unmapped, like v8 did; must fail
//

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../lara/kexploit/uat_core.h"

#define HOST_THREADS 4

static uat_core g_core;
static volatile int g_stop;

static void host_log(void *ctx, const char *fmt, ...)
{
    va_list ap;
    (void)ctx;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
}

static void *worker(void *arg)
{
    long idx = (long)arg;
    unsigned long round = 0;

    while (!g_stop) {
        round++;
        uat_core_round(&g_core, (int)idx, round);
    }
    return NULL;
}

// The v8 fault, on purpose: map two slots, give the second one back, then write into it.
static int inject_bad_write(void)
{
    unsigned char *p = mmap(NULL, (size_t)(2 * UAT_SLOT), PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANON, -1, 0);
    volatile unsigned char *v;
    if (p == MAP_FAILED) {
        printf("inject: mmap failed\n");
        return 1;
    }
    munmap(p + UAT_SLOT, UAT_SLOT);
    v = (volatile unsigned char *)(p + UAT_SLOT);   /* no longer mapped */
    *v = 0x0b;
    printf("inject: the bad write was NOT caught\n");
    return 0;
}

int main(int argc, char **argv)
{
    pthread_t th[HOST_THREADS];
    unsigned long rounds = 0, pages = 0, err = 0;
    int seconds = 5;
    int t;

    if (argc > 1 && strcmp(argv[1], "--inject") == 0) {
        if (inject_bad_write() == 0) return 2;   /* a pass here is a failure */
        return 0;                                /* never reached when ASan works */
    }
    if (argc > 1) seconds = atoi(argv[1]);
    if (seconds <= 0) seconds = 5;

    memset(&g_core, 0, sizeof(g_core));
    g_core.log = host_log;

    printf("hosttest: %d threads, %d s, 16k tags, 4x2MB churn\n", HOST_THREADS, seconds);
    for (int i = 0; i < HOST_THREADS; i++) {
        if (pthread_create(&th[i], NULL, worker, (void *)(long)i) != 0) {
            printf("hosttest: pthread_create failed for thread %d\n", i);
            return 2;
        }
    }

    for (t = 0; t < seconds; t++) sleep(1);

    g_stop = 1;
    for (int i = 0; i < HOST_THREADS; i++) pthread_join(th[i], NULL);

    for (int i = 0; i < HOST_THREADS; i++) {
        rounds += g_core.c[i].rounds;
        pages += g_core.c[i].pages;
        err += g_core.c[i].err;
        printf("thread %d: rounds=%lu maps=%lu err=%lu slot=%d\n",
               i, g_core.c[i].rounds, g_core.c[i].pages, g_core.c[i].err, g_core.c[i].slot);
    }

    printf("hosttest: total rounds=%lu pages=%lu err=%lu hits=%lu changed=%lu\n",
           rounds, pages, err, g_core.hits, g_core.changed);

    if (g_core.hits || g_core.changed) {
        printf("hosttest: FAIL - a tag came back or a page changed on the PC\n");
        return 2;
    }
    if (err) {
        printf("hosttest: FAIL - %lu mapping calls failed\n", err);
        return 2;
    }
    if (rounds == 0) {
        printf("hosttest: FAIL - no round completed\n");
        return 2;
    }
    printf("hosttest: PASS\n");
    return 0;
}
