// SPDX-License-Identifier: Apache-2.0

#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <bench.h>
#include <ex.h>

enum { SAMPLES = 21, OPERANDS = 32, FIELD_CALLS = 32768 };

struct stamp {
    uint64_t cycles;
    uint64_t ns;
};

struct samples {
    uint64_t cycles[SAMPLES];
    uint64_t ns[SAMPLES];
};

static struct stamp
read_stamp(int fd)
{
    struct timespec ts;
    struct {
        uint64_t cycles, enabled, running;
    } counter;

    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    if (read(fd, &counter, sizeof(counter)) != sizeof(counter) ||
        !counter.running || counter.enabled != counter.running) {
        fprintf(stderr, "Could not read a continuously running cycle counter\n");
        exit(EXIT_FAILURE);
    }
    return (struct stamp){counter.cycles, (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec};
}

static void
record(struct samples *results, int sample, struct stamp start, struct stamp end)
{
    if (sample >= 0) {
        results->cycles[sample] = end.cycles - start.cycles;
        results->ns[sample] = end.ns - start.ns;
    }
}

static void
report(const char *name, struct samples *results, unsigned calls)
{
    qsort(results->cycles, SAMPLES, sizeof(uint64_t), CMPFUNC);
    qsort(results->ns, SAMPLES, sizeof(uint64_t), CMPFUNC);
    printf("%-14s %14.2f cycles %14.2f ns\n", name,
           (double)results->cycles[SAMPLES / 2] / calls,
           (double)results->ns[SAMPLES / 2] / calls);
}

static void
benchmark_fields(int fd)
{
    fp2_t a[OPERANDS], b[OPERANDS], out;
    struct samples mul, sqr, mul2, sqr2;

    // Give both implementations the same canonical operands.
    for (unsigned i = 0; i < OPERANDS; i++) {
        uint8_t seed = i;
        uint8_t bytes[4][FP_ENCODED_BYTES];
        shake256((uint8_t *)bytes, sizeof(bytes), &seed, sizeof(seed));
        fp_decode_reduce(&a[i].re, bytes[0], sizeof(bytes[0]));
        fp_decode_reduce(&a[i].im, bytes[1], sizeof(bytes[1]));
        fp_decode_reduce(&b[i].re, bytes[2], sizeof(bytes[2]));
        fp_decode_reduce(&b[i].im, bytes[3], sizeof(bytes[3]));
    }

    // Sample -1 warms the code and data caches.
    for (int sample = -1; sample < SAMPLES; sample++) {
        struct stamp start = read_stamp(fd);
        for (unsigned i = 0; i < FIELD_CALLS; i++)
            fp_mul(&out.re, &a[i % OPERANDS].re, &b[i % OPERANDS].re);
        record(&mul, sample, start, read_stamp(fd));

        start = read_stamp(fd);
        for (unsigned i = 0; i < FIELD_CALLS; i++)
            fp_sqr(&out.re, &a[i % OPERANDS].re);
        record(&sqr, sample, start, read_stamp(fd));

        start = read_stamp(fd);
        for (unsigned i = 0; i < FIELD_CALLS; i++)
            fp2_mul(&out, &a[i % OPERANDS], &b[i % OPERANDS]);
        record(&mul2, sample, start, read_stamp(fd));

        start = read_stamp(fd);
        for (unsigned i = 0; i < FIELD_CALLS; i++)
            fp2_sqr(&out, &a[i % OPERANDS]);
        record(&sqr2, sample, start, read_stamp(fd));
    }
    report("fp_mul", &mul, FIELD_CALLS);
    report("fp_sqr", &sqr, FIELD_CALLS);
    report("fp2_mul", &mul2, FIELD_CALLS);
    report("fp2_sqr", &sqr2, FIELD_CALLS);
}

static void
benchmark_api(int fd)
{
    unsigned char pk[2][PUBLICKEY_BYTES], sk[2][SECRETKEY_BYTES], shared[2][32];
    struct samples keypair, exchange;

    for (int sample = -1; sample < SAMPLES; sample++) {
        struct stamp start = read_stamp(fd);
        int alice = mike_keypair(pk[0], sk[0]);
        int bob = mike_keypair(pk[1], sk[1]);
        record(&keypair, sample, start, read_stamp(fd));
        if (!alice || !bob) {
            fprintf(stderr, "Key generation failed\n");
            exit(EXIT_FAILURE);
        }

        start = read_stamp(fd);
        alice = mike_exchange(shared[0], pk[1], sk[0]);
        bob = mike_exchange(shared[1], pk[0], sk[1]);
        record(&exchange, sample, start, read_stamp(fd));
        if (!alice || !bob || memcmp(shared[0], shared[1], sizeof(shared[0])) != 0) {
            fprintf(stderr, "Key agreement failed\n");
            exit(EXIT_FAILURE);
        }
    }
    report("mike_keypair", &keypair, 2);
    report("mike_exchange", &exchange, 2);
}

int
main(void)
{
    struct perf_event_attr attr = {
        .type = PERF_TYPE_HARDWARE,
        .size = sizeof(attr),
        .config = PERF_COUNT_HW_CPU_CYCLES,
        .read_format = PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
        .pinned = 1,
        .exclude_kernel = 1,
        .exclude_hv = 1,
    };
    int fd = syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
    if (fd < 0) {
        perror("perf_event_open");
        return EXIT_FAILURE;
    }
    benchmark_fields(fd);
    benchmark_api(fd);
    close(fd);
    return EXIT_SUCCESS;
}
