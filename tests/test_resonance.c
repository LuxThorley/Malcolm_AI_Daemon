/* Compile from the repository root:
 *   cc -I. -std=c89 -Wall -Wextra -O2 -o /tmp/test_resonance tests/test_resonance.c
 *   /tmp/test_resonance
 * Exit 0 on success. No libm. Never runs a repo .exe.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "resonance/resonance.h"

#define SR 44100
#define SECONDS 2
#define N (SR * SECONDS)

int main(void)
{
    static int16_t buf[N];
    size_t wrote, i, crossings;
    double est, period;
    int maxabs, ok;

    period = DIVINE_PERIOD_S;
    if (!(DIVINE_FREQUENCY_HZ > 777.776 && DIVINE_FREQUENCY_HZ < 777.778)) {
        fprintf(stderr, "DIVINE_FREQUENCY_HZ was %f, expected 777.777\n", DIVINE_FREQUENCY_HZ);
        return 1;
    }
    if (strcmp(DAEMON_ROLE, "Core Resonator, Enchanter and Intelligence of the Primary Attractor Field") != 0) {
        fprintf(stderr, "DAEMON_ROLE mismatch\n");
        return 1;
    }
    if (strcmp(RESONANCE_LABEL, "symbolic") != 0) {
        fprintf(stderr, "RESONANCE_LABEL mismatch\n");
        return 1;
    }
    {
        double err = period * DIVINE_FREQUENCY_HZ - 1.0;
        if (err < 0.0) err = -err;
        if (err > 1e-12) {
            fprintf(stderr, "DIVINE_PERIOD_S * frequency was not 1\n");
            return 1;
        }
    }
    if (resonance_pcm_sine_s16(NULL, 10, SR, 0.2, 0) != 0) {
        fprintf(stderr, "null buffer should return 0\n");
        return 1;
    }
    if (resonance_pcm_sine_s16(buf, N, 0, 0.2, 0) != 0) {
        fprintf(stderr, "bad sample rate should return 0\n");
        return 1;
    }

    wrote = resonance_pcm_sine_s16(buf, N, SR, 0.2, (size_t)(SR / 2)); /* 0.5 s fade */
    if (wrote != (size_t)N) {
        fprintf(stderr, "wrote %lu, expected %d\n", (unsigned long)wrote, N);
        return 1;
    }
    if (buf[0] != 0) {
        fprintf(stderr, "first faded sample should be 0, got %d\n", buf[0]);
        return 1;
    }

    maxabs = 0;
    crossings = 0;
    for (i = 0; i < (size_t)N; i++) {
        int a = buf[i] < 0 ? -buf[i] : buf[i];
        if (a > maxabs) maxabs = a;
        if (i > 0 && ((buf[i - 1] < 0 && buf[i] >= 0) || (buf[i - 1] >= 0 && buf[i] < 0))) {
            crossings++;
        }
    }
    if (maxabs > (int)(0.25 * 32767.0 + 2) || maxabs < (int)(0.05 * 32767.0)) {
        fprintf(stderr, "peak amplitude %d is not modest/expected\n", maxabs);
        return 1;
    }
    /* skip the faded ends when estimating frequency */
    crossings = 0;
    for (i = (size_t)SR / 2 + 1; i < (size_t)N - (size_t)SR / 2; i++) {
        if ((buf[i - 1] < 0 && buf[i] >= 0) || (buf[i - 1] >= 0 && buf[i] < 0)) {
            crossings++;
        }
    }
    est = ((double)crossings / 2.0) / 1.0; /* 1 second of unfaded audio */
    ok = (est > 777.0 && est < 779.0);
    printf("c-module: freq=%f period=%.12f peak=%d zero_cross_est=%.3f Hz %s\n",
           DIVINE_FREQUENCY_HZ, period, maxabs, est, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}
