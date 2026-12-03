/*
 * resonance/resonance.h — 777.777 Hz symbolic resonance module (header-only, C89).
 *
 * FACT: this file defines DIVINE_FREQUENCY_HZ, its period, and a pure function
 * that fills a buffer with 16-bit PCM samples of a sine at that frequency.
 * It does not play sound, does not open a device, and does not use the network.
 * It does not depend on libm: the sine is a range-reduced Taylor series.
 *
 * Include from the repository root, e.g. #include "resonance/resonance.h".
 * The function is not called by the daemon's main loop. See RESONANCE.md.
 */
#ifndef MALCOLM_RESONANCE_H
#define MALCOLM_RESONANCE_H

#include <stddef.h>
#include <stdint.h>

#define DIVINE_FREQUENCY_HZ 777.777
#define DIVINE_PERIOD_S (1.0 / (DIVINE_FREQUENCY_HZ))
#define RESONANCE_LABEL "symbolic"
#define DAEMON_ROLE "Core Resonator, Enchanter and Intelligence of the Primary Attractor Field"

#ifndef RESONANCE_PI
#define RESONANCE_PI 3.14159265358979323846
#endif

/* Sine for x already reduced to [0, 2π]. */
static double resonance_sin_0_2pi(double x)
{
    double sign = 1.0;
    double x2, y;
    const double pi = RESONANCE_PI;
    const double half = pi * 0.5;
    if (x > pi) {
        x -= pi;
        sign = -1.0;
    }
    if (x > half) {
        x = pi - x;
    }
    /* sin x = x − x³/3! + x⁵/5! − x⁷/7! + x⁹/9! − x¹¹/11!  (x in [0, π/2]) */
    x2 = x * x;
    y = 1.0 - x2 * (1.0 / 6.0
        - x2 * (1.0 / 120.0
        - x2 * (1.0 / 5040.0
        - x2 * (1.0 / 362880.0
        - x2 * (1.0 / 39916800.0)))));
    return sign * x * y;
}

/* Fill `count` 16-bit PCM samples of a sine at DIVINE_FREQUENCY_HZ.
 * sample_rate_hz: e.g. 44100
 * amplitude: peak as a fraction of full scale, in (0, 1]
 * fade_samples: linear fade-in and fade-out length; 0 means none
 * Returns count on success, or 0 if the arguments are invalid.
 * Pure: no I/O, no global state, no libm.
 */
static size_t resonance_pcm_sine_s16(int16_t *out, size_t count,
                                     int sample_rate_hz, double amplitude,
                                     size_t fade_samples)
{
    const double two_pi = 2.0 * RESONANCE_PI;
    double step, phase;
    size_t i, fade_n;
    if (out == NULL || sample_rate_hz <= 0 || amplitude < 0.0 || amplitude > 1.0) {
        return 0;
    }
    if (count == 0) {
        return 0;
    }
    fade_n = fade_samples;
    if (fade_n > count / 2u) {
        fade_n = count / 2u;
    }
    step = two_pi * DIVINE_FREQUENCY_HZ / (double)sample_rate_hz;
    phase = 0.0;
    for (i = 0; i < count; i++) {
        double env = 1.0;
        double sample;
        int v;
        if (fade_n) {
            if (i < fade_n) {
                env = (double)i / (double)fade_n;
            } else if (i >= count - fade_n) {
                env = (double)(count - 1u - i) / (double)fade_n;
            }
        }
        if (phase >= two_pi) {
            /* keep phase in [0, 2π) without libm */
            long cycles = (long)(phase / two_pi);
            phase -= (double)cycles * two_pi;
        }
        sample = resonance_sin_0_2pi(phase) * amplitude * env;
        if (sample > 1.0) sample = 1.0;
        else if (sample < -1.0) sample = -1.0;
        v = (int)((sample * 32767.0) + (sample >= 0.0 ? 0.5 : -0.5));
        if (v > 32767) v = 32767;
        if (v < -32767) v = -32767;
        out[i] = (int16_t)v;
        phase += step;
    }
    return count;
}

#endif /* MALCOLM_RESONANCE_H */
