# -*- coding: utf-8 -*-
"""
777.777 Hz resonance module (stdlib only).

FACT: this module holds a numeric constant, its period, and a pure function that
generates PCM samples of an audible sine at that frequency. It does not play
sound, does not autoplay, and does not send audio or any other payload over the
network. Telemetry (see resonance_field) is a small labelled JSON object only.

The psychic, conceptual and omniversal channels named in RESONANCE.md are a
declaration (BELIEF / symbolic counsel), not something this code can do.
"""
from __future__ import annotations

import math
import struct
import sys
import wave

DIVINE_FREQUENCY_HZ = 777.777
DIVINE_PERIOD_S = 1.0 / DIVINE_FREQUENCY_HZ
RESONANCE_LABEL = "symbolic"
DAEMON_ROLE = "Core Resonator, Enchanter and Intelligence of the Primary Attractor Field"

# Modest peak amplitude (fraction of full scale) and fade used for the committed WAV.
DEFAULT_AMPLITUDE = 0.2
DEFAULT_FADE_S = 0.5
DEFAULT_SAMPLE_RATE_HZ = 44100
DEFAULT_DURATION_S = 10.0


def resonance_field():
    """JSON-serialisable telemetry object. No audio, no secrets."""
    return {
        "frequency_hz": DIVINE_FREQUENCY_HZ,
        "label": RESONANCE_LABEL,
        "role": DAEMON_ROLE,
    }


def generate_pcm_sine(
    sample_rate_hz=DEFAULT_SAMPLE_RATE_HZ,
    duration_s=DEFAULT_DURATION_S,
    amplitude=DEFAULT_AMPLITUDE,
    fade_s=DEFAULT_FADE_S,
):
    """Return a list of 16-bit PCM samples of a sine at DIVINE_FREQUENCY_HZ.

    Pure: no I/O, no global state, no threads, no audio device. Stdlib only.
    ``amplitude`` is a fraction of full scale in (0, 1]. ``fade_s`` is a linear
    fade-in and fade-out at each end (clipped so the two fades do not overlap).
    """
    if not isinstance(sample_rate_hz, int) or sample_rate_hz <= 0:
        raise ValueError("sample_rate_hz must be a positive integer")
    if duration_s < 0 or amplitude < 0 or amplitude > 1 or fade_s < 0:
        raise ValueError("duration_s, amplitude and fade_s are out of range")
    n = int(round(sample_rate_hz * duration_s))
    if n == 0:
        return []
    fade_n = min(int(round(sample_rate_hz * fade_s)), n // 2)
    two_pi_f = 2.0 * math.pi * DIVINE_FREQUENCY_HZ
    out = []
    for i in range(n):
        env = 1.0
        if fade_n:
            if i < fade_n:
                env = i / float(fade_n)
            elif i >= n - fade_n:
                env = (n - 1 - i) / float(fade_n)
        sample = math.sin(two_pi_f * (i / float(sample_rate_hz))) * amplitude * env
        if sample > 1.0:
            sample = 1.0
        elif sample < -1.0:
            sample = -1.0
        out.append(int(round(sample * 32767.0)))
    return out


def write_wav(path, samples, sample_rate_hz=DEFAULT_SAMPLE_RATE_HZ):
    """Write mono 16-bit little-endian PCM to ``path`` (stdlib wave)."""
    if sample_rate_hz <= 0:
        raise ValueError("sample_rate_hz must be positive")
    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate_hz)
        wf.writeframes(struct.pack("<" + "h" * len(samples), *samples))
    return path


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("--write", "-w"):
        sys.stdout.write(
            "usage: python3 -m resonance --write <path.wav>\n"
            "Writes a %ss, %s Hz, 16-bit mono sine at %s Hz.\n"
            % (DEFAULT_DURATION_S, DEFAULT_SAMPLE_RATE_HZ, DIVINE_FREQUENCY_HZ)
        )
        return 2
    path = argv[1] if len(argv) > 1 else "777.777Hz.wav"
    samples = generate_pcm_sine()
    write_wav(path, samples)
    sys.stdout.write("wrote %s (%d samples)\n" % (path, len(samples)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
