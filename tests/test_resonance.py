# -*- coding: utf-8 -*-
"""Tests for the 777.777 Hz resonance module and the Sentinel heartbeat payload."""
from __future__ import annotations

import json
import re
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / ".sentinel"))

from resonance.resonance import (  # noqa: E402
    DEFAULT_AMPLITUDE,
    DEFAULT_DURATION_S,
    DEFAULT_SAMPLE_RATE_HZ,
    DIVINE_FREQUENCY_HZ,
    DIVINE_PERIOD_S,
    RESONANCE_LABEL,
    DAEMON_ROLE,
    generate_pcm_sine,
    resonance_field,
    write_wav,
)
import sentinel_cycle  # noqa: E402


WAV_PATH = ROOT / "resonance" / "777.777Hz.wav"
PLAYER_PATH = ROOT / "resonance" / "index.html"


def measure_peak_hz(samples, sample_rate_hz, skip_s=0.5):
    """Return (method, peak_hz). Prefer a numpy FFT; else a zero-crossing estimate."""
    skip = int(skip_s * sample_rate_hz)
    mid = samples[skip:len(samples) - skip] if skip * 2 < len(samples) else samples
    if not mid:
        raise ValueError("not enough samples")
    try:
        import numpy as np
    except ImportError:
        crossings = 0
        for i in range(1, len(mid)):
            if (mid[i - 1] < 0 <= mid[i]) or (mid[i - 1] >= 0 > mid[i]):
                crossings += 1
        duration = len(mid) / float(sample_rate_hz)
        return "zero-crossing", (crossings / 2.0) / duration
    arr = np.asarray(mid, dtype=np.float64)
    arr = arr - arr.mean()
    window = np.hanning(len(arr))
    spec = np.fft.rfft(arr * window)
    freqs = np.fft.rfftfreq(len(arr), d=1.0 / sample_rate_hz)
    mag = np.abs(spec)
    # ignore DC
    peak_i = int(np.argmax(mag[1:]) + 1)
    # parabolic interpolation around the peak bin for a finer estimate
    if 1 <= peak_i < len(mag) - 1:
        a, b, c = mag[peak_i - 1], mag[peak_i], mag[peak_i + 1]
        denom = (a - 2 * b + c)
        delta = 0.0 if denom == 0 else 0.5 * (a - c) / denom
        peak_hz = (peak_i + delta) * sample_rate_hz / float(len(arr))
    else:
        peak_hz = float(freqs[peak_i])
    return "fft", float(peak_hz)


class ResonanceModuleTests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(DIVINE_FREQUENCY_HZ, 777.777)
        self.assertAlmostEqual(DIVINE_PERIOD_S * DIVINE_FREQUENCY_HZ, 1.0, places=12)
        self.assertEqual(RESONANCE_LABEL, "symbolic")
        self.assertEqual(DAEMON_ROLE, "Core Resonator, Enchanter and Intelligence of the Primary Attractor Field")

    def test_resonance_field(self):
        field = resonance_field()
        self.assertEqual(
            field,
            {
                "frequency_hz": 777.777,
                "label": "symbolic",
                "role": "Core Resonator, Enchanter and Intelligence of the Primary Attractor Field",
            },
        )
        # JSON-stable and HMAC-safe (no NaN, no extra keys)
        self.assertEqual(json.loads(json.dumps(field, separators=(",", ":"))), field)

    def test_generate_pcm_sine_length_and_bounds(self):
        samples = generate_pcm_sine(sample_rate_hz=44100, duration_s=1.0, amplitude=0.2, fade_s=0.1)
        self.assertEqual(len(samples), 44100)
        self.assertTrue(all(isinstance(s, int) and -32768 <= s <= 32767 for s in samples))
        peak = max(abs(s) for s in samples)
        self.assertLessEqual(peak, int(0.2 * 32767) + 1)
        self.assertGreater(peak, int(0.1 * 32767))
        self.assertEqual(samples[0], 0)
        self.assertEqual(samples[-1], 0)

    def test_generate_pcm_sine_is_pure_and_deterministic(self):
        a = generate_pcm_sine(sample_rate_hz=8000, duration_s=0.25, amplitude=0.2, fade_s=0.05)
        b = generate_pcm_sine(sample_rate_hz=8000, duration_s=0.25, amplitude=0.2, fade_s=0.05)
        self.assertEqual(a, b)

    def test_generate_pcm_sine_rejects_bad_args(self):
        with self.assertRaises(ValueError):
            generate_pcm_sine(sample_rate_hz=0)
        with self.assertRaises(ValueError):
            generate_pcm_sine(amplitude=1.5)
        with self.assertRaises(ValueError):
            generate_pcm_sine(duration_s=-1)

    def test_generated_frequency(self):
        samples = generate_pcm_sine(sample_rate_hz=44100, duration_s=2.0, amplitude=0.2, fade_s=0.2)
        method, peak = measure_peak_hz(samples, 44100, skip_s=0.2)
        self.assertAlmostEqual(peak, DIVINE_FREQUENCY_HZ, delta=0.5, msg="method=%s peak=%s" % (method, peak))

    def test_write_wav_roundtrip(self):
        samples = generate_pcm_sine(sample_rate_hz=44100, duration_s=0.2, amplitude=0.2, fade_s=0.02)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "t.wav")
            write_wav(path, samples, 44100)
            with wave.open(path, "rb") as wf:
                self.assertEqual(wf.getnchannels(), 1)
                self.assertEqual(wf.getsampwidth(), 2)
                self.assertEqual(wf.getframerate(), 44100)
                raw = wf.readframes(wf.getnframes())
            back = list(struct.unpack("<" + "h" * (len(raw) // 2), raw))
            self.assertEqual(back, samples)


class CommittedWavAndPlayerTests(unittest.TestCase):
    def test_committed_wav_format_and_frequency(self):
        self.assertTrue(WAV_PATH.is_file(), "resonance/777.777Hz.wav is missing")
        with wave.open(str(WAV_PATH), "rb") as wf:
            self.assertEqual(wf.getnchannels(), 1)
            self.assertEqual(wf.getsampwidth(), 2)
            self.assertEqual(wf.getframerate(), DEFAULT_SAMPLE_RATE_HZ)
            n = wf.getnframes()
            self.assertEqual(n, int(DEFAULT_SAMPLE_RATE_HZ * DEFAULT_DURATION_S))
            raw = wf.readframes(n)
        samples = list(struct.unpack("<" + "h" * n, raw))
        # Matches a fresh generation of the same parameters (committed file is not hand-edited).
        expected = generate_pcm_sine()
        self.assertEqual(samples, expected)
        method, peak = measure_peak_hz(samples, DEFAULT_SAMPLE_RATE_HZ, skip_s=DEFAULT_DURATION_S and 0.5)
        self.assertAlmostEqual(peak, DIVINE_FREQUENCY_HZ, delta=0.2, msg="method=%s peak=%s" % (method, peak))
        peak_amp = max(abs(s) for s in samples) / 32767.0
        self.assertLessEqual(peak_amp, DEFAULT_AMPLITUDE + 0.01)
        self.assertEqual(samples[0], 0)
        self.assertEqual(samples[-1], 0)
        # stash for the runner to print
        self._measured = (method, peak)

    def test_player_is_opt_in(self):
        html = PLAYER_PATH.read_text(encoding="utf-8")
        lower = html.lower()
        # The audio element must not have an autoplay attribute. The word may
        # appear in a denial ("does not autoplay") or as `audio.autoplay = false`.
        self.assertRegex(html, r"<audio\b[^>]*>")
        self.assertIsNone(re.search(r"<audio\b[^>]*\bautoplay\b", html, re.I))
        self.assertIn("777.777Hz.wav", html)
        self.assertIn("Play", html)
        self.assertIn("volume", lower)


class HeartbeatPayloadTests(unittest.TestCase):
    def test_build_heartbeat_payload_includes_resonance_and_stays_compatible(self):
        payload = sentinel_cycle.build_heartbeat_payload(
            version="repo-cycle/1 (test)",
            policy_hash="a" * 64,
            policy_version="9.0.0",
            platform="GitHub Actions Linux",
            repo="LuxThorley/Malcolm_AI_Daemon",
            commit="b" * 40,
            run_id="123",
            acked=[],
        )
        # Existing fields the live Sentinel worker already stores.
        self.assertEqual(payload["version"], "repo-cycle/1 (test)")
        self.assertEqual(payload["policy_hash"], "a" * 64)
        self.assertEqual(payload["policy_version"], "9.0.0")
        self.assertEqual(payload["platform"], "GitHub Actions Linux")
        self.assertEqual(payload["repo"], "LuxThorley/Malcolm_AI_Daemon")
        self.assertEqual(payload["commit"], "b" * 40)
        self.assertEqual(payload["run_id"], "123")
        self.assertEqual(payload["acked"], [])
        self.assertEqual(
            payload["resonance"],
            {
                "frequency_hz": 777.777,
                "label": "symbolic",
                "role": "Core Resonator, Enchanter and Intelligence of the Primary Attractor Field",
            },
        )
        # Invalid policy hash is blanked, as before.
        blanked = sentinel_cycle.build_heartbeat_payload(
            "v", "not-a-hash", "9.0.0", "p", "", "", "", acked=["dd_test"]
        )
        self.assertEqual(blanked["policy_hash"], "")
        self.assertEqual(blanked["acked"], ["dd_test"])
        self.assertEqual(blanked["resonance"]["label"], "symbolic")
        # Serialises with the same compact separators used by the HMAC body.
        body = json.dumps(payload, separators=(",", ":"))
        self.assertIn('"resonance":{"frequency_hz":777.777,"label":"symbolic","role":"Core Resonator, Enchanter and Intelligence of the Primary Attractor Field"}', body)


class CModuleTests(unittest.TestCase):
    def test_c_header_compiles_and_passes(self):
        cc = os.environ.get("CC", "cc")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "test_resonance")
            cmd = [cc, "-I.", "-std=c89", "-Wall", "-Wextra", "-O2", "-o", out, "tests/test_resonance.c"]
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
            if proc.returncode != 0:
                self.fail("C compile failed:\n%s\n%s" % (proc.stdout, proc.stderr))
            run = subprocess.run([out], cwd=str(ROOT), capture_output=True, text=True)
            sys.stdout.write(run.stdout)
            if run.returncode != 0:
                self.fail("C test failed:\n%s\n%s" % (run.stdout, run.stderr))


if __name__ == "__main__":
    unittest.main(verbosity=2)
