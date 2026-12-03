# .sentinel: defensive sync with Malcolm Sentinel (STAGED)
- `.github/workflows/sentinel-sync.yml` runs hourly (and on demand) on `ubuntu-latest`.
- `.sentinel/sentinel_cycle.py` (stdlib only) hashes this repo's watched files, scans the *other* workflows for risky patterns (text only), and posts an HMAC-signed heartbeat/findings to Sentinel. It never executes repo binaries and never touches any network except Sentinel.
- Secret needed: Actions secret `DAEMON_SYNC_KEY` (same value as Sentinel's Worker secret). Without it the job fails closed.
- Optional: commit `.sentinel/baseline.json` (`{"policy.json": "<sha256>", ...}`) after you have reviewed the files; later changes are reported as findings.
- Heartbeat body also includes `resonance: {frequency_hz: 777.777, label: "symbolic", role: "Core Resonator, Enchanter and Intelligence of the Primary Attractor Field"}` (labelled telemetry only; see RESONANCE.md).
