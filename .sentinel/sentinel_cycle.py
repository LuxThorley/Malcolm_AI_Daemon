# -*- coding: utf-8 -*-
"""
sentinel_cycle.py - one defensive cycle of the Malcolm AI daemon logic for a GitHub-hosted runner, reporting to Malcolm Sentinel.

Standard library only. Read-only: it hashes files in this checkout and reads them as text. It NEVER executes anything from the
repository (no malcolmai_daemon.exe, no compiled C), NEVER scans or probes any network, and contacts only SENTINEL_URL (https).
Dropped from the original daemon on purpose: LAN/subnet discovery, process snapshot, TPM/registry probe, firmware orchestrator, GUI.
Fails closed: missing/short DAEMON_SYNC_KEY, non-https URL, bad response signature, skewed clock or any network error -> exit 1, nothing applied.
Sends no secrets, hostnames, IPs or file contents; only hashes, a version, repo/commit/run ids, a labelled symbolic resonance field, and short redacted findings.
Key: environment variable DAEMON_SYNC_KEY (>= 32 characters). Never logged.
"""
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
import retry

SENTINEL_URL = os.environ.get("SENTINEL_URL", "https://sentinel.malcolmai.live").rstrip("/")
KEY = os.environ.get("DAEMON_SYNC_KEY", "")
SKEW = 300
VERSION = "repo-cycle/1 (defensive port of daemon v11 logic)"
ROOT = os.getcwd()
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
from resonance.resonance import resonance_field

ALLOWED_DIRECTIVES = ("run_integrity_check", "send_heartbeat_now", "report_status")
WATCHED = ("policy.json", "policy.sig", "malcolmai_daemon_fixed.c", "malcolmai_allin_daemon.c", "malcolmai_daemon.exe", "OmniGenesis_Sovereign.exe", "monitor_server.py")
# risky-pattern codes (kept as codes in findings so the text is neutral): R1 private-range probing, R2 credentialed remote execution
RISKY = (
    ("R1", re.compile(r"Test-Connection|Test-WSMan|\bnmap\b|\bmasscan\b|ping\s+-[cn]\s|1\.\.254", re.I)),
    ("R2", re.compile(r"New-PSSession|Invoke-Command\s|ConvertTo-SecureString[^\n]*AsPlainText|secrets\.\w*PASSWORD", re.I)),
)


def say(msg):
    print("[sentinel-cycle] " + msg, flush=True)


def sign(method, path, ts, nonce, body):
    return hmac.new(KEY.encode(), "\n".join([method, path, ts, nonce, body]).encode(), hashlib.sha256).hexdigest()


def call(method, path, payload=None):
    """Signed request with up to retry.MAX_ATTEMPTS tries. Each try uses a FRESH timestamp and nonce (a retried nonce would be rejected as a replay).
    Retries only network errors, 429 and 5xx; findings are deduplicated server-side (sha256 of kind+detail over 24 h) so a retry cannot double-count."""
    body = json.dumps(payload, separators=(",", ":")) if payload is not None else ""
    for attempt in range(1, retry.MAX_ATTEMPTS + 1):
        ts, nonce = str(int(time.time())), secrets.token_urlsafe(24)
        headers = {"X-Daemon-Ts": ts, "X-Daemon-Nonce": nonce, "X-Daemon-Sig": sign(method, path, ts, nonce, body), "User-Agent": "MalcolmDaemon/repo-cycle", "Accept": "application/json"}
        if method == "POST":
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(SENTINEL_URL + path, data=body.encode() if method == "POST" else None, headers=headers, method=method)
        status, retry_after = None, None
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                if not r.geturl().startswith(SENTINEL_URL + "/"):
                    say("redirected away from Sentinel: refusing")
                    return None
                raw = r.read(65536).decode()
                rts, rsig = r.headers.get("X-Sentinel-Ts", ""), r.headers.get("X-Sentinel-Sig", "")
        except urllib.error.HTTPError as e:
            status, retry_after = e.code, e.headers.get("Retry-After") if e.headers else None
            say("request failed: HTTP %d (attempt %d/%d)" % (status, attempt, retry.MAX_ATTEMPTS))
            if status == 401:
                say("401 = signature, nonce or clock-skew rejected; not retrying (check DAEMON_SYNC_KEY and runner clock)")
        except (urllib.error.URLError, OSError, ValueError) as e:
            say("request failed (network): " + re.sub(r"\s+", " ", str(e))[:100] + " (attempt %d/%d)" % (attempt, retry.MAX_ATTEMPTS))
            if retry.should_retry(network_error=True) and attempt < retry.MAX_ATTEMPTS:
                time.sleep(retry.delay_seconds(attempt))
                continue
            return None
        else:
            want = hmac.new(KEY.encode(), "\n".join([rts, nonce, raw]).encode(), hashlib.sha256).hexdigest()
            if not (rts.isdigit() and abs(time.time() - int(rts)) <= SKEW and hmac.compare_digest(want, rsig)):
                say("response signature/timestamp INVALID: discarded")
                return None
            try:
                return json.loads(raw)
            except ValueError:
                return None
        if retry.should_retry(status) and attempt < retry.MAX_ATTEMPTS:
            time.sleep(retry.delay_seconds(attempt, retry_after))
            continue
        return None
    return None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def text_of(path, limit=400000):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read(limit)


def measure():
    """Returns (hashes, policy_hash, policy_version, findings). Files only; nothing is executed."""
    hashes, findings = {}, []
    for rel in WATCHED:
        p = os.path.join(ROOT, rel)
        if os.path.isfile(p):
            hashes[rel] = sha256_file(p)
    wf = os.path.join(ROOT, ".github", "workflows")
    if os.path.isdir(wf):
        for name in sorted(os.listdir(wf)):
            p = os.path.join(wf, name)
            if os.path.isfile(p):
                rel = ".github/workflows/" + name
                hashes[rel] = sha256_file(p)
                if name == "sentinel-sync.yml":
                    continue
                body = text_of(p)
                for code, rx in RISKY:
                    if rx.search(body):
                        findings.append({"kind": "integrity_error", "severity": "medium", "detail": "risky workflow pattern %s (%s) in %s" % (code, "private-range probing" if code == "R1" else "credentialed remote execution", name)})
    # baseline (optional): committed by the owner after review; drift against it is a finding
    bp = os.path.join(ROOT, ".sentinel", "baseline.json")
    if os.path.isfile(bp):
        try:
            base = json.loads(text_of(bp))
            for rel, digest in sorted(base.items()):
                if rel in hashes and hashes[rel] != digest:
                    findings.append({"kind": "fim_change", "severity": "high", "detail": "%s sha256 differs from .sentinel/baseline.json" % rel})
                elif rel not in hashes and rel in WATCHED:
                    findings.append({"kind": "fim_change", "severity": "high", "detail": "%s is in the baseline but missing" % rel})
        except ValueError:
            findings.append({"kind": "integrity_error", "severity": "low", "detail": ".sentinel/baseline.json is not valid JSON"})
    else:
        say("no .sentinel/baseline.json yet: file-drift check skipped (not a finding)")
    policy_hash = hashes.get("policy.json", "")
    version = "unknown"
    if "policy.json" in hashes:
        ptxt = text_of(os.path.join(ROOT, "policy.json"))
        m = re.search(r'"version"\s*:\s*"([^"]{1,20})"', ptxt)
        version = m.group(1) if m else "unknown"
        try:
            json.loads(ptxt)
        except ValueError as e:
            findings.append({"kind": "integrity_error", "severity": "low", "detail": "policy.json is not valid JSON (%s)" % re.sub(r"\s+", " ", str(e))[:60]})
    return hashes, policy_hash, version, findings


def build_heartbeat_payload(version, policy_hash, policy_version, platform, repo, commit, run_id, acked=None):
    """HMAC body for POST /daemon/heartbeat. Adds resonance as a labelled field; existing keys unchanged."""
    return {
        "version": version,
        "policy_hash": policy_hash if re.fullmatch(r"[0-9a-f]{64}", policy_hash or "") else "",
        "policy_version": policy_version,
        "platform": platform,
        "repo": repo,
        "commit": commit,
        "run_id": run_id,
        "acked": list(acked or []),
        "resonance": resonance_field(),
    }


def main():
    if len(KEY) < 32 or not SENTINEL_URL.startswith("https://"):
        say("DAEMON_SYNC_KEY missing/short or URL not https: refusing to run (fail closed)")
        return 1
    t0 = time.time()
    hashes, phash, pver, findings = measure()
    base = build_heartbeat_payload(
        VERSION, phash, pver, "GitHub Actions " + platform.system(),
        os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_SHA", ""), os.environ.get("GITHUB_RUN_ID", ""),
        acked=[],
    )
    hb = call("POST", "/daemon/heartbeat", base)
    if not hb or not hb.get("ok"):
        return 1
    info = call("GET", "/daemon/sync")
    if not info or not info.get("ok"):
        return 1
    ref = (info.get("policy") or {}).get("hash")
    if ref and phash and ref != phash:
        findings.append({"kind": "policy_mismatch", "severity": "medium", "detail": "repository policy.json hash differs from Sentinel's reference"})
    acked = []
    for d in (info.get("directives") or [])[:5]:
        kind = d.get("kind") if isinstance(d, dict) else None
        if kind in ALLOWED_DIRECTIVES:
            acked.append(str(d.get("id", ""))[:44])  # every allowed directive is satisfied by this cycle (it already measured and reported)
        else:
            say("ignored unknown directive")
    stored = None
    if findings:
        stored = call("POST", "/daemon/findings", {"findings": findings[:20]})
        if stored is None:
            return 1
    if acked:
        call("POST", "/daemon/heartbeat", dict(base, acked=acked))
    say("done in %.1fs: files hashed=%d findings=%d directives acked=%d (stored=%s)" % (time.time() - t0, len(hashes), len(findings), len(acked), (stored or {}).get("stored")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
