from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app import PRESETS, app

ROOT = Path(__file__).resolve().parent.parent
JAVA_DIR = ROOT / "java"
WEB_JS = ROOT / "web" / "dist" / "main.js"
DOCS_JS = ROOT / "docs" / "dist" / "main.js"

client = TestClient(app)


def run_node_audit(raw_json: str) -> dict:
    script = (
        f"const m = require({json.dumps(str(WEB_JS))});"
        "let data = '';"
        "process.stdin.on('data', c => data += c);"
        "process.stdin.on('end', () => process.stdout.write(JSON.stringify(m.auditJson(data))));"
    )
    proc = subprocess.run(
        ["node", "-e", script],
        input=raw_json.encode("utf-8"),
        capture_output=True,
        timeout=5,
        check=True,
    )
    return json.loads(proc.stdout.decode("utf-8"))


def run_java_cli(raw_json: str) -> tuple[int, dict]:
    proc = subprocess.run(
        ["java", "-cp", str(JAVA_DIR), "SbomAuditor", "--stdin"],
        input=raw_json.encode("utf-8"),
        capture_output=True,
        timeout=5,
        check=False,
    )
    return proc.returncode, json.loads(proc.stdout.decode("utf-8"))


def test_java_native_bench_passes() -> None:
    proc = subprocess.run(
        ["java", "-cp", str(JAVA_DIR), "SbomAuditor", "--bench"],
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    assert "DEPAUDIT_JAVA17_OK 6/6_ASSERTIONS_PASSED" in proc.stdout


def test_health_and_presets_endpoints() -> None:
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["java_engine_ready"] is True
    assert body["contract_version"] == "depaudit.v2"

    pr = client.get("/api/presets")
    assert pr.status_code == 200
    assert set(pr.json()["presets"].keys()) == set(PRESETS.keys())


def test_java_vs_node_parity_across_all_presets() -> None:
    for key, preset in PRESETS.items():
        raw = json.dumps(preset["payload"])
        resp = client.post("/api/audit", content=raw.encode("utf-8"), headers={"Content-Type": "application/json"})
        assert resp.status_code == 200, f"Preset {key} failed: {resp.text}"
        java_res = resp.json()
        node_res = run_node_audit(raw)
        assert java_res == node_res, f"Java vs Node parity mismatch on preset {key}"


def test_deterministic_bfs_tie_breaking_and_cycles() -> None:
    # Two equal-length paths: entry -> alpha -> target vs entry -> beta -> target
    # UTF-16 sort guarantees alpha wins regardless of input order
    payload = {
        "audit_date": "2026-12-07",
        "entrypoints": ["entry"],
        "packages": [
            {"id": "target", "version": "1.0", "license": "MIT", "dependencies": ["entry"], "cves": [{"id": "CVE-2026-0001", "severity": "CRITICAL"}]},
            {"id": "beta", "version": "1.0", "license": "MIT", "dependencies": ["target", "beta"]},
            {"id": "alpha", "version": "1.0", "license": "MIT", "dependencies": ["target"]},
            {"id": "entry", "version": "1.0", "license": "MIT", "dependencies": ["beta", "alpha"]},
        ],
    }
    raw = json.dumps(payload)
    code, jres = run_java_cli(raw)
    nres = run_node_audit(raw)
    assert code == 0
    assert jres == nres
    assert jres["reachable_blocking"][0]["dependency_path"] == ["entry", "alpha", "target"]


def test_spdx_precedence_and_fail_closed_cases() -> None:
    cases = [
        ("GPL-3.0-only AND MIT OR Apache-2.0", "ALLOW_CLEAN"),
        ("GPL-3.0-only OR (MIT AND AGPL-3.0-or-later)", "BLOCK_RELEASE"),
        ("MIT WITH Classpath-exception-2.0", "WARN_REVIEW"),
        ("MIT OR", "WARN_REVIEW"),
        ("MIT OR )", "WARN_REVIEW"),
        ("MIT OR @", "WARN_REVIEW"),
        ("MIT OR (MIT WITH Classpath-exception-2.0+)", "WARN_REVIEW"),
        ("MIT OR (GPL-3.0-only", "WARN_REVIEW"),
        ("(" * 40 + "MIT" + ")" * 40, "WARN_REVIEW"),
        ("", "WARN_REVIEW"),
        ("UNKNOWN", "WARN_REVIEW"),
        ("(MIT OR Apache-2.0", "WARN_REVIEW"),
    ]
    for expr, expected_verdict in cases:
        payload = {
            "audit_date": "2026-12-07",
            "entrypoints": ["p1"],
            "packages": [{"id": "p1", "version": "1.0", "license": expr, "dependencies": []}],
        }
        raw = json.dumps(payload)
        code, jres = run_java_cli(raw)
        nres = run_node_audit(raw)
        assert code == 0
        assert jres == nres
        assert jres["verdict"] == expected_verdict, f"SPDX {expr!r} got {jres['verdict']}"


def test_waiver_nul_delimiter_collision_prevented() -> None:
    # Distinct pairs ("a\u0000b", "c") vs ("a", "b\u0000c") must NEVER collide
    payload = {
        "audit_date": "2026-12-07",
        "entrypoints": ["a"],
        "packages": [
            {"id": "a", "version": "1.0", "license": "MIT", "dependencies": [], "cves": [{"id": "b\u0000c", "severity": "CRITICAL"}]}
        ],
        "waivers": [
            {"package_id": "a\u0000b", "cve_id": "c", "expires_on": "2026-12-31", "reason": "Different pair"}
        ],
    }
    raw = json.dumps(payload)
    code, jres = run_java_cli(raw)
    nres = run_node_audit(raw)
    assert code == 0
    assert jres == nres
    assert jres["verdict"] == "BLOCK_RELEASE"
    assert jres["reachable_blocking_count"] == 1
    assert jres["waived_active_count"] == 0


def test_vex_expiry_boundaries_and_invalid_leap_day() -> None:
    base = {
        "audit_date": "2026-12-07",
        "entrypoints": ["app"],
        "packages": [{"id": "app", "version": "1.0", "license": "MIT", "dependencies": [], "cves": [{"id": "CVE-2026-5555", "severity": "HIGH"}]}],
        "waivers": [{"cve_id": "CVE-2026-5555", "package_id": "app", "expires_on": "2026-12-07", "reason": "Today"}],
    }
    # Today (inclusive) -> ALLOW_CLEAN, 0 days remaining
    _, j_today = run_java_cli(json.dumps(base))
    assert j_today == run_node_audit(json.dumps(base))
    assert j_today["verdict"] == "ALLOW_CLEAN"
    assert j_today["waived_findings"][0]["days_remaining"] == 0

    # Yesterday -> BLOCK_RELEASE, expired
    base["waivers"][0]["expires_on"] = "2026-12-06"
    _, j_yest = run_java_cli(json.dumps(base))
    assert j_yest == run_node_audit(json.dumps(base))
    assert j_yest["verdict"] == "BLOCK_RELEASE"
    assert j_yest["waived_expired_count"] == 1

    # Invalid leap day 2026-02-29 -> INVALID_DATE in both Java and Node
    base["waivers"][0]["expires_on"] = "2026-02-29"
    code_leap, j_leap = run_java_cli(json.dumps(base))
    n_leap = run_node_audit(json.dumps(base))
    assert code_leap == 2
    assert j_leap["error_code"] == "INVALID_DATE"
    assert n_leap["error_code"] == "INVALID_DATE"


@pytest.mark.parametrize(
    "raw_payload,expected_code",
    [
        ('{"audit_date":"2026-12-07","audit_date":"2026-12-08","entrypoints":["a"],"packages":[]}', "DUPLICATE_KEY"),
        ('{"audit_date":"2026-12-07","entrypoints":[],"packages":[{"id":"a","license":"MIT"}]}', "EMPTY_ENTRYPOINTS"),
        ('{"audit_date":"2026-12-07","entrypoints":["a"],"packages":[{"id":"a","license":"MIT","dependencies":["ghost"]}]}', "DANGLING_EDGE"),
        ('{"audit_date":"2026-12-07"} trailing', "INVALID_JSON"),
    ],
)
def test_error_handling_parity(raw_payload: str, expected_code: str) -> None:
    resp = client.post("/api/audit", content=raw_payload.encode("utf-8"), headers={"Content-Type": "application/json"})
    assert resp.status_code == 422
    jres = resp.json()
    nres = run_node_audit(raw_payload)
    assert jres["ok"] is False and nres["ok"] is False
    assert jres["error_code"] == expected_code
    assert nres["error_code"] == expected_code


def test_web_and_docs_bundles_are_byte_identical() -> None:
    assert WEB_JS.read_bytes() == DOCS_JS.read_bytes()
    assert (ROOT / "web" / "index.html").read_bytes() == (ROOT / "docs" / "index.html").read_bytes()
    assert (ROOT / "web" / "styles.css").read_bytes() == (ROOT / "docs" / "styles.css").read_bytes()
