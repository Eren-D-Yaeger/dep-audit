from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"
JAVA_DIR = ROOT / "java"
MAX_BODY_BYTES = 256 * 1024
JAVA_TIMEOUT_SEC = 5.0
AUDIT_CONCURRENCY_LIMIT = asyncio.Semaphore(4)

PRESETS: dict[str, dict[str, Any]] = {
    "prod_block": {
        "label": "Production API (Transitive CVE + GPL Leak)",
        "description": "Synthetic e-commerce API with a reachable transitive CRITICAL CVE, a GPL-3.0-only chart dependency, and an unreachable dead-code CRITICAL CVE.",
        "payload": {
            "audit_date": "2026-12-07",
            "entrypoints": ["api-gateway"],
            "packages": [
                {"id": "api-gateway", "version": "2.4.0", "license": "MIT", "dependencies": ["xml-wrapper", "gpl-chart-lib", "express-core"]},
                {"id": "express-core", "version": "4.19.2", "license": "MIT", "dependencies": []},
                {"id": "xml-wrapper", "version": "1.4.0", "license": "Apache-2.0", "dependencies": ["xml-legacy-parser"]},
                {"id": "xml-legacy-parser", "version": "0.9.3", "license": "MIT", "dependencies": [], "cves": [{"id": "CVE-2026-4102", "severity": "CRITICAL"}]},
                {"id": "gpl-chart-lib", "version": "3.0.1", "license": "GPL-3.0-only", "dependencies": []},
                {"id": "unused-dev-codec", "version": "1.0.0", "license": "Apache-2.0", "dependencies": [], "cves": [{"id": "CVE-2026-9911", "severity": "CRITICAL"}]},
                {"id": "orphaned-cli-helper", "version": "0.5.1", "license": "BSD-3-Clause", "dependencies": ["unused-dev-codec"], "cves": [{"id": "CVE-2026-8820", "severity": "HIGH"}]},
            ],
            "waivers": [],
        },
    },
    "post_patch_clean": {
        "label": "Post-Patch Release (Clean + Dual-License OR)",
        "description": "Patched production SBOM replacing xml-legacy-parser, swapping GPL lib for dual-licensed '(GPL-3.0-only AND MIT) OR Apache-2.0', while dead-code CVE stays filtered.",
        "payload": {
            "audit_date": "2026-12-07",
            "entrypoints": ["api-gateway"],
            "packages": [
                {"id": "api-gateway", "version": "2.4.1", "license": "MIT", "dependencies": ["xml-wrapper", "chart-dual", "express-core"]},
                {"id": "express-core", "version": "4.19.2", "license": "MIT", "dependencies": []},
                {"id": "xml-wrapper", "version": "1.5.0", "license": "Apache-2.0", "dependencies": ["xml-safe-parser"]},
                {"id": "xml-safe-parser", "version": "4.2.1", "license": "MIT", "dependencies": []},
                {"id": "chart-dual", "version": "2.0.0", "license": "(GPL-3.0-only AND MIT) OR Apache-2.0", "dependencies": []},
                {"id": "unused-dev-codec", "version": "1.0.0", "license": "Apache-2.0", "dependencies": [], "cves": [{"id": "CVE-2026-9911", "severity": "CRITICAL"}]},
            ],
            "waivers": [],
        },
    },
    "vex_waiver_expiry": {
        "label": "VEX Time-Bounded Waiver (Active vs Expired)",
        "description": "Demonstrates an active VEX waiver with 5 days remaining alongside an expired waiver that re-triggers BLOCK_RELEASE.",
        "payload": {
            "audit_date": "2026-12-07",
            "entrypoints": ["checkout-svc"],
            "packages": [
                {"id": "checkout-svc", "version": "3.1.0", "license": "Apache-2.0", "dependencies": ["jwt-verifier", "pdf-renderer"]},
                {"id": "jwt-verifier", "version": "1.2.0", "license": "MIT", "dependencies": [], "cves": [{"id": "CVE-2026-3001", "severity": "HIGH"}]},
                {"id": "pdf-renderer", "version": "0.8.4", "license": "BSD-2-Clause", "dependencies": [], "cves": [{"id": "CVE-2026-3099", "severity": "CRITICAL"}]},
            ],
            "waivers": [
                {"cve_id": "CVE-2026-3001", "package_id": "jwt-verifier", "expires_on": "2026-12-12", "reason": "Mitigated by edge WAF token length cap"},
                {"cve_id": "CVE-2026-3099", "package_id": "pdf-renderer", "expires_on": "2026-12-01", "reason": "Temporary sandbox waiver (expired)"},
            ],
        },
    },
    "spdx_review_cycle": {
        "label": "Cyclic Graph + Fail-Closed SPDX Review",
        "description": "Tests cyclic package dependencies (svc-a <-> svc-b) and fail-closed WARN_REVIEW on SPDX WITH exception.",
        "payload": {
            "audit_date": "2026-12-07",
            "entrypoints": ["svc-a"],
            "packages": [
                {"id": "svc-a", "version": "1.0.0", "license": "MIT", "dependencies": ["svc-a", "svc-b"]},
                {"id": "svc-b", "version": "1.0.0", "license": "MIT WITH Custom-Exception", "dependencies": ["svc-a"]},
            ],
            "waivers": [],
        },
    },
}

app = FastAPI(title="DepAudit", version="2.0.0")


def _java_ready() -> bool:
    return (JAVA_DIR / "SbomAuditor.class").exists()


async def _reap_process_uninterruptible(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    cancelled = False
    while proc.returncode is None:
        try:
            await asyncio.shield(proc.wait())
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError


async def run_java_audit_async(raw_bytes: bytes) -> tuple[int, dict[str, Any]]:
    if len(raw_bytes) > MAX_BODY_BYTES:
        return 413, {"ok": False, "error_code": "PAYLOAD_TOO_LARGE", "error": f"Payload exceeds {MAX_BODY_BYTES} bytes"}
    if not _java_ready():
        return 503, {"ok": False, "error_code": "ENGINE_UNAVAILABLE", "error": "Java SbomAuditor.class not compiled"}
    try:
        proc = await asyncio.create_subprocess_exec(
            "java", "-cp", str(JAVA_DIR), "SbomAuditor", "--stdin",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        return 503, {"ok": False, "error_code": "ENGINE_UNAVAILABLE", "error": "Java runtime not found"}

    try:
        stdout_bytes, _ = await asyncio.wait_for(proc.communicate(input=raw_bytes), timeout=JAVA_TIMEOUT_SEC)
    except asyncio.TimeoutError:
        await _reap_process_uninterruptible(proc)
        return 504, {"ok": False, "error_code": "ENGINE_TIMEOUT", "error": "Java audit engine timed out"}
    except BaseException:
        await _reap_process_uninterruptible(proc)
        raise

    stdout_text = stdout_bytes.decode("utf-8", errors="replace").strip()
    if not stdout_text:
        return 500, {"ok": False, "error_code": "ENGINE_ERROR", "error": "Empty output from Java engine"}
    try:
        data = json.loads(stdout_text)
    except json.JSONDecodeError:
        return 500, {"ok": False, "error_code": "ENGINE_ERROR", "error": "Malformed JSON from Java engine"}

    if proc.returncode == 0 and data.get("ok") is True:
        return 200, data
    if proc.returncode == 2 and data.get("ok") is False:
        return 422, data
    return 500, {"ok": False, "error_code": "ENGINE_ERROR", "error": data.get("error", "Audit failed")}


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "ok": True,
        "service": "DepAudit",
        "contract_version": "depaudit.v2",
        "java_engine_ready": _java_ready(),
        "offline_mode": True,
    }


@app.get("/api/presets")
def presets() -> dict[str, Any]:
    return {"contract_version": "depaudit.v2", "presets": PRESETS}


@app.post("/api/audit")
async def audit_endpoint(request: Request) -> JSONResponse:
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > MAX_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"ok": False, "error_code": "PAYLOAD_TOO_LARGE", "error": f"Payload exceeds {MAX_BODY_BYTES} bytes"},
            )
    async with AUDIT_CONCURRENCY_LIMIT:
        status_code, payload = await run_java_audit_async(bytes(buf))
    return JSONResponse(status_code=status_code, content=payload)


if (WEB_DIR / "dist").exists():
    app.mount("/dist", StaticFiles(directory=str(WEB_DIR / "dist")), name="dist")


@app.get("/styles.css")
def styles_css() -> FileResponse:
    return FileResponse(WEB_DIR / "styles.css")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")
