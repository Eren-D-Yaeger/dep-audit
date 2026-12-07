# DepAudit — Offline SBOM Dependency-Graph Reachability, SPDX & VEX Gate

Built for **HACKRISE'26** (Devpost). DepAudit is a zero-external-dependency **Java 17 + FastAPI + 1:1 Offline JS Parity** release gate that turns noisy SBOM advisories into deterministic, auditable release verdicts (`BLOCK_RELEASE`, `WARN_REVIEW`, `ALLOW_CLEAN`).

## Why DepAudit vs. Existing Tools

| Capability | Dependency-Track / ORT | Trivy / Grype | DepAudit (v2) |
|---|---|---|---|
| Deployment footprint | PostgreSQL + multi-service server | CLI binary | Single zero-JAR Java 17 class + static web UI |
| Reachability witness | Requires external VEX ingestion | Flat CVE list by default | Deterministic BFS shortest **dependency path** from declared entrypoints |
| SPDX expression policy | Full server config | Basic license table | Recursive-descent `AND` > `OR` + parentheses + fail-closed `WITH`/`UNKNOWN` |
| Time-bounded VEX waivers | Manual UI status | `.trivyignore` (no built-in audit date parity) | Strict ISO calendar expiry (`days_remaining` countdown; expired waivers auto-reblock) |
| Offline browser parity | No | No | Byte-identical JS parity engine for GitHub Pages / air-gapped reviews |

## Quickstart

```bash
# 1. Compile Java 17 engine with strict warnings-as-errors & run 6 native assertions
cd java
javac -Xlint:all -Werror SbomAuditor.java
java SbomAuditor --bench

# 2. Run full Python + FastAPI + Java-vs-Node parity test suite
cd ..
python -m pytest tests -v

# 3. Start local FastAPI server (or open docs/index.html directly for offline parity mode)
uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

## Architecture & Security Controls

- **Java 17 Core (`java/SbomAuditor.java`)**: Bounded recursive-descent JSON parser (`256 KB` payload limit, max depth `32`, rejects duplicate keys, trailing bytes, invalid escapes, dangling dependency edges, empty entrypoints).
- **Deterministic BFS**: Entrypoints and adjacency lists are sorted by UTF-16 code units; nodes are marked visited on enqueue, retaining first parent so shortest dependency paths are 100% reproducible across Java and Node/browser runtimes.
- **SPDX Expression Policy**: Evaluates nested parentheses with `AND` binding tighter than `OR`. Strong copyleft (`GPL-2.0/3.0`, `AGPL-3.0`, `LGPL-3.0-only`, `-only`/`-or-later`/`+`) triggers `DENY`; empty, `UNKNOWN`, or `WITH` exceptions fail closed to `WARN_REVIEW`.
- **Safe Subprocess & XSS-Free UI**: FastAPI forwards raw request bytes to `java -cp ... SbomAuditor --stdin` with `shell=False` and a 5-second timeout. The frontend renders all untrusted SBOM strings strictly via `textContent` (zero `innerHTML`).

## Scope, Limitations & Honest AI Disclosure

- **Package Dependency Graph vs. Call Graph**: DepAudit models *package-level dependency-graph reachability* from declared entrypoints. It does **not** perform bytecode call-graph construction, Spring DI resolution, reflection analysis, or dynamic dispatch tracing.
- **Trusted Configuration Assumption**: When used as a CI release gate, `audit_date` and `waivers` must come from trusted CI/policy config rather than untrusted pull-request input.
- **Synthetic Presets**: All 4 built-in presets are synthetic test fixtures designed to verify transitive reachability, dual-license `OR`/`AND` rules, VEX expiry boundaries, and cycle handling.
- **AI Assistance Disclosure**: Developed with AI coding assistance (architecture review, code generation, and red-team testing); all compiler checks, unit tests, and cross-runtime parity assertions were executed and verified locally.
