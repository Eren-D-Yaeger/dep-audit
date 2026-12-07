(function () {
  "use strict";

  const MAX_BYTES = 256 * 1024;
  const MAX_DEPTH = 32;
  const CONTRACT_VERSION = "depaudit.v2";

  const ALLOWED_LICENSES = new Set([
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Unlicense", "0BSD", "CC0-1.0", "MPL-2.0"
  ]);

  const DENIED_COPYLEFT = new Set([
    "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-2.0+",
    "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "GPL-3.0+",
    "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "AGPL-3.0+",
    "LGPL-3.0", "LGPL-3.0-only"
  ]);

  const PRESETS = {
    prod_block: {
      label: "Production API (Transitive CVE + GPL Leak)",
      description: "Synthetic e-commerce API with a reachable transitive CRITICAL CVE, a GPL-3.0-only chart dependency, and 2 unreachable dead-code CVEs.",
      payload: {
        audit_date: "2026-12-07",
        entrypoints: ["api-gateway"],
        packages: [
          { id: "api-gateway", version: "2.4.0", license: "MIT", dependencies: ["xml-wrapper", "gpl-chart-lib", "express-core"] },
          { id: "express-core", version: "4.19.2", license: "MIT", dependencies: [] },
          { id: "xml-wrapper", version: "1.4.0", license: "Apache-2.0", dependencies: ["xml-legacy-parser"] },
          { id: "xml-legacy-parser", version: "0.9.3", license: "MIT", dependencies: [], cves: [{ id: "CVE-2026-4102", severity: "CRITICAL" }] },
          { id: "gpl-chart-lib", version: "3.0.1", license: "GPL-3.0-only", dependencies: [] },
          { id: "unused-dev-codec", version: "1.0.0", license: "Apache-2.0", dependencies: [], cves: [{ id: "CVE-2026-9911", severity: "CRITICAL" }] },
          { id: "orphaned-cli-helper", version: "0.5.1", license: "BSD-3-Clause", dependencies: ["unused-dev-codec"], cves: [{ id: "CVE-2026-8820", severity: "HIGH" }] }
        ],
        waivers: []
      }
    },
    post_patch_clean: {
      label: "Post-Patch Release (Clean + Dual-License OR)",
      description: "Patched production SBOM replacing xml-legacy-parser, swapping GPL lib for dual-licensed '(GPL-3.0-only AND MIT) OR Apache-2.0', while dead-code CVE stays filtered.",
      payload: {
        audit_date: "2026-12-07",
        entrypoints: ["api-gateway"],
        packages: [
          { id: "api-gateway", version: "2.4.1", license: "MIT", dependencies: ["xml-wrapper", "chart-dual", "express-core"] },
          { id: "express-core", version: "4.19.2", license: "MIT", dependencies: [] },
          { id: "xml-wrapper", version: "1.5.0", license: "Apache-2.0", dependencies: ["xml-safe-parser"] },
          { id: "xml-safe-parser", version: "4.2.1", license: "MIT", dependencies: [] },
          { id: "chart-dual", version: "2.0.0", license: "(GPL-3.0-only AND MIT) OR Apache-2.0", dependencies: [] },
          { id: "unused-dev-codec", version: "1.0.0", license: "Apache-2.0", dependencies: [], cves: [{ id: "CVE-2026-9911", severity: "CRITICAL" }] }
        ],
        waivers: []
      }
    },
    vex_waiver_expiry: {
      label: "VEX Time-Bounded Waiver (Active vs Expired)",
      description: "Demonstrates an active VEX waiver with 5 days remaining alongside an expired waiver that re-triggers BLOCK_RELEASE.",
      payload: {
        audit_date: "2026-12-07",
        entrypoints: ["checkout-svc"],
        packages: [
          { id: "checkout-svc", version: "3.1.0", license: "Apache-2.0", dependencies: ["jwt-verifier", "pdf-renderer"] },
          { id: "jwt-verifier", version: "1.2.0", license: "MIT", dependencies: [], cves: [{ id: "CVE-2026-3001", severity: "HIGH" }] },
          { id: "pdf-renderer", version: "0.8.4", license: "BSD-2-Clause", dependencies: [], cves: [{ id: "CVE-2026-3099", severity: "CRITICAL" }] }
        ],
        waivers: [
          { cve_id: "CVE-2026-3001", package_id: "jwt-verifier", expires_on: "2026-12-12", reason: "Mitigated by edge WAF token length cap" },
          { cve_id: "CVE-2026-3099", package_id: "pdf-renderer", expires_on: "2026-12-01", reason: "Temporary sandbox waiver (expired)" }
        ]
      }
    },
    spdx_review_cycle: {
      label: "Cyclic Graph + Fail-Closed SPDX Review",
      description: "Tests cyclic package dependencies (svc-a <-> svc-b) and fail-closed WARN_REVIEW on SPDX WITH exception.",
      payload: {
        audit_date: "2026-12-07",
        entrypoints: ["svc-a"],
        packages: [
          { id: "svc-a", version: "1.0.0", license: "MIT", dependencies: ["svc-a", "svc-b"] },
          { id: "svc-b", version: "1.0.0", license: "MIT WITH Custom-Exception", dependencies: ["svc-a"] }
        ],
        waivers: []
      }
    }
  };

  class AuditError extends Error {
    constructor(code, message) {
      super(message);
      this.code = code;
    }
  }

  function utf8ByteLength(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str).length;
    }
    return Buffer.byteLength(str, "utf8");
  }

  function cmpUtf16(a, b) {
    return a < b ? -1 : a > b ? 1 : 0;
  }

  // ---- Strict Bounded JSON Parser (1:1 parity with Java SbomAuditor) ----
  function strictParseJson(s) {
    let pos = 0;
    let depth = 0;

    function skipWs() {
      while (pos < s.length) {
        const c = s.charCodeAt(pos);
        if (c === 32 || c === 9 || c === 13 || c === 10) pos++;
        else break;
      }
    }

    function enter() {
      depth++;
      if (depth > MAX_DEPTH) throw new AuditError("DEPTH_EXCEEDED", "JSON nesting exceeds " + MAX_DEPTH);
    }

    function leave() {
      depth--;
    }

    function parseString() {
      pos++; // '"'
      let out = "";
      while (pos < s.length) {
        const ch = s[pos++];
        const code = ch.charCodeAt(0);
        if (ch === '"') return out;
        if (code < 0x20) throw new AuditError("INVALID_JSON", "Unescaped control char in string");
        if (ch === "\\") {
          if (pos >= s.length) throw new AuditError("INVALID_JSON", "Unterminated escape");
          const e = s[pos++];
          if (e === '"') out += '"';
          else if (e === "\\") out += "\\";
          else if (e === "/") out += "/";
          else if (e === "b") out += "\b";
          else if (e === "f") out += "\f";
          else if (e === "n") out += "\n";
          else if (e === "r") out += "\r";
          else if (e === "t") out += "\t";
          else if (e === "u") {
            if (pos + 4 > s.length) throw new AuditError("INVALID_JSON", "Truncated \\u escape");
            const hex = s.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new AuditError("INVALID_JSON", "Invalid \\u escape: " + hex);
            out += String.fromCharCode(parseInt(hex, 16));
            pos += 4;
          } else {
            throw new AuditError("INVALID_JSON", "Invalid escape '\\" + e + "'");
          }
        } else {
          out += ch;
        }
      }
      throw new AuditError("INVALID_JSON", "Unterminated string");
    }

    function parseNumber() {
      const start = pos;
      if (s[pos] === "-") pos++;
      if (pos >= s.length) throw new AuditError("INVALID_JSON", "Invalid number");
      if (s[pos] === "0") {
        pos++;
      } else if (s[pos] >= "1" && s[pos] <= "9") {
        while (pos < s.length && s[pos] >= "0" && s[pos] <= "9") pos++;
      } else {
        throw new AuditError("INVALID_JSON", "Invalid number at offset " + start);
      }
      if (pos < s.length && s[pos] === ".") {
        pos++;
        if (pos >= s.length || s[pos] < "0" || s[pos] > "9") throw new AuditError("INVALID_JSON", "Invalid fraction");
        while (pos < s.length && s[pos] >= "0" && s[pos] <= "9") pos++;
      }
      if (pos < s.length && (s[pos] === "e" || s[pos] === "E")) {
        pos++;
        if (pos < s.length && (s[pos] === "+" || s[pos] === "-")) pos++;
        if (pos >= s.length || s[pos] < "0" || s[pos] > "9") throw new AuditError("INVALID_JSON", "Invalid exponent");
        while (pos < s.length && s[pos] >= "0" && s[pos] <= "9") pos++;
      }
      const num = Number(s.slice(start, pos));
      if (!Number.isFinite(num)) throw new AuditError("INVALID_JSON", "Number out of range");
      return num;
    }

    function parseObject() {
      enter();
      pos++; // '{'
      const obj = Object.create(null);
      skipWs();
      if (pos < s.length && s[pos] === "}") {
        pos++;
        leave();
        return obj;
      }
      while (true) {
        skipWs();
        if (pos >= s.length || s[pos] !== '"') throw new AuditError("INVALID_JSON", "Expected string key");
        const key = parseString();
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
          throw new AuditError("DUPLICATE_KEY", "Duplicate JSON key: " + key);
        }
        skipWs();
        if (pos >= s.length || s[pos] !== ":") throw new AuditError("INVALID_JSON", "Expected ':'");
        pos++;
        obj[key] = parseValue();
        skipWs();
        if (pos >= s.length) throw new AuditError("INVALID_JSON", "Unterminated object");
        if (s[pos] === ",") pos++;
        else if (s[pos] === "}") {
          pos++;
          break;
        } else {
          throw new AuditError("INVALID_JSON", "Expected ',' or '}'");
        }
      }
      leave();
      return obj;
    }

    function parseArray() {
      enter();
      pos++; // '['
      const arr = [];
      skipWs();
      if (pos < s.length && s[pos] === "]") {
        pos++;
        leave();
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWs();
        if (pos >= s.length) throw new AuditError("INVALID_JSON", "Unterminated array");
        if (s[pos] === ",") pos++;
        else if (s[pos] === "]") {
          pos++;
          break;
        } else {
          throw new AuditError("INVALID_JSON", "Expected ',' or ']'");
        }
      }
      leave();
      return arr;
    }

    function parseValue() {
      skipWs();
      if (pos >= s.length) throw new AuditError("INVALID_JSON", "Unexpected end of JSON");
      const c = s[pos];
      if (c === "{") return parseObject();
      if (c === "[") return parseArray();
      if (c === '"') return parseString();
      if (c === "t" && s.startsWith("true", pos)) { pos += 4; return true; }
      if (c === "f" && s.startsWith("false", pos)) { pos += 5; return false; }
      if (c === "n" && s.startsWith("null", pos)) { pos += 4; return null; }
      if (c === "-" || (c >= "0" && c <= "9")) return parseNumber();
      throw new AuditError("INVALID_JSON", "Unexpected character '" + c + "' at offset " + pos);
    }

    const v = parseValue();
    skipWs();
    if (pos !== s.length) throw new AuditError("INVALID_JSON", "Trailing characters at offset " + pos);
    return v;
  }

  // ---- SPDX Expression Evaluator (syntax-validated, depth-bounded, ASCII ws) ----
  function isAsciiWs(ch) {
    return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
  }

  function evaluateSpdx(expr) {
    const MAX_SPDX_DEPTH = 32;
    const tokens = [];
    let i = 0;
    while (i < expr.length) {
      const c = expr[i];
      if (isAsciiWs(c)) {
        i++;
      } else if (c === "(" || c === ")") {
        tokens.push(c);
        i++;
      } else {
        const start = i;
        while (i < expr.length && !isAsciiWs(expr[i]) && expr[i] !== "(" && expr[i] !== ")") i++;
        tokens.push(expr.slice(start, i));
      }
    }
    if (tokens.length === 0) return { status: "REVIEW", reason: "Empty license expression" };
    let idx = 0;
    let depth = 0;

    function combineOr(a, b) {
      if (a.status === "SYNTAX_ERROR") return a;
      if (b.status === "SYNTAX_ERROR") return b;
      if (a.status === "ALLOW") return a;
      if (b.status === "ALLOW") return b;
      if (a.status === "REVIEW" || b.status === "REVIEW") {
        return { status: "REVIEW", reason: a.status === "REVIEW" ? a.reason : b.reason };
      }
      return { status: "DENY", reason: a.reason + "; " + b.reason };
    }

    function combineAnd(a, b) {
      if (a.status === "SYNTAX_ERROR") return a;
      if (b.status === "SYNTAX_ERROR") return b;
      if (a.status === "DENY") return a;
      if (b.status === "DENY") return b;
      if (a.status === "REVIEW") return a;
      if (b.status === "REVIEW") return b;
      return { status: "ALLOW", reason: "All AND branches allowed" };
    }

    function isValidSpdxExceptionId(tok) {
      if (!tok || tok === "AND" || tok === "OR" || tok === "WITH") return false;
      return /^[A-Za-z0-9.-]+$/.test(tok);
    }

    function isValidSpdxId(tok) {
      if (!tok || tok === "AND" || tok === "OR" || tok === "WITH") return false;
      return /^[A-Za-z0-9.-]+\+?$/.test(tok);
    }

    function parsePrimary() {
      if (idx >= tokens.length) return { status: "SYNTAX_ERROR", reason: "Unexpected end of SPDX expression" };
      const tok = tokens[idx++];
      if (tok === "(") {
        depth++;
        if (depth > MAX_SPDX_DEPTH) {
          return { status: "SYNTAX_ERROR", reason: "SPDX nesting exceeds " + MAX_SPDX_DEPTH };
        }
        const inner = parseOr();
        depth--;
        if (inner.status === "SYNTAX_ERROR") return inner;
        if (idx >= tokens.length || tokens[idx] !== ")") {
          return { status: "SYNTAX_ERROR", reason: "Unclosed '(' in SPDX expression" };
        }
        idx++;
        return inner;
      }
      if (tok === ")" || tok === "AND" || tok === "OR" || tok === "WITH") {
        return { status: "SYNTAX_ERROR", reason: "Unexpected SPDX token: " + tok };
      }
      if (!isValidSpdxId(tok)) {
        return { status: "SYNTAX_ERROR", reason: "Invalid SPDX identifier token: " + tok };
      }
      if (idx < tokens.length && tokens[idx] === "WITH") {
        idx++;
        if (idx >= tokens.length || !isValidSpdxExceptionId(tokens[idx])) {
          return { status: "SYNTAX_ERROR", reason: "Invalid or missing exception after WITH" };
        }
        idx++;
        return { status: "REVIEW", reason: "SPDX WITH exception requires manual review" };
      }
      if (ALLOWED_LICENSES.has(tok)) return { status: "ALLOW", reason: "Allowed license: " + tok };
      if (DENIED_COPYLEFT.has(tok)) return { status: "DENY", reason: "Denied strong copyleft license: " + tok };
      return { status: "REVIEW", reason: "Unrecognized or UNKNOWN license: " + tok };
    }

    function parseAnd() {
      let left = parsePrimary();
      while (idx < tokens.length && tokens[idx] === "AND") {
        idx++;
        if (idx >= tokens.length) return { status: "SYNTAX_ERROR", reason: "Dangling AND operator" };
        left = combineAnd(left, parsePrimary());
      }
      return left;
    }

    function parseOr() {
      let left = parseAnd();
      while (idx < tokens.length && tokens[idx] === "OR") {
        idx++;
        if (idx >= tokens.length) return { status: "SYNTAX_ERROR", reason: "Dangling OR operator" };
        left = combineOr(left, parseAnd());
      }
      return left;
    }

    const res = parseOr();
    if (res.status === "SYNTAX_ERROR") return { status: "REVIEW", reason: res.reason };
    if (idx !== tokens.length) return { status: "REVIEW", reason: "Malformed trailing SPDX token: " + tokens[idx] };
    return res;
  }

  function parseStrictIsoDate(raw, field) {
    if (typeof raw !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
      throw new AuditError("INVALID_DATE", "Invalid ISO date (YYYY-MM-DD) for " + field + ": " + raw);
    }
    const y = Number(raw.slice(0, 4));
    if (y < 1970) {
      throw new AuditError("INVALID_DATE", "Date year must be >= 1970 for " + field + ": " + raw);
    }
    const m = Number(raw.slice(5, 7));
    const d = Number(raw.slice(8, 10));
    const dt = new Date(Date.UTC(y, m - 1, d));
    if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
      throw new AuditError("INVALID_DATE", "Non-existent calendar date for " + field + ": " + raw);
    }
    return Math.floor(dt.getTime() / 86400000);
  }

  function isPlainObject(v) {
    return v !== null && typeof v === "object" && !Array.isArray(v);
  }

  function asNonEmptyString(v, field) {
    if (typeof v !== "string" || v.trim().length === 0) {
      throw new AuditError("INVALID_SCHEMA", "Expected non-empty string for " + field);
    }
    return v;
  }

  function asStringAllowEmpty(v, field) {
    if (v === null || v === undefined) return "";
    if (typeof v !== "string") throw new AuditError("INVALID_SCHEMA", "Expected string for " + field);
    return v;
  }

  function auditJson(rawJson) {
    if (typeof rawJson !== "string") {
      return { ok: false, error_code: "INVALID_JSON", error: "Input must be a JSON string" };
    }
    try {
      if (utf8ByteLength(rawJson) > MAX_BYTES) {
        throw new AuditError("PAYLOAD_TOO_LARGE", "Payload exceeds " + MAX_BYTES + " bytes");
      }
      const root = strictParseJson(rawJson);
      if (!isPlainObject(root)) throw new AuditError("INVALID_SCHEMA", "Expected object for root");

      const auditDateStr = asNonEmptyString(root.audit_date, "audit_date");
      const auditDay = parseStrictIsoDate(auditDateStr, "audit_date");

      if (!Array.isArray(root.entrypoints)) throw new AuditError("INVALID_SCHEMA", "Expected array for entrypoints");
      if (root.entrypoints.length === 0) throw new AuditError("EMPTY_ENTRYPOINTS", "entrypoints must be a non-empty array");
      const epSet = new Set();
      const entrypoints = [];
      for (let i = 0; i < root.entrypoints.length; i++) {
        const ep = asNonEmptyString(root.entrypoints[i], "entrypoints[" + i + "]");
        if (!epSet.has(ep)) {
          epSet.add(ep);
          entrypoints.push(ep);
        }
      }
      entrypoints.sort(cmpUtf16);

      if (!Array.isArray(root.packages)) throw new AuditError("INVALID_SCHEMA", "Expected array for packages");
      if (root.packages.length === 0) throw new AuditError("EMPTY_PACKAGES", "packages must be a non-empty array");

      const pkgMap = new Map();
      for (let i = 0; i < root.packages.length; i++) {
        const po = root.packages[i];
        if (!isPlainObject(po)) throw new AuditError("INVALID_SCHEMA", "Expected object for packages[" + i + "]");
        const id = asNonEmptyString(po.id, "packages[" + i + "].id");
        if (pkgMap.has(id)) throw new AuditError("DUPLICATE_PACKAGE", "Duplicate package id: " + id);
        const version = asStringAllowEmpty(po.version, "packages[" + i + "].version");
        const license = asStringAllowEmpty(po.license, "packages[" + i + "].license");

        const deps = [];
        if (po.dependencies !== undefined && po.dependencies !== null) {
          if (!Array.isArray(po.dependencies)) throw new AuditError("INVALID_SCHEMA", "Expected array for dependencies");
          const depSet = new Set();
          for (let j = 0; j < po.dependencies.length; j++) {
            const d = asNonEmptyString(po.dependencies[j], "packages[" + i + "].dependencies[" + j + "]");
            if (!depSet.has(d)) {
              depSet.add(d);
              deps.push(d);
            }
          }
          deps.sort(cmpUtf16);
        }

        const cves = [];
        if (po.cves !== undefined && po.cves !== null) {
          if (!Array.isArray(po.cves)) throw new AuditError("INVALID_SCHEMA", "Expected array for cves");
          for (let j = 0; j < po.cves.length; j++) {
            const co = po.cves[j];
            if (!isPlainObject(co)) throw new AuditError("INVALID_SCHEMA", "Expected object for cve");
            const cveId = asNonEmptyString(co.id, "cve.id");
            const sev = asNonEmptyString(co.severity, "cve.severity").toUpperCase();
            if (sev !== "CRITICAL" && sev !== "HIGH" && sev !== "MODERATE" && sev !== "LOW") {
              throw new AuditError("INVALID_SEVERITY", "Unsupported CVE severity: " + sev);
            }
            cves.push({ id: cveId, severity: sev });
          }
        }
        pkgMap.set(id, { id, version, license, deps, cves });
      }

      for (const ep of entrypoints) {
        if (!pkgMap.has(ep)) throw new AuditError("DANGLING_ENTRYPOINT", "Entrypoint not found in packages: " + ep);
      }
      for (const p of pkgMap.values()) {
        for (const d of p.deps) {
          if (!pkgMap.has(d)) throw new AuditError("DANGLING_EDGE", "Package " + p.id + " references unknown dependency: " + d);
        }
      }

      const waiverMap = new Map();
      if (root.waivers !== undefined && root.waivers !== null) {
        if (!Array.isArray(root.waivers)) throw new AuditError("INVALID_SCHEMA", "Expected array for waivers");
        for (let i = 0; i < root.waivers.length; i++) {
          const wo = root.waivers[i];
          if (!isPlainObject(wo)) throw new AuditError("INVALID_SCHEMA", "Expected object for waiver");
          const cveId = asNonEmptyString(wo.cve_id, "waivers[" + i + "].cve_id");
          const pkgId = asNonEmptyString(wo.package_id, "waivers[" + i + "].package_id");
          const expStr = asNonEmptyString(wo.expires_on, "waivers[" + i + "].expires_on");
          const expDay = parseStrictIsoDate(expStr, "waivers[" + i + "].expires_on");
          const reason = asStringAllowEmpty(wo.reason, "waivers[" + i + "].reason");
          let byCve = waiverMap.get(pkgId);
          if (!byCve) {
            byCve = new Map();
            waiverMap.set(pkgId, byCve);
          }
          const prev = byCve.get(cveId);
          if (!prev || expDay > prev.expDay) {
            byCve.set(cveId, { cveId, pkgId, expStr, expDay, reason });
          }
        }
      }

      const parent = new Map();
      const visited = new Set();
      const queue = [];
      for (const ep of entrypoints) {
        visited.add(ep);
        parent.set(ep, null);
        queue.push(ep);
      }
      let head = 0;
      while (head < queue.length) {
        const cur = queue[head++];
        const node = pkgMap.get(cur);
        for (const nxt of node.deps) {
          if (!visited.has(nxt)) {
            visited.add(nxt);
            parent.set(nxt, cur);
            queue.push(nxt);
          }
        }
      }

      function buildPath(target) {
        const path = [];
        let cur = target;
        while (cur !== null && cur !== undefined) {
          path.push(cur);
          cur = parent.get(cur);
        }
        path.reverse();
        return path;
      }

      const sortedPkgIds = Array.from(pkgMap.keys()).sort(cmpUtf16);
      const reachableBlocking = [];
      const waivedFindings = [];
      const expiredWaiverFindings = [];
      const unreachableFiltered = [];
      const licenseViolations = [];
      const licenseReviews = [];
      let totalHighCritUnique = 0;

      for (const pkgId of sortedPkgIds) {
        const pkg = pkgMap.get(pkgId);
        const isReachable = visited.has(pkgId);
        const depPath = isReachable ? buildPath(pkgId) : [];

        const spdx = evaluateSpdx(pkg.license);
        if (spdx.status === "DENY") {
          licenseViolations.push({
            package_id: pkgId,
            license: pkg.license,
            status: "DENY",
            graph_reachable: isReachable,
            reason: spdx.reason
          });
        } else if (spdx.status === "REVIEW") {
          licenseReviews.push({
            package_id: pkgId,
            license: pkg.license,
            status: "REVIEW",
            graph_reachable: isReachable,
            reason: spdx.reason
          });
        }

        const uniqueHighCrit = new Map();
        for (const cve of pkg.cves) {
          if (cve.severity === "CRITICAL" || cve.severity === "HIGH") {
            const prev = uniqueHighCrit.get(cve.id);
            if (!prev || (prev === "HIGH" && cve.severity === "CRITICAL")) {
              uniqueHighCrit.set(cve.id, cve.severity);
            }
          }
        }
        const sortedCveIds = Array.from(uniqueHighCrit.keys()).sort(cmpUtf16);
        for (const cveId of sortedCveIds) {
          totalHighCritUnique++;
          const sev = uniqueHighCrit.get(cveId);
          if (!isReachable) {
            unreachableFiltered.push({
              cve_id: cveId,
              package_id: pkgId,
              severity: sev,
              classification: "GRAPH_UNREACHABLE"
            });
          } else {
            const byCve = waiverMap.get(pkgId);
            const w = byCve ? byCve.get(cveId) : undefined;
            if (w) {
              const daysRemaining = w.expDay - auditDay;
              if (daysRemaining >= 0) {
                waivedFindings.push({
                  cve_id: cveId,
                  package_id: pkgId,
                  severity: sev,
                  dependency_path: depPath,
                  expires_on: w.expStr,
                  days_remaining: daysRemaining,
                  reason: w.reason
                });
                continue;
              } else {
                expiredWaiverFindings.push({
                  cve_id: cveId,
                  package_id: pkgId,
                  severity: sev,
                  dependency_path: depPath,
                  expires_on: w.expStr,
                  days_remaining: daysRemaining,
                  status: "WAIVER_EXPIRED"
                });
              }
            }
            reachableBlocking.push({
              cve_id: cveId,
              package_id: pkgId,
              severity: sev,
              dependency_path: depPath,
              waiver_expired: Boolean(w)
            });
          }
        }
      }

      const noiseFilteredCount = unreachableFiltered.length;
      const noiseReductionPct = totalHighCritUnique === 0
        ? 0
        : Math.floor((noiseFilteredCount * 100 + Math.floor(totalHighCritUnique / 2)) / totalHighCritUnique);

      let verdict = "ALLOW_CLEAN";
      if (reachableBlocking.length > 0 || licenseViolations.length > 0) verdict = "BLOCK_RELEASE";
      else if (licenseReviews.length > 0) verdict = "WARN_REVIEW";

      return {
        ok: true,
        contract_version: CONTRACT_VERSION,
        reachability_scope: "package_dependency_graph",
        audit_date: auditDateStr,
        verdict,
        packages_total: pkgMap.size,
        packages_reachable: visited.size,
        total_high_crit_findings: totalHighCritUnique,
        reachable_blocking_count: reachableBlocking.length,
        waived_active_count: waivedFindings.length,
        waived_expired_count: expiredWaiverFindings.length,
        graph_unreachable_filtered: noiseFilteredCount,
        noise_reduction_pct: noiseReductionPct,
        license_violations_count: licenseViolations.length,
        license_reviews_count: licenseReviews.length,
        reachable_blocking: reachableBlocking,
        waived_findings: waivedFindings,
        expired_waiver_findings: expiredWaiverFindings,
        unreachable_filtered: unreachableFiltered,
        license_violations: licenseViolations,
        license_reviews: licenseReviews
      };
    } catch (err) {
      if (err instanceof AuditError) {
        return { ok: false, error_code: err.code, error: err.message };
      }
      return { ok: false, error_code: "ENGINE_ERROR", error: String(err && err.message ? err.message : err) };
    }
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { auditJson, PRESETS };
    return;
  }

  // ---- Browser UI Controller (Pure textContent / createElement, zero innerHTML) ----
  function makeRow(leftText, badgeText, cls) {
    const row = document.createElement("div");
    row.className = "row " + cls;
    const left = document.createElement("span");
    left.textContent = leftText;
    const pill = document.createElement("span");
    pill.className = "pill";
    pill.textContent = badgeText;
    row.appendChild(left);
    row.appendChild(pill);
    return row;
  }

  function renderResult(res, engineTag) {
    const k1 = document.getElementById("k1");
    const k2 = document.getElementById("k2");
    const k3 = document.getElementById("k3");
    const k4 = document.getElementById("k4");
    const rows = document.getElementById("rows");
    const modeBadge = document.getElementById("engine-mode");
    if (modeBadge) modeBadge.textContent = engineTag;

    while (rows.firstChild) rows.removeChild(rows.firstChild);

    if (!res.ok) {
      k1.textContent = "ERROR";
      k2.textContent = "—";
      k3.textContent = "—";
      if (k4) k4.textContent = "—";
      rows.appendChild(makeRow((res.error_code || "ERROR") + ": " + (res.error || "Invalid SBOM JSON"), "REJECTED", "bad"));
      return;
    }

    k1.textContent = res.verdict;
    k2.textContent = String(res.reachable_blocking_count) + " Blocking";
    k3.textContent = String(res.graph_unreachable_filtered) + " (" + String(res.noise_reduction_pct) + "%)";
    if (k4) k4.textContent = String(res.license_violations_count) + " Deny / " + String(res.license_reviews_count) + " Review";

    for (const item of res.reachable_blocking) {
      const pathStr = item.dependency_path.join(" -> ");
      const expNote = item.waiver_expired ? " [WAIVER EXPIRED]" : "";
      rows.appendChild(makeRow(
        item.cve_id + " in " + item.package_id + " (" + item.severity + ") | Path: " + pathStr + expNote,
        "BLOCKED",
        "bad"
      ));
    }
    for (const lv of res.license_violations) {
      rows.appendChild(makeRow(
        lv.package_id + " (" + lv.license + ") | " + lv.reason,
        "LICENSE DENY",
        "bad"
      ));
    }
    for (const lr of res.license_reviews) {
      rows.appendChild(makeRow(
        lr.package_id + " (" + (lr.license || "EMPTY") + ") | " + lr.reason,
        "WARN REVIEW",
        "warn"
      ));
    }
    for (const wf of res.waived_findings) {
      const pathStr = wf.dependency_path.join(" -> ");
      rows.appendChild(makeRow(
        wf.cve_id + " in " + wf.package_id + " | Path: " + pathStr + " | Expires " + wf.expires_on + " (" + wf.days_remaining + "d left)",
        "VEX WAIVED",
        "warn"
      ));
    }
    for (const uf of res.unreachable_filtered) {
      rows.appendChild(makeRow(
        uf.cve_id + " in " + uf.package_id + " (" + uf.severity + ") | No path from declared entrypoints",
        "UNREACHABLE FILTERED",
        "ok"
      ));
    }
    if (rows.childNodes.length === 0) {
      rows.appendChild(makeRow(
        "All " + res.packages_total + " packages passed dependency-graph CVE & SPDX license policy checks.",
        "ALLOW CLEAN",
        "ok"
      ));
    }
  }

  async function executeAudit(rawJson) {
    if (typeof window !== "undefined" && window.location && window.location.protocol.startsWith("http") && window.location.hostname !== "eren-d-yaeger.github.io") {
      try {
        const resp = await fetch("/api/audit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: rawJson
        });
        const data = await resp.json();
        if (data && typeof data.ok === "boolean") {
          renderResult(data, "Java 17 Live Engine (FastAPI)");
          return;
        }
      } catch (_e) {
        // Fall through to deterministic JS parity engine
      }
    }
    const localRes = auditJson(rawJson);
    renderResult(localRes, "Offline JS Parity Engine (1:1 Java 17)");
  }

  function init() {
    const editor = document.getElementById("sbom-input");
    const runBtn = document.getElementById("btn-run");
    const presetBar = document.getElementById("ctrl-panel");
    const descEl = document.getElementById("preset-desc");
    if (!editor || !presetBar) return;

    function selectPreset(key, btnEl) {
      const p = PRESETS[key];
      if (!p) return;
      presetBar.querySelectorAll(".btn").forEach((b) => b.classList.remove("active"));
      if (btnEl) btnEl.classList.add("active");
      if (descEl) descEl.textContent = p.description;
      const text = JSON.stringify(p.payload, null, 2);
      editor.value = text;
      executeAudit(text);
    }

    const keys = Object.keys(PRESETS);
    keys.forEach((key, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn" + (idx === 0 ? " active" : "");
      btn.textContent = PRESETS[key].label;
      btn.addEventListener("click", () => selectPreset(key, btn));
      presetBar.appendChild(btn);
    });

    if (runBtn) {
      runBtn.addEventListener("click", () => executeAudit(editor.value));
    }

    selectPreset(keys[0], presetBar.querySelector(".btn"));
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
    else init();
  }
})();
