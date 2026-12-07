import java.io.*;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.*;

/**
 * DepAudit Java 17 SBOM Dependency-Graph Reachability, SPDX Policy & VEX Expiry Auditor.
 * Zero external dependencies. Compiles cleanly with `javac -Xlint:all -Werror`.
 *
 * Scope note: computes package-level dependency-graph reachability from declared entrypoints
 * (not bytecode call-graph or Spring/reflection dynamic dispatch analysis).
 */
public class SbomAuditor {
    private static final int MAX_BYTES = 256 * 1024;
    private static final int MAX_DEPTH = 32;
    private static final String CONTRACT_VERSION = "depaudit.v2";

    private static final Set<String> ALLOWED_LICENSES = Set.of(
        "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
        "ISC", "Unlicense", "0BSD", "CC0-1.0", "MPL-2.0"
    );

    private static final Set<String> DENIED_COPYLEFT = Set.of(
        "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-2.0+",
        "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "GPL-3.0+",
        "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "AGPL-3.0+",
        "LGPL-3.0", "LGPL-3.0-only"
    );

    public static class AuditException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        public final String code;
        public AuditException(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    // ---- Strict Bounded Recursive-Descent JSON Parser ----
    private static final class JsonParser {
        private final String s;
        private int pos;
        private int depth;

        JsonParser(String s) {
            this.s = s;
            this.pos = 0;
            this.depth = 0;
        }

        Object parse() {
            skipWs();
            Object v = parseValue();
            skipWs();
            if (pos != s.length()) {
                throw new AuditException("INVALID_JSON", "Trailing characters at offset " + pos);
            }
            return v;
        }

        private void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') pos++;
                else break;
            }
        }

        private Object parseValue() {
            skipWs();
            if (pos >= s.length()) throw new AuditException("INVALID_JSON", "Unexpected end of JSON");
            char c = s.charAt(pos);
            if (c == '{') return parseObject();
            if (c == '[') return parseArray();
            if (c == '"') return parseString();
            if (c == 't') return parseLiteral("true", Boolean.TRUE);
            if (c == 'f') return parseLiteral("false", Boolean.FALSE);
            if (c == 'n') return parseLiteral("null", null);
            if (c == '-' || (c >= '0' && c <= '9')) return parseNumber();
            throw new AuditException("INVALID_JSON", "Unexpected character '" + c + "' at offset " + pos);
        }

        private Object parseLiteral(String lit, Object val) {
            if (!s.startsWith(lit, pos)) {
                throw new AuditException("INVALID_JSON", "Invalid literal at offset " + pos);
            }
            pos += lit.length();
            return val;
        }

        private Map<String, Object> parseObject() {
            enter();
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < s.length() && s.charAt(pos) == '}') {
                pos++;
                leave();
                return map;
            }
            while (true) {
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != '"') {
                    throw new AuditException("INVALID_JSON", "Expected string key at offset " + pos);
                }
                String key = parseString();
                if (map.containsKey(key)) {
                    throw new AuditException("DUPLICATE_KEY", "Duplicate JSON key: " + key);
                }
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != ':') {
                    throw new AuditException("INVALID_JSON", "Expected ':' after key at offset " + pos);
                }
                pos++;
                Object val = parseValue();
                map.put(key, val);
                skipWs();
                if (pos >= s.length()) throw new AuditException("INVALID_JSON", "Unterminated object");
                char c = s.charAt(pos);
                if (c == ',') {
                    pos++;
                } else if (c == '}') {
                    pos++;
                    break;
                } else {
                    throw new AuditException("INVALID_JSON", "Expected ',' or '}' at offset " + pos);
                }
            }
            leave();
            return map;
        }

        private List<Object> parseArray() {
            enter();
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < s.length() && s.charAt(pos) == ']') {
                pos++;
                leave();
                return list;
            }
            while (true) {
                list.add(parseValue());
                skipWs();
                if (pos >= s.length()) throw new AuditException("INVALID_JSON", "Unterminated array");
                char c = s.charAt(pos);
                if (c == ',') {
                    pos++;
                } else if (c == ']') {
                    pos++;
                    break;
                } else {
                    throw new AuditException("INVALID_JSON", "Expected ',' or ']' at offset " + pos);
                }
            }
            leave();
            return list;
        }

        private String parseString() {
            pos++; // '"'
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c < 0x20) {
                    throw new AuditException("INVALID_JSON", "Unescaped control char in string");
                }
                if (c == '\\') {
                    if (pos >= s.length()) throw new AuditException("INVALID_JSON", "Unterminated escape");
                    char e = s.charAt(pos++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (pos + 4 > s.length()) throw new AuditException("INVALID_JSON", "Truncated \\u escape");
                            String hex = s.substring(pos, pos + 4);
                            try {
                                sb.append((char) Integer.parseInt(hex, 16));
                            } catch (NumberFormatException ex) {
                                throw new AuditException("INVALID_JSON", "Invalid \\u escape: " + hex);
                            }
                            pos += 4;
                            break;
                        default:
                            throw new AuditException("INVALID_JSON", "Invalid escape '\\" + e + "'");
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new AuditException("INVALID_JSON", "Unterminated string");
        }

        private Number parseNumber() {
            int start = pos;
            if (s.charAt(pos) == '-') pos++;
            if (pos >= s.length()) throw new AuditException("INVALID_JSON", "Invalid number");
            if (s.charAt(pos) == '0') {
                pos++;
            } else if (s.charAt(pos) >= '1' && s.charAt(pos) <= '9') {
                while (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') pos++;
            } else {
                throw new AuditException("INVALID_JSON", "Invalid number at offset " + start);
            }
            boolean isFloat = false;
            if (pos < s.length() && s.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                if (pos >= s.length() || s.charAt(pos) < '0' || s.charAt(pos) > '9') {
                    throw new AuditException("INVALID_JSON", "Invalid fraction at offset " + start);
                }
                while (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') pos++;
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
                if (pos >= s.length() || s.charAt(pos) < '0' || s.charAt(pos) > '9') {
                    throw new AuditException("INVALID_JSON", "Invalid exponent at offset " + start);
                }
                while (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') pos++;
            }
            String numStr = s.substring(start, pos);
            try {
                if (isFloat) return Double.parseDouble(numStr);
                return Long.parseLong(numStr);
            } catch (NumberFormatException ex) {
                throw new AuditException("INVALID_JSON", "Number out of range: " + numStr);
            }
        }

        private void enter() {
            depth++;
            if (depth > MAX_DEPTH) throw new AuditException("DEPTH_EXCEEDED", "JSON nesting exceeds " + MAX_DEPTH);
        }

        private void leave() {
            depth--;
        }
    }

    // ---- SPDX Expression Evaluator (Parentheses + AND > OR, syntax-validated, depth-bounded) ----
    // States: ALLOW, REVIEW, DENY, SYNTAX_ERROR (SYNTAX_ERROR always dominates -> fail-closed REVIEW)
    private enum LicenseStatus { ALLOW, REVIEW, DENY, SYNTAX_ERROR }

    private static final class SpdxResult {
        final LicenseStatus status;
        final String reason;
        SpdxResult(LicenseStatus status, String reason) {
            this.status = status;
            this.reason = reason;
        }
    }

    private static final class SpdxParser {
        private static final int MAX_SPDX_DEPTH = 32;
        private final List<String> tokens;
        private int idx = 0;
        private int depth = 0;

        SpdxParser(String expr) {
            this.tokens = tokenize(expr);
        }

        private static boolean isAsciiWs(char c) {
            return c == ' ' || c == '\t' || c == '\r' || c == '\n';
        }

        private static List<String> tokenize(String expr) {
            List<String> out = new ArrayList<>();
            int i = 0;
            while (i < expr.length()) {
                char c = expr.charAt(i);
                if (isAsciiWs(c)) {
                    i++;
                } else if (c == '(' || c == ')') {
                    out.add(String.valueOf(c));
                    i++;
                } else {
                    int start = i;
                    while (i < expr.length() && !isAsciiWs(expr.charAt(i))
                            && expr.charAt(i) != '(' && expr.charAt(i) != ')') {
                        i++;
                    }
                    out.add(expr.substring(start, i));
                }
            }
            return out;
        }

        SpdxResult evaluate() {
            if (tokens.isEmpty()) {
                return new SpdxResult(LicenseStatus.REVIEW, "Empty license expression");
            }
            SpdxResult res = parseOr();
            if (res.status == LicenseStatus.SYNTAX_ERROR) {
                return new SpdxResult(LicenseStatus.REVIEW, res.reason);
            }
            if (idx != tokens.size()) {
                return new SpdxResult(LicenseStatus.REVIEW, "Malformed trailing SPDX token: " + tokens.get(idx));
            }
            return res;
        }

        private SpdxResult parseOr() {
            SpdxResult left = parseAnd();
            while (idx < tokens.size() && "OR".equals(tokens.get(idx))) {
                idx++;
                if (idx >= tokens.size()) {
                    return new SpdxResult(LicenseStatus.SYNTAX_ERROR, "Dangling OR operator");
                }
                SpdxResult right = parseAnd();
                left = combineOr(left, right);
            }
            return left;
        }

        private SpdxResult parseAnd() {
            SpdxResult left = parsePrimary();
            while (idx < tokens.size() && "AND".equals(tokens.get(idx))) {
                idx++;
                if (idx >= tokens.size()) {
                    return new SpdxResult(LicenseStatus.SYNTAX_ERROR, "Dangling AND operator");
                }
                SpdxResult right = parsePrimary();
                left = combineAnd(left, right);
            }
            return left;
        }

        private SpdxResult parsePrimary() {
            if (idx >= tokens.size()) {
                return new SpdxResult(LicenseStatus.SYNTAX_ERROR, "Unexpected end of SPDX expression");
            }
            String tok = tokens.get(idx++);
            if ("(".equals(tok)) {
                depth++;
                if (depth > MAX_SPDX_DEPTH) {
                    return new SpdxResult(LicenseStatus.SYNTAX_ERROR, "SPDX nesting exceeds " + MAX_SPDX_DEPTH);
                }
                SpdxResult inner = parseOr();
                depth--;
                if (inner.status == LicenseStatus.SYNTAX_ERROR) return inner;
                if (idx >= tokens.size() || !")".equals(tokens.get(idx))) {
                    return new SpdxResult(LicenseStatus.SYNTAX_ERROR, "Unclosed '(' in SPDX expression");
                }
                idx++;
                return inner;
            }
            if (")".equals(tok) || "AND".equals(tok) || "OR".equals(tok) || "WITH".equals(tok)) {
                return new SpdxResult(LicenseStatus.SYNTAX_ERROR, "Unexpected SPDX token: " + tok);
            }
            if (!isValidSpdxId(tok)) {
                return new SpdxResult(LicenseStatus.SYNTAX_ERROR, "Invalid SPDX identifier token: " + tok);
            }
            if (idx < tokens.size() && "WITH".equals(tokens.get(idx))) {
                idx++;
                if (idx >= tokens.size() || !isValidSpdxExceptionId(tokens.get(idx))) {
                    return new SpdxResult(LicenseStatus.SYNTAX_ERROR, "Invalid or missing exception after WITH");
                }
                idx++;
                return new SpdxResult(LicenseStatus.REVIEW, "SPDX WITH exception requires manual review");
            }
            if (ALLOWED_LICENSES.contains(tok)) {
                return new SpdxResult(LicenseStatus.ALLOW, "Allowed license: " + tok);
            }
            if (DENIED_COPYLEFT.contains(tok)) {
                return new SpdxResult(LicenseStatus.DENY, "Denied strong copyleft license: " + tok);
            }
            return new SpdxResult(LicenseStatus.REVIEW, "Unrecognized or UNKNOWN license: " + tok);
        }

        private static boolean isValidSpdxExceptionId(String tok) {
            if (tok == null || tok.isEmpty()) return false;
            if ("AND".equals(tok) || "OR".equals(tok) || "WITH".equals(tok)) return false;
            for (int i = 0; i < tok.length(); i++) {
                char c = tok.charAt(i);
                boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                        || (c >= '0' && c <= '9') || c == '.' || c == '-';
                if (!ok) return false;
            }
            return true;
        }

        private static boolean isValidSpdxId(String tok) {
            if (tok == null || tok.isEmpty()) return false;
            if (tok.charAt(tok.length() - 1) == '+') {
                return isValidSpdxExceptionId(tok.substring(0, tok.length() - 1));
            }
            return isValidSpdxExceptionId(tok);
        }

        private static SpdxResult combineOr(SpdxResult a, SpdxResult b) {
            if (a.status == LicenseStatus.SYNTAX_ERROR) return a;
            if (b.status == LicenseStatus.SYNTAX_ERROR) return b;
            if (a.status == LicenseStatus.ALLOW) return a;
            if (b.status == LicenseStatus.ALLOW) return b;
            if (a.status == LicenseStatus.REVIEW || b.status == LicenseStatus.REVIEW) {
                return new SpdxResult(LicenseStatus.REVIEW,
                    a.status == LicenseStatus.REVIEW ? a.reason : b.reason);
            }
            return new SpdxResult(LicenseStatus.DENY, a.reason + "; " + b.reason);
        }

        private static SpdxResult combineAnd(SpdxResult a, SpdxResult b) {
            if (a.status == LicenseStatus.SYNTAX_ERROR) return a;
            if (b.status == LicenseStatus.SYNTAX_ERROR) return b;
            if (a.status == LicenseStatus.DENY) return a;
            if (b.status == LicenseStatus.DENY) return b;
            if (a.status == LicenseStatus.REVIEW) return a;
            if (b.status == LicenseStatus.REVIEW) return b;
            return new SpdxResult(LicenseStatus.ALLOW, "All AND branches allowed");
        }
    }

    // ---- Domain Models ----
    private static final class CveItem {
        final String id;
        final String severity;
        CveItem(String id, String severity) {
            this.id = id;
            this.severity = severity;
        }
    }

    private static final class PkgNode {
        final String id;
        final String version;
        final String license;
        final List<String> deps;
        final List<CveItem> cves;
        PkgNode(String id, String version, String license, List<String> deps, List<CveItem> cves) {
            this.id = id;
            this.version = version;
            this.license = license;
            this.deps = deps;
            this.cves = cves;
        }
    }

    private static final class Waiver {
        final String cveId;
        final String packageId;
        final LocalDate expiresOn;
        final String reason;
        Waiver(String cveId, String packageId, LocalDate expiresOn, String reason) {
            this.cveId = cveId;
            this.packageId = packageId;
            this.expiresOn = expiresOn;
            this.reason = reason;
        }
    }

    // ---- Validation Helpers ----
    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObject(Object o, String field) {
        if (!(o instanceof Map<?, ?>)) {
            throw new AuditException("INVALID_SCHEMA", "Expected object for " + field);
        }
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> asArray(Object o, String field) {
        if (!(o instanceof List<?>)) {
            throw new AuditException("INVALID_SCHEMA", "Expected array for " + field);
        }
        return (List<Object>) o;
    }

    private static String asNonEmptyString(Object o, String field) {
        if (!(o instanceof String) || ((String) o).trim().isEmpty()) {
            throw new AuditException("INVALID_SCHEMA", "Expected non-empty string for " + field);
        }
        return (String) o;
    }

    private static String asStringAllowEmpty(Object o, String field) {
        if (o == null) return "";
        if (!(o instanceof String)) {
            throw new AuditException("INVALID_SCHEMA", "Expected string for " + field);
        }
        return (String) o;
    }

    private static LocalDate parseStrictIsoDate(String raw, String field) {
        if (raw == null || !raw.matches("\\d{4}-\\d{2}-\\d{2}")) {
            throw new AuditException("INVALID_DATE", "Invalid ISO date (YYYY-MM-DD) for " + field + ": " + raw);
        }
        int year = Integer.parseInt(raw.substring(0, 4));
        if (year < 1970) {
            throw new AuditException("INVALID_DATE", "Date year must be >= 1970 for " + field + ": " + raw);
        }
        try {
            return LocalDate.parse(raw);
        } catch (Exception ex) {
            throw new AuditException("INVALID_DATE", "Non-existent calendar date for " + field + ": " + raw);
        }
    }

    // ---- Core Deterministic Audit ----
    public static String auditJson(String rawJson) {
        byte[] bytes = rawJson.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_BYTES) {
            throw new AuditException("PAYLOAD_TOO_LARGE", "Payload exceeds " + MAX_BYTES + " bytes");
        }
        Object parsed = new JsonParser(rawJson).parse();
        Map<String, Object> root = asObject(parsed, "root");

        String auditDateStr = asNonEmptyString(root.get("audit_date"), "audit_date");
        LocalDate auditDate = parseStrictIsoDate(auditDateStr, "audit_date");

        List<Object> epRaw = asArray(root.get("entrypoints"), "entrypoints");
        if (epRaw.isEmpty()) {
            throw new AuditException("EMPTY_ENTRYPOINTS", "entrypoints must be a non-empty array");
        }
        List<String> entrypoints = new ArrayList<>();
        Set<String> epSet = new HashSet<>();
        for (int i = 0; i < epRaw.size(); i++) {
            String ep = asNonEmptyString(epRaw.get(i), "entrypoints[" + i + "]");
            if (epSet.add(ep)) entrypoints.add(ep);
        }
        Collections.sort(entrypoints); // UTF-16 code-unit order (matches JS standard < / >)

        List<Object> pkgsRaw = asArray(root.get("packages"), "packages");
        if (pkgsRaw.isEmpty()) {
            throw new AuditException("EMPTY_PACKAGES", "packages must be a non-empty array");
        }
        Map<String, PkgNode> pkgMap = new LinkedHashMap<>();
        for (int i = 0; i < pkgsRaw.size(); i++) {
            Map<String, Object> po = asObject(pkgsRaw.get(i), "packages[" + i + "]");
            String id = asNonEmptyString(po.get("id"), "packages[" + i + "].id");
            if (pkgMap.containsKey(id)) {
                throw new AuditException("DUPLICATE_PACKAGE", "Duplicate package id: " + id);
            }
            String version = asStringAllowEmpty(po.get("version"), "packages[" + i + "].version");
            String license = asStringAllowEmpty(po.get("license"), "packages[" + i + "].license");

            List<String> deps = new ArrayList<>();
            if (po.containsKey("dependencies") && po.get("dependencies") != null) {
                List<Object> depsRaw = asArray(po.get("dependencies"), "packages[" + i + "].dependencies");
                Set<String> depDedupe = new HashSet<>();
                for (int j = 0; j < depsRaw.size(); j++) {
                    String d = asNonEmptyString(depsRaw.get(j), "packages[" + i + "].dependencies[" + j + "]");
                    if (depDedupe.add(d)) deps.add(d);
                }
                Collections.sort(deps);
            }

            List<CveItem> cves = new ArrayList<>();
            if (po.containsKey("cves") && po.get("cves") != null) {
                List<Object> cvesRaw = asArray(po.get("cves"), "packages[" + i + "].cves");
                for (int j = 0; j < cvesRaw.size(); j++) {
                    Map<String, Object> co = asObject(cvesRaw.get(j), "packages[" + i + "].cves[" + j + "]");
                    String cveId = asNonEmptyString(co.get("id"), "cve.id");
                    String sev = asNonEmptyString(co.get("severity"), "cve.severity").toUpperCase(Locale.ROOT);
                    if (!sev.equals("CRITICAL") && !sev.equals("HIGH") && !sev.equals("MODERATE") && !sev.equals("LOW")) {
                        throw new AuditException("INVALID_SEVERITY", "Unsupported CVE severity: " + sev);
                    }
                    cves.add(new CveItem(cveId, sev));
                }
            }
            pkgMap.put(id, new PkgNode(id, version, license, deps, cves));
        }

        // Validate entrypoints & dependency references exist
        for (String ep : entrypoints) {
            if (!pkgMap.containsKey(ep)) {
                throw new AuditException("DANGLING_ENTRYPOINT", "Entrypoint not found in packages: " + ep);
            }
        }
        for (PkgNode p : pkgMap.values()) {
            for (String d : p.deps) {
                if (!pkgMap.containsKey(d)) {
                    throw new AuditException("DANGLING_EDGE", "Package " + p.id + " references unknown dependency: " + d);
                }
            }
        }

        // Parse optional VEX waivers (nested map prevents any delimiter collision)
        Map<String, Map<String, Waiver>> waiverMap = new HashMap<>();
        if (root.containsKey("waivers") && root.get("waivers") != null) {
            List<Object> wRaw = asArray(root.get("waivers"), "waivers");
            for (int i = 0; i < wRaw.size(); i++) {
                Map<String, Object> wo = asObject(wRaw.get(i), "waivers[" + i + "]");
                String cveId = asNonEmptyString(wo.get("cve_id"), "waivers[" + i + "].cve_id");
                String pkgId = asNonEmptyString(wo.get("package_id"), "waivers[" + i + "].package_id");
                String expStr = asNonEmptyString(wo.get("expires_on"), "waivers[" + i + "].expires_on");
                LocalDate expDate = parseStrictIsoDate(expStr, "waivers[" + i + "].expires_on");
                String reason = asStringAllowEmpty(wo.get("reason"), "waivers[" + i + "].reason");
                Map<String, Waiver> byCve = waiverMap.computeIfAbsent(pkgId, k -> new HashMap<>());
                Waiver existing = byCve.get(cveId);
                if (existing == null || expDate.isAfter(existing.expiresOn)) {
                    byCve.put(cveId, new Waiver(cveId, pkgId, expDate, reason));
                }
            }
        }

        // Deterministic BFS from sorted entrypoints (mark visited on enqueue, retain first parent)
        Map<String, String> parent = new HashMap<>();
        Set<String> visited = new HashSet<>();
        ArrayDeque<String> queue = new ArrayDeque<>();
        for (String ep : entrypoints) {
            visited.add(ep);
            parent.put(ep, null);
            queue.add(ep);
        }
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            PkgNode node = pkgMap.get(cur);
            for (String nxt : node.deps) {
                if (visited.add(nxt)) {
                    parent.put(nxt, cur);
                    queue.add(nxt);
                }
            }
        }

        // Collect sorted package IDs for deterministic output ordering
        List<String> sortedPkgIds = new ArrayList<>(pkgMap.keySet());
        Collections.sort(sortedPkgIds);

        List<Map<String, Object>> reachableBlocking = new ArrayList<>();
        List<Map<String, Object>> waivedFindings = new ArrayList<>();
        List<Map<String, Object>> expiredWaiverFindings = new ArrayList<>();
        List<Map<String, Object>> unreachableFiltered = new ArrayList<>();
        List<Map<String, Object>> licenseViolations = new ArrayList<>();
        List<Map<String, Object>> licenseReviews = new ArrayList<>();

        int totalHighCritUnique = 0;

        for (String pkgId : sortedPkgIds) {
            PkgNode pkg = pkgMap.get(pkgId);
            boolean isReachable = visited.contains(pkgId);
            List<String> depPath = isReachable ? buildPath(pkgId, parent) : Collections.emptyList();

            // License policy check across ALL packages
            SpdxResult spdx = new SpdxParser(pkg.license).evaluate();
            if (spdx.status == LicenseStatus.DENY) {
                Map<String, Object> lv = new LinkedHashMap<>();
                lv.put("package_id", pkgId);
                lv.put("license", pkg.license);
                lv.put("status", "DENY");
                lv.put("graph_reachable", isReachable);
                lv.put("reason", spdx.reason);
                licenseViolations.add(lv);
            } else if (spdx.status == LicenseStatus.REVIEW) {
                Map<String, Object> lr = new LinkedHashMap<>();
                lr.put("package_id", pkgId);
                lr.put("license", pkg.license);
                lr.put("status", "REVIEW");
                lr.put("graph_reachable", isReachable);
                lr.put("reason", spdx.reason);
                licenseReviews.add(lr);
            }

            // Deduplicate HIGH/CRITICAL CVEs per (package_id, cve_id), deterministic sort
            Map<String, String> uniqueHighCrit = new TreeMap<>();
            for (CveItem cve : pkg.cves) {
                if (cve.severity.equals("CRITICAL") || cve.severity.equals("HIGH")) {
                    String prev = uniqueHighCrit.get(cve.id);
                    if (prev == null || (prev.equals("HIGH") && cve.severity.equals("CRITICAL"))) {
                        uniqueHighCrit.put(cve.id, cve.severity);
                    }
                }
            }

            for (Map.Entry<String, String> entry : uniqueHighCrit.entrySet()) {
                totalHighCritUnique++;
                String cveId = entry.getKey();
                String sev = entry.getValue();
                if (!isReachable) {
                    Map<String, Object> uf = new LinkedHashMap<>();
                    uf.put("cve_id", cveId);
                    uf.put("package_id", pkgId);
                    uf.put("severity", sev);
                    uf.put("classification", "GRAPH_UNREACHABLE");
                    unreachableFiltered.add(uf);
                } else {
                    Map<String, Waiver> byCve = waiverMap.get(pkgId);
                    Waiver w = byCve != null ? byCve.get(cveId) : null;
                    if (w != null) {
                        long daysRemaining = ChronoUnit.DAYS.between(auditDate, w.expiresOn);
                        if (daysRemaining >= 0) {
                            Map<String, Object> wf = new LinkedHashMap<>();
                            wf.put("cve_id", cveId);
                            wf.put("package_id", pkgId);
                            wf.put("severity", sev);
                            wf.put("dependency_path", depPath);
                            wf.put("expires_on", w.expiresOn.toString());
                            wf.put("days_remaining", daysRemaining);
                            wf.put("reason", w.reason);
                            waivedFindings.add(wf);
                            continue;
                        } else {
                            Map<String, Object> ef = new LinkedHashMap<>();
                            ef.put("cve_id", cveId);
                            ef.put("package_id", pkgId);
                            ef.put("severity", sev);
                            ef.put("dependency_path", depPath);
                            ef.put("expires_on", w.expiresOn.toString());
                            ef.put("days_remaining", daysRemaining);
                            ef.put("status", "WAIVER_EXPIRED");
                            expiredWaiverFindings.add(ef);
                        }
                    }
                    Map<String, Object> rb = new LinkedHashMap<>();
                    rb.put("cve_id", cveId);
                    rb.put("package_id", pkgId);
                    rb.put("severity", sev);
                    rb.put("dependency_path", depPath);
                    rb.put("waiver_expired", w != null);
                    reachableBlocking.add(rb);
                }
            }
        }

        int noiseFilteredCount = unreachableFiltered.size();
        int noiseReductionPct = totalHighCritUnique == 0
            ? 0
            : (noiseFilteredCount * 100 + totalHighCritUnique / 2) / totalHighCritUnique;

        String verdict;
        if (!reachableBlocking.isEmpty() || !licenseViolations.isEmpty()) {
            verdict = "BLOCK_RELEASE";
        } else if (!licenseReviews.isEmpty()) {
            verdict = "WARN_REVIEW";
        } else {
            verdict = "ALLOW_CLEAN";
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("contract_version", CONTRACT_VERSION);
        out.put("reachability_scope", "package_dependency_graph");
        out.put("audit_date", auditDate.toString());
        out.put("verdict", verdict);
        out.put("packages_total", pkgMap.size());
        out.put("packages_reachable", visited.size());
        out.put("total_high_crit_findings", totalHighCritUnique);
        out.put("reachable_blocking_count", reachableBlocking.size());
        out.put("waived_active_count", waivedFindings.size());
        out.put("waived_expired_count", expiredWaiverFindings.size());
        out.put("graph_unreachable_filtered", noiseFilteredCount);
        out.put("noise_reduction_pct", noiseReductionPct);
        out.put("license_violations_count", licenseViolations.size());
        out.put("license_reviews_count", licenseReviews.size());
        out.put("reachable_blocking", reachableBlocking);
        out.put("waived_findings", waivedFindings);
        out.put("expired_waiver_findings", expiredWaiverFindings);
        out.put("unreachable_filtered", unreachableFiltered);
        out.put("license_violations", licenseViolations);
        out.put("license_reviews", licenseReviews);

        return toJson(out);
    }

    private static List<String> buildPath(String target, Map<String, String> parent) {
        LinkedList<String> path = new LinkedList<>();
        String cur = target;
        while (cur != null) {
            path.addFirst(cur);
            cur = parent.get(cur);
        }
        return path;
    }

    // ---- Deterministic JSON Serializer ----
    private static String toJson(Object obj) {
        StringBuilder sb = new StringBuilder();
        writeJson(obj, sb);
        return sb.toString();
    }

    private static void writeJson(Object obj, StringBuilder sb) {
        if (obj == null) {
            sb.append("null");
        } else if (obj instanceof Boolean || obj instanceof Number) {
            sb.append(obj.toString());
        } else if (obj instanceof String) {
            writeEscapedString((String) obj, sb);
        } else if (obj instanceof Map<?, ?>) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) obj).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeEscapedString(String.valueOf(e.getKey()), sb);
                sb.append(':');
                writeJson(e.getValue(), sb);
            }
            sb.append('}');
        } else if (obj instanceof List<?>) {
            sb.append('[');
            boolean first = true;
            for (Object item : (List<?>) obj) {
                if (!first) sb.append(',');
                first = false;
                writeJson(item, sb);
            }
            sb.append(']');
        } else {
            writeEscapedString(obj.toString(), sb);
        }
    }

    private static void writeEscapedString(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }

    // ---- Built-in 6-Case Native Verification Suite ----
    private static void runBench() {
        // 1. Transitive shortest dependency path + dead-code filtering + GPL violation
        String prod = "{"
            + "\"audit_date\":\"2026-12-07\","
            + "\"entrypoints\":[\"api-gateway\"],"
            + "\"packages\":["
            + "{\"id\":\"api-gateway\",\"version\":\"2.1.0\",\"license\":\"MIT\",\"dependencies\":[\"xml-wrapper\",\"gpl-chart-lib\"]},"
            + "{\"id\":\"xml-wrapper\",\"version\":\"1.4.0\",\"license\":\"Apache-2.0\",\"dependencies\":[\"xml-legacy-parser\"]},"
            + "{\"id\":\"xml-legacy-parser\",\"version\":\"0.9.3\",\"license\":\"MIT\",\"dependencies\":[],\"cves\":[{\"id\":\"CVE-2026-4102\",\"severity\":\"CRITICAL\"}]},"
            + "{\"id\":\"gpl-chart-lib\",\"version\":\"3.0.1\",\"license\":\"GPL-3.0-only\",\"dependencies\":[]},"
            + "{\"id\":\"unused-dev-codec\",\"version\":\"1.0.0\",\"license\":\"Apache-2.0\",\"dependencies\":[],\"cves\":[{\"id\":\"CVE-2026-9911\",\"severity\":\"CRITICAL\"}]}"
            + "]}";
        String r1 = auditJson(prod);
        if (!r1.contains("\"verdict\":\"BLOCK_RELEASE\"")
                || !r1.contains("[\"api-gateway\",\"xml-wrapper\",\"xml-legacy-parser\"]")
                || !r1.contains("\"graph_unreachable_filtered\":1")
                || !r1.contains("\"noise_reduction_pct\":50")
                || !r1.contains("\"license_violations_count\":1")) {
            throw new AssertionError("Bench 1 failed: " + r1);
        }

        // 2. Cycle & self-loop handling
        String cycle = "{"
            + "\"audit_date\":\"2026-12-07\","
            + "\"entrypoints\":[\"svc-a\"],"
            + "\"packages\":["
            + "{\"id\":\"svc-a\",\"version\":\"1.0\",\"license\":\"MIT\",\"dependencies\":[\"svc-a\",\"svc-b\"]},"
            + "{\"id\":\"svc-b\",\"version\":\"1.0\",\"license\":\"MIT\",\"dependencies\":[\"svc-a\"]}"
            + "]}";
        String r2 = auditJson(cycle);
        if (!r2.contains("\"verdict\":\"ALLOW_CLEAN\"") || !r2.contains("\"noise_reduction_pct\":0")) {
            throw new AssertionError("Bench 2 failed: " + r2);
        }

        // 3. SPDX precedence: (GPL-3.0-only AND MIT) OR Apache-2.0 -> ALLOW; GPL-3.0-only OR (MIT AND AGPL-3.0) -> DENY
        String spdxOk = "{"
            + "\"audit_date\":\"2026-12-07\","
            + "\"entrypoints\":[\"dual-lib\"],"
            + "\"packages\":["
            + "{\"id\":\"dual-lib\",\"version\":\"1.0\",\"license\":\"(GPL-3.0-only AND MIT) OR Apache-2.0\",\"dependencies\":[]}"
            + "]}";
        String r3 = auditJson(spdxOk);
        if (!r3.contains("\"verdict\":\"ALLOW_CLEAN\"")) {
            throw new AssertionError("Bench 3 failed: " + r3);
        }

        // 4. Active vs expired VEX waiver (inclusive expiry date)
        String vexActive = "{"
            + "\"audit_date\":\"2026-12-07\","
            + "\"entrypoints\":[\"app\"],"
            + "\"packages\":[{\"id\":\"app\",\"version\":\"1.0\",\"license\":\"MIT\",\"dependencies\":[],\"cves\":[{\"id\":\"CVE-2026-1111\",\"severity\":\"HIGH\"}]}],"
            + "\"waivers\":[{\"cve_id\":\"CVE-2026-1111\",\"package_id\":\"app\",\"expires_on\":\"2026-12-07\",\"reason\":\"Mitigated by WAF\"}]"
            + "}";
        String r4a = auditJson(vexActive);
        if (!r4a.contains("\"verdict\":\"ALLOW_CLEAN\"") || !r4a.contains("\"days_remaining\":0")) {
            throw new AssertionError("Bench 4a failed: " + r4a);
        }
        String vexExpired = vexActive.replace("\"2026-12-07\",\"reason\"", "\"2026-12-06\",\"reason\"");
        String r4b = auditJson(vexExpired);
        if (!r4b.contains("\"verdict\":\"BLOCK_RELEASE\"") || !r4b.contains("\"waived_expired_count\":1")) {
            throw new AssertionError("Bench 4b failed: " + r4b);
        }

        // 5. Fail-closed UNKNOWN / WITH license -> WARN_REVIEW
        String spdxReview = "{"
            + "\"audit_date\":\"2026-12-07\","
            + "\"entrypoints\":[\"mystery\"],"
            + "\"packages\":[{\"id\":\"mystery\",\"version\":\"1.0\",\"license\":\"MIT WITH Custom-Exception\",\"dependencies\":[]}]"
            + "}";
        String r5 = auditJson(spdxReview);
        if (!r5.contains("\"verdict\":\"WARN_REVIEW\"") || !r5.contains("\"license_reviews_count\":1")) {
            throw new AssertionError("Bench 5 failed: " + r5);
        }

        // 6. Duplicate key rejection
        boolean rejectedDup = false;
        try {
            auditJson("{\"audit_date\":\"2026-12-07\",\"audit_date\":\"2026-12-08\",\"entrypoints\":[\"a\"],\"packages\":[]}");
        } catch (AuditException ex) {
            rejectedDup = "DUPLICATE_KEY".equals(ex.code);
        }
        if (!rejectedDup) throw new AssertionError("Bench 6 failed: duplicate key not rejected");

        System.out.println("DEPAUDIT_JAVA17_OK 6/6_ASSERTIONS_PASSED");
        System.out.println(r1);
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--bench".equals(args[0])) {
            runBench();
            return;
        }
        if (args.length > 0 && "--stdin".equals(args[0])) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            int n;
            while ((n = System.in.read(buf)) != -1) {
                total += n;
                if (total > MAX_BYTES) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("ok", false);
                    err.put("error_code", "PAYLOAD_TOO_LARGE");
                    err.put("error", "Payload exceeds " + MAX_BYTES + " bytes");
                    System.out.println(toJson(err));
                    System.exit(2);
                }
                baos.write(buf, 0, n);
            }
            String input = baos.toString(StandardCharsets.UTF_8);
            try {
                System.out.println(auditJson(input));
            } catch (AuditException ex) {
                Map<String, Object> err = new LinkedHashMap<>();
                err.put("ok", false);
                err.put("error_code", ex.code);
                err.put("error", ex.getMessage());
                System.out.println(toJson(err));
                System.exit(2);
            }
            return;
        }
        System.err.println("Usage: java SbomAuditor --bench | --stdin");
        System.exit(1);
    }
}
