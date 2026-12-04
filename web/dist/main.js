const S1 = ["BLOCK_RELEASE", "1 Critical", "1 Filtered", [["xml-legacy-parser (MIT) \u00b7 CRITICAL CVE \u00b7 Reachable=TRUE", "BLOCKED", "bad"], ["gpl-chart-lib (GPL-3.0) \u00b7 Copyleft License Conflict", "POLICY VIOLATION", "bad"], ["unused-dev-codec (Apache-2.0) \u00b7 CRITICAL \u00b7 Reachable=FALSE", "NOISE FILTERED", "ok"], ["express-core (MIT) \u00b7 Clean", "PASS", "ok"]]];
const S2 = ["ALLOW_CLEAN", "0 Critical", "1 Filtered", [["xml-legacy-parser upgraded -> v4.2.1 (Patched)", "PASS", "ok"], ["gpl-chart-lib replaced -> chart-mit (MIT)", "PASS", "ok"], ["unused-dev-codec (Reachable=FALSE)", "NOISE FILTERED", "ok"]]];
function render(st) {
  document.getElementById('k1').textContent = st[0];
  document.getElementById('k2').textContent = st[1];
  document.getElementById('k3').textContent = st[2];
  document.getElementById('rows').innerHTML = st[3].map(r => `<div class="row ${r[2]}"><span>${r[0]}</span><span class="pill">${r[1]}</span></div>`).join('');
}
document.getElementById('b-block').addEventListener('click', (e) => {
  document.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
  e.currentTarget.classList.add('active');
  render(S1);
});
document.getElementById('b-clean').addEventListener('click', (e) => {
  document.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
  e.currentTarget.classList.add('active');
  render(S2);
});
render(S1);
