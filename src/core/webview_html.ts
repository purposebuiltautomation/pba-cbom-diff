import { randomBytes } from "node:crypto";
import type {
  CbomDiffCategory,
  CbomDiffEntry,
  CbomDiffReceipt,
  CbomDiffReport
} from "./types";

export interface DashboardRenderOptions {
  readonly title?: string;
  readonly nonce?: string;
  readonly receipt?: CbomDiffReceipt;
}

const HTML_ESCAPE_MAP: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
  "`": "&#96;"
};

const VALID_NONCE_RE = /^[A-Za-z0-9+/_-]{16,128}={0,2}$/;

/**
 * Strictly escape untrusted text before placing into HTML text or attribute contexts.
 */
export function escapeHtml(input: string): string {
  return String(input).replace(/[&<>"'`]/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

function escapeNum(value: number): string {
  const coerced = Number(value);
  return escapeHtml(Number.isFinite(coerced) ? String(coerced) : "0");
}

function generateNonce(): string {
  return randomBytes(16).toString("base64");
}

function validateNonce(nonce: string): string {
  if (typeof nonce !== "string" || !VALID_NONCE_RE.test(nonce)) {
    throw new TypeError(
      "Invalid CSP nonce: must match /^[A-Za-z0-9+/_-]{16,128}={0,2}$/."
    );
  }
  return nonce;
}

function categoryBadgeMeta(category: CbomDiffCategory): {
  readonly label: string;
  readonly cssClass: string;
} {
  switch (category) {
    case "regressed":
      return { label: "REGRESSED", cssClass: "badge-fail" };
    case "addedVulnerable":
      return { label: "ADDED VULN", cssClass: "badge-fail" };
    case "unchangedVulnerable":
      return { label: "PERSISTING", cssClass: "badge-warn" };
    case "remediated":
      return { label: "REMEDIATED", cssClass: "badge-pass" };
    case "addedQuantumSafe":
      return { label: "ADDED SAFE", cssClass: "badge-pass" };
    case "unchangedSafe":
      return { label: "SAFE", cssClass: "badge-neutral" };
  }
}

function gradeBadgeClass(grade: CbomDiffReport["summary"]["grade"]): string {
  if (grade === "pass") {
    return "badge-pass";
  }
  if (grade === "warn") {
    return "badge-warn";
  }
  return "badge-fail";
}

function formatVelocity(delta: number): string {
  const n = Number(delta);
  if (!Number.isFinite(n)) {
    return "0";
  }
  if (n > 0) {
    return `+${n}`;
  }
  return String(n);
}

function formatRiskDelta(delta: number): string {
  const n = Number(delta);
  if (!Number.isFinite(n)) {
    return "0";
  }
  if (n > 0) {
    return `+${n}`;
  }
  return String(n);
}

function renderEntryRow(entry: CbomDiffEntry): string {
  const badge = categoryBadgeMeta(entry.category);
  const active = entry.current ?? entry.baseline;
  const qsl = active ? `QSL ${active.nistQuantumSecurityLevel}` : "QSL 0";
  const cnsa = active ? active.cnsa20Status : "prohibited";
  const guidance = active ? active.remediation : entry.summary;
  const ruleId = active ? active.ruleId : "CBOM-DIFF";

  return [
    `<tr class="diff-row" data-category="${escapeHtml(entry.category)}">`,
    `<td data-label="Status"><span class="badge ${badge.cssClass}">${escapeHtml(badge.label)}</span></td>`,
    `<td data-label="Asset"><div class="cell-stack"><strong>${escapeHtml(entry.name)}</strong><span class="sub-line"><span class="chip">${escapeHtml(entry.assetType)}</span> <span class="chip">${escapeHtml(qsl)}</span> <span class="chip">${escapeHtml(ruleId)}</span></span></div></td>`,
    `<td data-label="Location"><code class="mono">${escapeHtml(entry.location)}</code></td>`,
    `<td data-label="CNSA 2.0"><span class="badge-cnsa">${escapeHtml(cnsa)}</span></td>`,
    `<td data-label="Risk Delta"><span class="mono-num ${entry.riskDelta > 0 ? "txt-fail" : entry.riskDelta < 0 ? "txt-pass" : "txt-muted"}">${escapeHtml(formatRiskDelta(entry.riskDelta))}</span></td>`,
    `<td data-label="Guidance"><div class="cell-stack"><span>${escapeHtml(entry.summary)}</span><span class="muted-note">${escapeHtml(guidance)}</span></div></td>`,
    `</tr>`
  ].join("");
}

/**
 * Render a Strict-CSP, Zero-Overflow Mobile-First Responsive HTML Dashboard
 * for a CycloneDX 1.6 CBOM diff report.
 */
export function renderCbomDiffDashboardHtml(
  report: CbomDiffReport,
  options: DashboardRenderOptions = {}
): string {
  const nonce = options.nonce !== undefined ? validateNonce(options.nonce) : generateNonce();
  const safeNonce = escapeHtml(nonce);
  const title = options.title ?? "PBA CBOM-Diff & PQC Risk Scorer";
  const s = report.summary;
  const receipt = options.receipt;

  const filterButtons: ReadonlyArray<{ id: string; label: string; count: number }> = [
    { id: "all", label: "All Assets", count: report.entries.length },
    { id: "regressed", label: "Regressed", count: s.regressedCount },
    { id: "addedVulnerable", label: "Added Vuln", count: s.addedVulnerableCount },
    { id: "unchangedVulnerable", label: "Persisting", count: s.unchangedVulnerableCount },
    { id: "remediated", label: "Remediated", count: s.remediatedCount },
    { id: "addedQuantumSafe", label: "Added Safe", count: s.addedQuantumSafeCount },
    { id: "unchangedSafe", label: "Unchanged Safe", count: s.unchangedSafeCount }
  ];

  const rowsHtml =
    report.entries.length > 0
      ? report.entries.map((entry) => renderEntryRow(entry)).join("\n")
      : `<tr><td colspan="6" data-label="Result">No cryptographic assets recorded in either CBOM.</td></tr>`;

  const receiptSection = receipt
    ? `
      <section class="panel" aria-labelledby="receipt-heading">
        <h2 id="receipt-heading">Verifiable SHA-256 Diff Receipt</h2>
        <dl class="kv">
          <dt>Schema</dt>
          <dd><span class="chip">${escapeHtml(receipt.schemaVersion)}</span></dd>
          <dt>Receipt SHA-256</dt>
          <dd><code class="mono">${escapeHtml(receipt.receiptSha256)}</code></dd>
          <dt>Diff SHA-256</dt>
          <dd><code class="mono">${escapeHtml(receipt.diffSha256)}</code></dd>
          <dt>Baseline SHA-256</dt>
          <dd><code class="mono">${escapeHtml(receipt.baselineSha256)}</code></dd>
          <dt>Current SHA-256</dt>
          <dd><code class="mono">${escapeHtml(receipt.currentSha256)}</code></dd>
        </dl>
      </section>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${safeNonce}'; script-src 'nonce-${safeNonce}'; base-uri 'none'; form-action 'none';">
  <title>${escapeHtml(title)}</title>
  <style nonce="${safeNonce}">
    *, *::before, *::after {
      box-sizing: border-box;
    }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: clip;
      background: #0b1120;
      color: #e2e8f0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, sans-serif;
      font-size: 14px;
      line-height: 1.5;
    }
    .page {
      width: 100%;
      max-width: 1200px;
      margin: 0 auto;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 16px;
      min-width: 0;
    }
    .panel, .kpi-card, .hero, .cell-stack, .filter-bar, .kv, .kv dt, .kv dd {
      min-width: 0;
      max-width: 100%;
      overflow-wrap: break-word;
    }
    .hero {
      background: #111b31;
      border: 1px solid #243554;
      border-radius: 12px;
      padding: 18px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
    }
    .hero-copy {
      min-width: 0;
      flex: 1 1 240px;
    }
    .eyebrow {
      font-size: 11px;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: #38bdf8;
      font-weight: 700;
      margin: 0 0 4px 0;
    }
    h1 {
      margin: 0 0 6px 0;
      font-size: 20px;
      line-height: 1.25;
      color: #f8fafc;
    }
    h2 {
      margin: 0 0 12px 0;
      font-size: 15px;
      line-height: 1.3;
      color: #f1f5f9;
    }
    .hero-sub {
      margin: 0;
      color: #94a3b8;
      font-size: 13px;
    }
    .hero-badges {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      min-width: 0;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 150px), 1fr));
      gap: 12px;
      width: 100%;
      min-width: 0;
    }
    .kpi-card {
      background: #111b31;
      border: 1px solid #243554;
      border-radius: 10px;
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .kpi-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #94a3b8;
    }
    .kpi-value {
      font-size: 24px;
      font-weight: 700;
      color: #f8fafc;
      line-height: 1.2;
    }
    .kpi-sub {
      font-size: 12px;
      color: #94a3b8;
    }
    .panel {
      background: #111b31;
      border: 1px solid #243554;
      border-radius: 12px;
      padding: 16px;
    }
    .kv {
      display: grid;
      grid-template-columns: minmax(120px, 180px) minmax(0, 1fr);
      gap: 8px 14px;
      margin: 0;
    }
    .kv dt {
      color: #94a3b8;
      font-weight: 600;
      font-size: 12px;
    }
    .kv dd {
      margin: 0;
      color: #e2e8f0;
      font-size: 13px;
    }
    .mono, code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      overflow-wrap: anywhere;
      word-break: break-word;
      color: #cbd5e1;
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 4px;
      padding: 2px 5px;
      display: inline-block;
      max-width: 100%;
    }
    .mono-num {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-weight: 700;
      white-space: nowrap;
    }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.03em;
      white-space: nowrap;
      line-height: 1.3;
    }
    .badge-pass {
      background: #064e3b;
      color: #6ee7b7;
      border: 1px solid #047857;
    }
    .badge-warn {
      background: #78350f;
      color: #fcd34d;
      border: 1px solid #b45309;
    }
    .badge-fail {
      background: #7f1d1d;
      color: #fca5a5;
      border: 1px solid #b91c1c;
    }
    .badge-neutral {
      background: #1e293b;
      color: #cbd5e1;
      border: 1px solid #334155;
    }
    .badge-outline {
      background: transparent;
      color: #93c5fd;
      border: 1px solid #3b82f6;
    }
    .badge-cnsa {
      display: inline-block;
      padding: 3px 7px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 700;
      line-height: 1.3;
      color: #93c5fd;
      border: 1px solid #3b82f6;
      max-width: 100%;
      overflow-wrap: break-word;
      white-space: normal;
    }
    .chip {
      display: inline-block;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
      background: #1e293b;
      color: #cbd5e1;
      border: 1px solid #334155;
      white-space: nowrap;
    }
    .txt-pass { color: #34d399; }
    .txt-warn { color: #fbbf24; }
    .txt-fail { color: #f87171; }
    .txt-muted { color: #94a3b8; }
    .filter-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
    }
    .filter-btn {
      appearance: none;
      border: 1px solid #334155;
      background: #0f172a;
      color: #cbd5e1;
      border-radius: 8px;
      padding: 6px 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      max-width: 100%;
    }
    .filter-btn.active {
      background: #1d4ed8;
      border-color: #3b82f6;
      color: #ffffff;
    }
    .table-wrap {
      width: 100%;
      max-width: 100%;
      overflow-x: auto;
      -webkit-overflow-scrolling: touch;
    }
    table.responsive-table {
      width: 100%;
      border-collapse: collapse;
      table-layout: fixed;
    }
    table.responsive-table th,
    table.responsive-table td {
      text-align: left;
      vertical-align: top;
      padding: 10px 8px;
      border-bottom: 1px solid #1e293b;
      min-width: 0;
      overflow-wrap: break-word;
    }
    table.responsive-table th {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #94a3b8;
      background: #0f172a;
    }
    table.responsive-table th:nth-child(1) { width: 108px; }
    table.responsive-table th:nth-child(2) { width: 20%; }
    table.responsive-table th:nth-child(3) { width: 19%; }
    table.responsive-table th:nth-child(4) { width: 132px; }
    table.responsive-table th:nth-child(5) { width: 66px; }
    table.responsive-table th:nth-child(6) { width: auto; }
    .cell-stack {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .sub-line {
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
    }
    .muted-note {
      font-size: 12px;
      color: #94a3b8;
    }
    .diff-row.is-hidden {
      display: none;
    }
    .footer-note {
      font-size: 12px;
      color: #64748b;
      text-align: center;
      padding-bottom: 8px;
    }
    @media (max-width: 760px) {
      .page {
        padding: 12px;
      }
      .kv {
        grid-template-columns: 1fr;
        gap: 4px;
      }
      .kv dt {
        margin-top: 6px;
      }
      table.responsive-table,
      table.responsive-table thead,
      table.responsive-table tbody,
      table.responsive-table tr,
      table.responsive-table td {
        display: block;
        width: 100%;
      }
      table.responsive-table thead {
        display: none;
      }
      table.responsive-table tr {
        background: #0f172a;
        border: 1px solid #243554;
        border-radius: 10px;
        margin-bottom: 10px;
        padding: 10px;
      }
      table.responsive-table td {
        border-bottom: 1px solid #1e293b;
        padding: 6px 0;
        display: flex;
        flex-direction: column;
        gap: 4px;
      }
      table.responsive-table td:last-child {
        border-bottom: none;
      }
      table.responsive-table td::before {
        content: attr(data-label);
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: #94a3b8;
      }
    }
  </style>
</head>
<body>
  <main class="page">
    <header class="hero">
      <div class="hero-copy">
        <p class="eyebrow">Purpose Built Automation | CycloneDX 1.6 CBOM Diff</p>
        <h1>${escapeHtml(title)}</h1>
        <p class="hero-sub">Target: ${escapeHtml(report.currentMeta.targetName)} | Baseline (${escapeNum(s.baselineTotal)} assets) vs Current (${escapeNum(s.currentTotal)} assets)</p>
      </div>
      <div class="hero-badges">
        <span class="badge ${gradeBadgeClass(s.grade)}">GRADE: ${escapeHtml(s.grade.toUpperCase())}</span>
        <span class="badge badge-outline">POSTURE ${escapeNum(s.postureScore)}/100</span>
        <span class="badge badge-neutral">VELOCITY ${escapeHtml(formatVelocity(s.migrationVelocityDelta))}</span>
      </div>
    </header>

    <section class="kpi-grid" aria-label="PQC Risk Summary">
      <article class="kpi-card">
        <span class="kpi-label">PQC Risk Score</span>
        <span class="kpi-value ${s.pqcRiskScore >= 50 ? "txt-fail" : s.pqcRiskScore >= 25 ? "txt-warn" : "txt-pass"}">${escapeNum(s.pqcRiskScore)}/100</span>
        <span class="kpi-sub">Baseline: ${escapeNum(s.baselineRiskScore)}/100</span>
      </article>
      <article class="kpi-card">
        <span class="kpi-label">Posture Score</span>
        <span class="kpi-value ${s.postureScore >= 75 ? "txt-pass" : s.postureScore >= 50 ? "txt-warn" : "txt-fail"}">${escapeNum(s.postureScore)}/100</span>
        <span class="kpi-sub">Delta: ${escapeHtml(formatVelocity(s.migrationVelocityDelta))} pts</span>
      </article>
      <article class="kpi-card">
        <span class="kpi-label">Regressed</span>
        <span class="kpi-value ${s.regressedCount > 0 ? "txt-fail" : "txt-pass"}">${escapeNum(s.regressedCount)}</span>
        <span class="kpi-sub">Downgrades detected</span>
      </article>
      <article class="kpi-card">
        <span class="kpi-label">Added Vulnerable</span>
        <span class="kpi-value ${s.addedVulnerableCount > 0 ? "txt-fail" : "txt-pass"}">${escapeNum(s.addedVulnerableCount)}</span>
        <span class="kpi-sub">New risk findings</span>
      </article>
      <article class="kpi-card">
        <span class="kpi-label">Remediated</span>
        <span class="kpi-value txt-pass">${escapeNum(s.remediatedCount)}</span>
        <span class="kpi-sub">Fixed or removed</span>
      </article>
      <article class="kpi-card">
        <span class="kpi-label">Added Quantum-Safe</span>
        <span class="kpi-value txt-pass">${escapeNum(s.addedQuantumSafeCount)}</span>
        <span class="kpi-sub">FIPS 203/204/205 ready</span>
      </article>
    </section>

    <section class="panel" aria-labelledby="meta-heading">
      <h2 id="meta-heading">CycloneDX 1.6 Comparison Metadata</h2>
      <dl class="kv">
        <dt>Baseline Document</dt>
        <dd><code class="mono">${escapeHtml(report.baselineMeta.targetName)} (${escapeHtml(report.baselineMeta.toolName)} ${escapeHtml(report.baselineMeta.toolVersion)}) | ${escapeHtml(report.baselineMeta.serialNumber)}</code></dd>
        <dt>Current Document</dt>
        <dd><code class="mono">${escapeHtml(report.currentMeta.targetName)} (${escapeHtml(report.currentMeta.toolName)} ${escapeHtml(report.currentMeta.toolVersion)}) | ${escapeHtml(report.currentMeta.serialNumber)}</code></dd>
        <dt>Unchanged Breakdown</dt>
        <dd>${escapeNum(s.unchangedVulnerableCount)} persisting vulnerable | ${escapeNum(s.unchangedSafeCount)} persisting quantum-safe</dd>
      </dl>
    </section>

    <section class="panel" aria-labelledby="diff-heading">
      <h2 id="diff-heading">Cryptographic Asset Diff (${escapeNum(report.entries.length)} Total)</h2>
      <div class="filter-bar" role="tablist" aria-label="Filter cryptographic diff entries">
        ${filterButtons
          .map(
            (btn, idx) =>
              `<button type="button" class="filter-btn${idx === 0 ? " active" : ""}" data-filter="${escapeHtml(btn.id)}">${escapeHtml(btn.label)} (${escapeNum(btn.count)})</button>`
          )
          .join("\n        ")}
      </div>
      <div class="table-wrap">
        <table class="responsive-table">
          <thead>
            <tr>
              <th scope="col">Status</th>
              <th scope="col">Asset</th>
              <th scope="col">Location</th>
              <th scope="col">CNSA 2.0</th>
              <th scope="col">Risk Delta</th>
              <th scope="col">Guidance</th>
            </tr>
          </thead>
          <tbody id="diff-tbody">
            ${rowsHtml}
          </tbody>
        </table>
      </div>
    </section>

    ${receiptSection}

    <footer class="footer-note">
      Generated offline by PBA CBOM-Diff &amp; PQC Risk Scorer (CycloneDX 1.6 | NIST FIPS 203/204/205 | CNSA 2.0)
    </footer>
  </main>

  <script nonce="${safeNonce}">
    (function () {
      const buttons = document.querySelectorAll(".filter-btn");
      const rows = document.querySelectorAll(".diff-row");
      buttons.forEach(function (btn) {
        btn.addEventListener("click", function () {
          const selected = btn.getAttribute("data-filter") || "all";
          buttons.forEach(function (other) {
            other.classList.toggle("active", other === btn);
          });
          rows.forEach(function (row) {
            const cat = row.getAttribute("data-category") || "";
            const show = selected === "all" || cat === selected;
            row.classList.toggle("is-hidden", !show);
          });
        });
      });
    })();
  </script>
</body>
</html>
`;
}
