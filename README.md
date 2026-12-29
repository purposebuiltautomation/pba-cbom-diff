# PBA CBOM-Diff & PQC Risk Scorer (`v0.1.0`)

**CycloneDX 1.6 CBOM diffing, Post-Quantum Cryptography (NIST FIPS 203/204/205 & CNSA 2.0) risk scoring, inline VS Code diagnostics with one-click quick-fixes, SARIF 2.1.0 export, and verifiable SHA-256 diff receipts.**

Built with a hexagonal TypeScript architecture: the pure domain kernel (`src/core/`) has **zero runtime npm dependencies** and **zero `vscode` imports**, so the exact same engine powers both the VS Code extension and the standalone Node.js CI CLI.

## Capabilities

1. **CycloneDX 1.6 CBOM Diff & PQC Risk Scoring (`src/core/cbom_diff.ts`):**
   - 100% compatible with `pba-cryptoscan` CycloneDX 1.6 CBOM outputs (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `cryptoProperties`, `nistQuantumSecurityLevel`, `certificateProperties`, `protocolProperties`, `pba:*` properties).
   - Fail-closed parser enforcing 5 MiB size caps, 10,000 component caps, nesting depth limits, and prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`).
   - Classifies every cryptographic asset delta into `addedVulnerable`, `remediated`, `regressed`, `addedQuantumSafe`, `unchangedVulnerable`, and `unchangedSafe`.
   - Computes deterministic `PqcRiskScore` (0-100), `PostureScore` (0-100), `MigrationVelocityDelta`, and `Grade` (`pass` / `warn` / `fail`).

2. **Inline VS Code Diagnostics & Quick-Fixes (`src/core/rules.ts`, `src/core/scanner.ts`, `src/vscode/adapter.ts`):**
   - 14 linear-time, ReDoS-safe static rules covering `RSA-1024`, `RSA-2048/3072/4096`, `ECDSA/ECDH`, `DSA`, `DH-1024/2048`, `MD5`, `SHA-1`, `3DES/DES`, `RC4`, `AES-ECB`, `TLS 1.0/1.1`, `RSA PKCS1v15`, hardcoded PEM private key headers (strictly redacted, never echoed), and `AES-128`.
   - One-click VS Code QuickFixes for deterministic upgrades (`MD5 -> SHA-256`, `SHA-1 -> SHA-256`, `AES-ECB -> AES-256-GCM`, `TLS 1.0/1.1 -> TLS 1.3`, `AES-128 -> AES-256-GCM`) plus structured FIPS 203/204/205 migration TODO annotations.
   - Live status bar indicator, debounced document listener, and bounded file scanning (512 KiB / 15,000 lines / binary guard).

3. **Strict-CSP Zero-Overflow Responsive Dashboard (`src/core/webview_html.ts`):**
   - Strict Content-Security-Policy (`default-src 'none'; style-src 'nonce-...'; script-src 'nonce-...'`), zero inline event handlers, zero untrusted `innerHTML`, and full HTML entity escaping.
   - Mobile-first zero-overflow layout verified across `375x812`, `390x844`, `768x1024`, and `1280x800` viewports.

4. **SARIF 2.1.0 & Verifiable SHA-256 Receipts (`src/core/receipt.ts`):**
   - Canonical sorted-key ASCII JSON serialization for deterministic SHA-256 `CbomDiffReceipt.v1` generation and constant-time tamper verification.
   - SARIF 2.1.0 export ready for code-scanning pipelines and audit archives.

## VS Code Commands

- `PBA CBOM-Diff: Scan Workspace for PQC & Weak Crypto` (`pbaCbomDiff.scanWorkspace`)
- `PBA CBOM-Diff: Diff Baseline vs Current CycloneDX 1.6 CBOM` (`pbaCbomDiff.diffCbomFiles`)
- `PBA CBOM-Diff: Export CBOM Diff SARIF 2.1.0 + Receipt` (`pbaCbomDiff.exportDiffSarif`)
- `PBA CBOM-Diff: Run pba-cryptoscan CLI` (`pbaCbomDiff.runCryptoscanCli`)
- `PBA CBOM-Diff: Open Sample CBOM-Diff Dashboard` (`pbaCbomDiff.showSampleDashboard`)

## Standalone CLI Usage

```bash
npm run build

# Diff two CycloneDX 1.6 CBOM files and emit HTML dashboard, SARIF 2.1.0, and SHA-256 receipt
node dist/cli.js diff examples/baseline.cbom.json examples/current.cbom.json \
  --html /tmp/cbom_diff_preview.html \
  --sarif /tmp/cbom_diff.sarif.json \
  --receipt /tmp/cbom_diff.receipt.json

# Verify a receipt against a diff report
node dist/cli.js verify-receipt /tmp/cbom_diff.receipt.json

# Scan a file or directory and emit a CycloneDX 1.6 CBOM or SARIF 2.1.0 report
node dist/cli.js scan examples/vulnerable_sample.ts --cbom /tmp/sample.cbom.json --sarif /tmp/sample.sarif.json
```

## Build, Test, and Package `.vsix`

```bash
npm install
npm test
npm run package:vsix
```

The deterministic `.vsix` artifact is written to `dist/pba-cbom-diff-0.1.0.vsix` and can be installed locally via:

```bash
code --install-extension dist/pba-cbom-diff-0.1.0.vsix
```

## Enterprise PQC Readiness & Support

Need assistance integrating CycloneDX 1.6 CBOM gates, hybrid PQC key exchange, or CNSA 2.0 migration governance across your engineering estate? Purpose Built Automation offers custom-scoped PQC readiness assessments and automation engineering following formal discovery and requirements gathering. Visit [purposebuiltautomation.com](https://purposebuiltautomation.com).

## License

Apache License 2.0. See [LICENSE](LICENSE).
