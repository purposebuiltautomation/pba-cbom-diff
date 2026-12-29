import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  applyQuickFixToLine,
  canonicalJsonStringify,
  CbomValidationError,
  diffCboms,
  escapeHtml,
  findingsToCbom,
  generateCbomDiffReceipt,
  MAX_CBOM_COMPONENTS,
  MAX_SCAN_BYTES,
  parseCbomJson,
  PQC_RULES,
  REDACTED_PRIVATE_KEY_MARKER,
  renderCbomDiffDashboardHtml,
  SAMPLE_BASELINE_CBOM,
  SAMPLE_CURRENT_CBOM,
  scanSourceText,
  toSarif210,
  verifyCbomDiffReceipt
} from "../src/core";

describe("CycloneDX 1.6 CBOM Parser (fail-closed)", () => {
  it("parses valid pba-cryptoscan CycloneDX 1.6 CBOM documents", () => {
    const raw = JSON.stringify(SAMPLE_BASELINE_CBOM);
    const parsed = parseCbomJson(raw);
    assert.equal(parsed.bomFormat, "CycloneDX");
    assert.equal(parsed.specVersion, "1.6");
    assert.equal(parsed.components.length, 6);
    assert.equal(parsed.metadata?.component?.name, "acme-payments-gateway");
  });

  it("rejects wrong bomFormat and unsupported specVersion", () => {
    assert.throws(
      () => parseCbomJson(JSON.stringify({ bomFormat: "SPDX", specVersion: "1.6", components: [] })),
      CbomValidationError
    );
    assert.throws(
      () => parseCbomJson(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", components: [] })),
      CbomValidationError
    );
  });

  it("rejects prototype pollution payloads fail-closed", () => {
    const polluted =
      '{"bomFormat":"CycloneDX","specVersion":"1.6","__proto__":{"polluted":true},"components":[]}';
    assert.throws(() => parseCbomJson(polluted), /prototype-pollution/i);

    const nestedPolluted =
      '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","bom-ref":"a","name":"MD5","constructor":{"prototype":{"x":1}},"cryptoProperties":{"assetType":"algorithm"}}]}';
    assert.throws(() => parseCbomJson(nestedPolluted), /prototype-pollution/i);
  });

  it("rejects oversized CBOM input and excessive component counts", () => {
    const oversized = " ".repeat(5 * 1024 * 1024 + 10);
    assert.throws(() => parseCbomJson(oversized), /byte limit/i);

    const tooManyComponents = Array.from({ length: MAX_CBOM_COMPONENTS + 1 }, (_, i) => ({
      type: "cryptographic-asset",
      "bom-ref": `c-${i}`,
      name: "SHA-384",
      cryptoProperties: { assetType: "algorithm", algorithmProperties: { nistQuantumSecurityLevel: 3 } }
    }));
    assert.throws(
      () =>
        parseCbomJson(
          JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: tooManyComponents })
        ),
      /component limit/i
    );
  });

  it("rejects invalid nistQuantumSecurityLevel and malformed components", () => {
    assert.throws(
      () =>
        parseCbomJson(
          JSON.stringify({
            bomFormat: "CycloneDX",
            specVersion: "1.6",
            components: [
              {
                type: "cryptographic-asset",
                "bom-ref": "x",
                name: "ML-KEM-768",
                cryptoProperties: {
                  assetType: "algorithm",
                  algorithmProperties: { nistQuantumSecurityLevel: 9 }
                }
              }
            ]
          })
        ),
      /nistQuantumSecurityLevel/i
    );
  });
});

describe("CBOM Diff Engine & PQC Risk Scorer", () => {
  it("classifies remediated, regressed, addedVulnerable, addedQuantumSafe, and unchanged assets accurately", () => {
    const report = diffCboms(SAMPLE_BASELINE_CBOM, SAMPLE_CURRENT_CBOM);

    assert.equal(report.summary.remediatedCount, 3); // RSA-2048->ML-DSA-65, TLS-1.0->TLS-1.3, MD5 removed
    assert.equal(report.summary.regressedCount, 1); // AES-256-GCM -> AES-128-GCM
    assert.equal(report.summary.addedVulnerableCount, 1); // SHA-1 added
    assert.equal(report.summary.addedQuantumSafeCount, 1); // X25519MLKEM768 added
    assert.equal(report.summary.unchangedVulnerableCount, 1); // ECDSA-P256
    assert.equal(report.summary.unchangedSafeCount, 1); // SHA-384

    assert.equal(report.summary.grade, "fail");
    assert.ok(report.summary.pqcRiskScore >= 0 && report.summary.pqcRiskScore <= 100);
    assert.equal(report.summary.postureScore, 100 - report.summary.pqcRiskScore);
    assert.ok(report.summary.migrationVelocityDelta > 0);
  });

  it("assigns pass grade and 100 posture score when all current assets are quantum-safe", () => {
    const safeDoc = parseCbomJson(
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [
          {
            type: "cryptographic-asset",
            "bom-ref": "k1",
            name: "ML-KEM-1024",
            cryptoProperties: {
              assetType: "algorithm",
              algorithmProperties: { primitive: "kem", nistQuantumSecurityLevel: 5 }
            }
          },
          {
            type: "cryptographic-asset",
            "bom-ref": "s1",
            name: "ML-DSA-87",
            cryptoProperties: {
              assetType: "algorithm",
              algorithmProperties: { primitive: "signature", nistQuantumSecurityLevel: 5 }
            }
          }
        ]
      })
    );
    const report = diffCboms(SAMPLE_BASELINE_CBOM, safeDoc);
    assert.equal(report.summary.grade, "pass");
    assert.equal(report.summary.pqcRiskScore, 0);
    assert.equal(report.summary.postureScore, 100);
    assert.equal(report.summary.addedVulnerableCount, 0);
    assert.equal(report.summary.regressedCount, 0);
  });

  it("produces deterministic output regardless of input component ordering", () => {
    const reversedCurrent = {
      ...SAMPLE_CURRENT_CBOM,
      components: [...SAMPLE_CURRENT_CBOM.components].reverse()
    };
    const r1 = diffCboms(SAMPLE_BASELINE_CBOM, SAMPLE_CURRENT_CBOM);
    const r2 = diffCboms(SAMPLE_BASELINE_CBOM, reversedCurrent);
    assert.equal(canonicalJsonStringify(r1), canonicalJsonStringify(r2));
  });
});

describe("PQC Static Source Scanner & Quick-Fixes", () => {
  it("exposes at least 12 deterministic PQC rules", () => {
    assert.ok(PQC_RULES.length >= 12);
  });

  it("detects weak and quantum-vulnerable crypto across Go, Python, TS, and Nginx configs", () => {
    const polyglotSnippet = [
      'const h1 = crypto.createHash("md5");',
      'const h2 = crypto.createHash("sha1");',
      "key, _ := rsa.GenerateKey(rand.Reader, 1024)",
      "key2, _ := rsa.GenerateKey(rand.Reader, 2048)",
      "curve := elliptic.P256()",
      'import "crypto/dsa"',
      "const dh = crypto.createDiffieHellman(2048);",
      'const c = crypto.createCipheriv("rc4", k, iv);',
      'const d = "des-ede3";',
      'const e = "aes-256-ecb";',
      "ssl_protocols TLSv1.1;",
      "rsa.EncryptPKCS1v15(rand.Reader, pub, msg)",
      'const sym = "aes-128-gcm";'
    ].join("\n");

    const res = scanSourceText("polyglot/sample.go", polyglotSnippet);
    assert.equal(res.skipped, false);
    const ids = new Set(res.findings.map((f) => f.ruleId));

    for (const expected of [
      "PBA-PQC-001",
      "PBA-PQC-002",
      "PBA-PQC-003",
      "PBA-PQC-004",
      "PBA-PQC-005",
      "PBA-PQC-006",
      "PBA-PQC-007",
      "PBA-PQC-008",
      "PBA-PQC-009",
      "PBA-PQC-010",
      "PBA-PQC-011",
      "PBA-PQC-012",
      "PBA-PQC-014"
    ]) {
      assert.ok(ids.has(expected), `Expected rule ${expected} to trigger`);
    }
  });

  it("never echoes private key bodies and redacts PEM findings", () => {
    const secretSentinel = "SUPER_SECRET_SYNTHETIC_KEY_BODY_99999";
    const pemSample = [
      "-----BEGIN RSA PRIVATE KEY-----",
      secretSentinel,
      "-----END RSA PRIVATE KEY-----"
    ].join("\n");

    const res = scanSourceText("secrets/test.pem", pemSample);
    assert.equal(res.findings.length, 1);
    const finding = res.findings[0];
    assert.ok(finding);
    assert.equal(finding.ruleId, "PBA-PQC-013");
    assert.equal(finding.redacted, true);
    assert.equal(finding.excerpt, REDACTED_PRIVATE_KEY_MARKER);

    const serialized = JSON.stringify(res);
    assert.equal(serialized.includes(secretSentinel), false);

    const cbom = findingsToCbom("test-target", res.findings);
    assert.equal(JSON.stringify(cbom).includes(secretSentinel), false);
    assert.equal(cbom.bomFormat, "CycloneDX");
    assert.equal(cbom.specVersion, "1.6");
  });

  it("skips oversized and binary files safely", () => {
    const tooBig = "a".repeat(MAX_SCAN_BYTES + 10);
    const bigRes = scanSourceText("big.ts", tooBig);
    assert.equal(bigRes.skipped, true);

    const binRes = scanSourceText("bin.dat", "hello\u0000world");
    assert.equal(binRes.skipped, true);
  });

  it("applies deterministic quick-fixes for MD5, SHA-1, and TLS 1.1", () => {
    const lineMd5 = 'const digest = createHash("md5").update(x).digest("hex");';
    const md5Finding = scanSourceText("a.ts", lineMd5).findings[0];
    assert.ok(md5Finding);
    assert.equal(
      applyQuickFixToLine(lineMd5, md5Finding),
      'const digest = createHash("sha256").update(x).digest("hex");'
    );

    const lineSha1 = 'const h = hashlib.sha1(data)';
    const sha1Finding = scanSourceText("a.py", lineSha1).findings[0];
    assert.ok(sha1Finding);
    assert.equal(applyQuickFixToLine(lineSha1, sha1Finding), "const h = hashlib.sha256(data)");

    const lineTls = 'minVersion: "TLSv1.1"';
    const tlsFinding = scanSourceText("tls.ts", lineTls).findings[0];
    assert.ok(tlsFinding);
    assert.equal(applyQuickFixToLine(lineTls, tlsFinding), 'minVersion: "TLSv1.3"');
  });
});

describe("Canonical SHA-256 Receipt & SARIF 2.1.0 Export", () => {
  it("generates and verifies CbomDiffReceipt.v1 and detects tampering", () => {
    const baseRaw = JSON.stringify(SAMPLE_BASELINE_CBOM);
    const currRaw = JSON.stringify(SAMPLE_CURRENT_CBOM);
    const report = diffCboms(SAMPLE_BASELINE_CBOM, SAMPLE_CURRENT_CBOM);
    const receipt = generateCbomDiffReceipt(baseRaw, currRaw, report);

    assert.equal(receipt.schemaVersion, "CbomDiffReceipt.v1");
    assert.match(receipt.receiptSha256, /^[0-9a-f]{64}$/);
    assert.equal(verifyCbomDiffReceipt(receipt, report).valid, true);

    // Tamper postureScore in receipt
    const tamperedReceipt = {
      ...receipt,
      summary: { ...receipt.summary, postureScore: 100 }
    };
    assert.equal(verifyCbomDiffReceipt(tamperedReceipt, report).valid, false);

    // Tamper report payload while keeping receipt intact
    const tamperedReport = {
      ...report,
      summary: { ...report.summary, grade: "pass" as const }
    };
    assert.equal(verifyCbomDiffReceipt(receipt, tamperedReport).valid, false);
  });

  it("exports valid SARIF 2.1.0 with rules, results, and fingerprints", () => {
    const report = diffCboms(SAMPLE_BASELINE_CBOM, SAMPLE_CURRENT_CBOM);
    const sarif = toSarif210(report);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs.length, 1);
    const run = sarif.runs[0];
    assert.equal(run.tool.driver.name, "pba-cbom-diff");
    assert.ok(run.tool.driver.rules.length >= 3);
    // regressed (1) + addedVulnerable (1) + unchangedVulnerable (1) = 3 results
    assert.equal(run.results.length, 3);
    assert.equal(run.results[0]?.level, "error");
  });
});

describe("Strict-CSP Zero-Overflow Webview Dashboard HTML", () => {
  it("escapes XSS vectors, enforces strict CSP nonce, and contains zero em-dashes", () => {
    const xssBaseline = parseCbomJson(
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        metadata: { component: { name: '<script>alert("xss")</script>' } },
        components: [
          {
            type: "cryptographic-asset",
            "bom-ref": "xss-1",
            name: 'RSA-2048"><img src=x onerror=alert(1)>',
            cryptoProperties: {
              assetType: "algorithm",
              algorithmProperties: { nistQuantumSecurityLevel: 0 }
            },
            properties: [{ name: "pba:finding_path", value: 'src/<svg onload=alert(1)>.ts:10' }]
          }
        ]
      })
    );
    const report = diffCboms(xssBaseline, SAMPLE_CURRENT_CBOM);
    const receipt = generateCbomDiffReceipt("{}", "{}", report);
    const html = renderCbomDiffDashboardHtml(report, { nonce: "TESTNONCE12345678", receipt });

    assert.ok(html.includes("default-src 'none';"));
    assert.ok(html.includes("style-src 'nonce-TESTNONCE12345678';"));
    assert.ok(html.includes("script-src 'nonce-TESTNONCE12345678';"));
    assert.equal(html.includes("img-src"), false);
    assert.equal(html.includes("<script>alert"), false);
    assert.equal(html.includes("<img src=x onerror"), false);
    assert.equal(html.includes("<svg onload"), false);
    assert.equal(html.includes("onclick="), false);
    assert.equal(html.includes("innerHTML"), false);
    assert.equal(html.includes("\u2014"), false, "HTML must contain zero Unicode em-dashes");
    assert.ok(html.includes(escapeHtml('<script>alert("xss")</script>')));
    assert.ok(html.includes('class="table-wrap"'));
    assert.ok(html.includes('class="responsive-table"'));
    assert.ok(html.includes('data-label="Location"'));
  });
});
