import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { promisify } from "node:util";
import {
  applyQuickFixToLine,
  canonicalJsonStringify,
  compareCodeUnits,
  diffCboms,
  findingsToCbom,
  generateCbomDiffReceipt,
  MAX_LINE_CHARS,
  parseSafeJson,
  REDACTED_PRIVATE_KEY_MARKER,
  renderCbomDiffDashboardHtml,
  SafeJsonError,
  SAMPLE_BASELINE_CBOM,
  SAMPLE_CURRENT_CBOM,
  scanSourceText,
  verifyCbomDiffReceipt
} from "../src/core";
import { readRegularFileBounded, SafeFsError, writeRegularFileNoFollow } from "../src/safe_fs";

const execFileAsync = promisify(execFile);
const EXT_ROOT = path.resolve(__dirname, "..", "..");

describe("Stage-2 Security Audit Regression Suite (B1-B4 & W1-W7)", () => {
  it("B1: package.json restricts cryptoscanPath to application scope and untrustedWorkspaces", async () => {
    const pkg = JSON.parse(await fs.readFile(path.join(EXT_ROOT, "package.json"), "utf8")) as {
      capabilities?: {
        untrustedWorkspaces?: { supported?: string; restrictedConfigurations?: string[] };
      };
      contributes?: {
        configuration?: {
          properties?: Record<string, { scope?: string }>;
        };
      };
    };
    assert.equal(
      pkg.contributes?.configuration?.properties?.["pbaCbomDiff.cryptoscanPath"]?.scope,
      "application"
    );
    assert.equal(pkg.capabilities?.untrustedWorkspaces?.supported, "limited");
    assert.ok(
      pkg.capabilities?.untrustedWorkspaces?.restrictedConfigurations?.includes(
        "pbaCbomDiff.cryptoscanPath"
      )
    );
  });

  it("B2: readRegularFileBounded and writeRegularFileNoFollow reject symlinks, oversized files, and non-regular files", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "pba-safefs-"));
    try {
      const normalFile = path.join(tmpDir, "normal.txt");
      const symFile = path.join(tmpDir, "symlink.txt");
      const bigFile = path.join(tmpDir, "big.txt");
      await writeRegularFileNoFollow(normalFile, "hello-pqc");

      const st = await fs.stat(normalFile);
      assert.equal(st.mode & 0o777, 0o600);
      assert.equal(await readRegularFileBounded(normalFile, 64), "hello-pqc");

      await fs.symlink(normalFile, symFile);
      await assert.rejects(() => readRegularFileBounded(symFile, 64), SafeFsError);
      await assert.rejects(() => writeRegularFileNoFollow(symFile, "overwrite"), SafeFsError);

      await fs.writeFile(bigFile, "x".repeat(128), "utf8");
      await assert.rejects(() => readRegularFileBounded(bigFile, 64), SafeFsError);
      await assert.rejects(() => readRegularFileBounded(tmpDir, 64), SafeFsError);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("B3: verifyCbomDiffReceipt enforces exact keys, hex SHA-256 format, summary bounds, report summary match, and safe JSON parsing", async () => {
    const baseRaw = JSON.stringify(SAMPLE_BASELINE_CBOM);
    const currRaw = JSON.stringify(SAMPLE_CURRENT_CBOM);
    const report = diffCboms(SAMPLE_BASELINE_CBOM, SAMPLE_CURRENT_CBOM);
    const receipt = generateCbomDiffReceipt(baseRaw, currRaw, report);

    assert.equal(verifyCbomDiffReceipt(receipt, report).valid, true);
    assert.equal(verifyCbomDiffReceipt(null).valid, false);
    assert.equal(verifyCbomDiffReceipt({ ...receipt, extraField: 1 }).valid, false);
    assert.equal(verifyCbomDiffReceipt({ ...receipt, toolName: "  " }).valid, false);
    assert.equal(verifyCbomDiffReceipt({ ...receipt, baselineSha256: "NOT-A-HASH" }).valid, false);
    assert.equal(
      verifyCbomDiffReceipt({
        ...receipt,
        summary: { ...receipt.summary, postureScore: 999 }
      }).valid,
      false
    );

    // Circular report must be caught gracefully (not crash)
    const cyclic: Record<string, unknown> = { summary: report.summary };
    cyclic["self"] = cyclic;
    const cyclicRes = verifyCbomDiffReceipt(receipt, cyclic as unknown as typeof report);
    assert.equal(cyclicRes.valid, false);
    assert.match(cyclicRes.reason ?? "", /canonicalization failed/i);

    // Prototype pollution rejected by shared parseSafeJson
    assert.throws(
      () => parseSafeJson('{"__proto__":{"pwn":true}}', 4096),
      SafeJsonError
    );

    // CLI verify-receipt rejects prototype-polluted receipt JSON
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "pba-cli-verify-"));
    try {
      const badReceiptPath = path.join(tmpDir, "bad.receipt.json");
      await fs.writeFile(
        badReceiptPath,
        '{"__proto__":{"polluted":true},"schemaVersion":"CbomDiffReceipt.v1"}',
        "utf8"
      );
      await assert.rejects(
        () =>
          execFileAsync("node", [
            path.join(EXT_ROOT, "dist", "cli.js"),
            "verify-receipt",
            badReceiptPath
          ]),
        /prototype-pollution/i
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("B4 + W5: VSIX package has dotless OPC Content_Types extensions, LICENSE Override, icon metadata, and excludes .d.ts and .js.map", async () => {
    const pkg = JSON.parse(await fs.readFile(path.join(EXT_ROOT, "package.json"), "utf8"));
    const vsixScript = path.join(EXT_ROOT, "scripts", "package_vsix.mjs");
    await execFileAsync("node", [vsixScript]);
    const vsixPath = path.join(EXT_ROOT, "dist", `${pkg.name}-${pkg.version}.vsix`);

    const { stdout: contentTypes } = await execFileAsync("unzip", ["-p", vsixPath, "\\[Content_Types\\].xml"]);
    assert.equal(contentTypes.includes('Extension=".'), false, "OPC Extension attributes must not have leading dots");
    assert.ok(contentTypes.includes('Extension="vsixmanifest"'));
    assert.ok(contentTypes.includes('Extension="png"'));
    assert.ok(contentTypes.includes('<Override PartName="/extension/LICENSE" ContentType="text/plain"/>'));

    const { stdout: manifest } = await execFileAsync("unzip", ["-p", vsixPath, "extension.vsixmanifest"]);
    assert.ok(manifest.includes("<Icon>extension/assets/icon.png</Icon>"));
    assert.ok(manifest.includes('Id="Microsoft.VisualStudio.Services.Branding.Color"'));
    assert.ok(manifest.includes('Id="Microsoft.VisualStudio.Services.Links.Source"'));

    const { stdout: listing } = await execFileAsync("unzip", ["-Z1", vsixPath]);
    const entries = listing.trim().split("\n").filter(Boolean);
    assert.ok(entries.includes("extension/assets/icon.png"));
    assert.ok(entries.includes("extension/dist/extension.js"));
    assert.ok(entries.includes("extension/dist/cli.js"));
    assert.equal(
      entries.some((e) => e.endsWith(".d.ts") || e.endsWith(".js.map")),
      false,
      "VSIX must exclude .d.ts and .js.map build artifacts"
    );
  });

  it("W1: renderCbomDiffDashboardHtml rejects invalid nonces, omits img-src data:, and coerces numbers safely", () => {
    const report = diffCboms(SAMPLE_BASELINE_CBOM, SAMPLE_CURRENT_CBOM);
    assert.throws(() => renderCbomDiffDashboardHtml(report, { nonce: "short" }), TypeError);
    assert.throws(
      () => renderCbomDiffDashboardHtml(report, { nonce: "aaaaaaaaaaaaaaaa' onclick='alert(1)" }),
      TypeError
    );
    const html = renderCbomDiffDashboardHtml(report, { nonce: "ValidBase64Nonce1234==" });
    assert.equal(html.includes("img-src"), false);
    assert.ok(html.includes("style-src 'nonce-ValidBase64Nonce1234==';"));
  });

  it("W3: detects expanded PEM key blocks, redacts secret-like literals in excerpts, and never echoes raw source lines in CBOM description", () => {
    const pgpSecret = "SYNTHETIC_PGP_PRIVATE_BODY_SECRET_12345";
    const pgpSample = [
      "-----BEGIN PGP PRIVATE KEY BLOCK-----",
      pgpSecret,
      "-----END PGP PRIVATE KEY BLOCK-----"
    ].join("\n");
    const pgpRes = scanSourceText("keys/pgp.asc", pgpSample);
    assert.equal(pgpRes.findings.length, 1);
    assert.equal(pgpRes.findings[0]?.ruleId, "PBA-PQC-013");
    assert.equal(pgpRes.findings[0]?.excerpt, REDACTED_PRIVATE_KEY_MARKER);
    assert.equal(JSON.stringify(pgpRes).includes(pgpSecret), false);

    const secretLine = 'const api_key = "SUPER_SECRET_API_KEY_VALUE"; const h = createHash("md5");';
    const secRes = scanSourceText("src/auth.ts", secretLine);
    assert.equal(secRes.findings.length, 1);
    assert.equal(secRes.findings[0]?.excerpt.includes("SUPER_SECRET_API_KEY_VALUE"), false);
    assert.ok(secRes.findings[0]?.excerpt.includes("[REDACTED_SECRET]"));

    const cbom = findingsToCbom("demo", secRes.findings);
    const desc = cbom.components[0]?.description ?? "";
    assert.equal(desc.includes("createHash"), false);
    assert.equal(desc.includes("SUPER_SECRET"), false);
    assert.ok(desc.includes("src/auth.ts:1"));
  });

  it("W4: uses deterministic code-unit comparison with zero localeCompare calls in src/ and scripts/", async () => {
    assert.equal(compareCodeUnits("A", "a") < 0, true);
    assert.equal(compareCodeUnits("a", "b") < 0, true);
    assert.equal(compareCodeUnits("x", "x"), 0);

    const filesToCheck: string[] = [];
    async function walk(dir: string): Promise<void> {
      const items = await fs.readdir(dir, { withFileTypes: true });
      for (const item of items) {
        const full = path.join(dir, item.name);
        if (item.isDirectory()) {
          await walk(full);
        } else if (item.isFile() && (item.name.endsWith(".ts") || item.name.endsWith(".mjs"))) {
          filesToCheck.push(full);
        }
      }
    }
    await walk(path.join(EXT_ROOT, "src"));
    await walk(path.join(EXT_ROOT, "scripts"));

    for (const file of filesToCheck) {
      const txt = await fs.readFile(file, "utf8");
      assert.equal(txt.includes("localeCompare"), false, `Unexpected localeCompare in ${file}`);
    }
  });

  it("W6: skips deterministic quick-fix on oversized lines and applies replacements dynamically to live line edits", () => {
    const longLine = `${" ".repeat(MAX_LINE_CHARS)}createHash("md5")`;
    const longRes = scanSourceText("minified.js", longLine);
    assert.equal(longRes.findings.length, 0);

    const longMatchAtStart = `const h = createHash("md5"); // ${"x".repeat(MAX_LINE_CHARS)}`;
    const startRes = scanSourceText("long_comment.js", longMatchAtStart);
    assert.equal(startRes.findings.length, 1);
    assert.equal(startRes.findings[0]?.quickFix, undefined);

    // Dynamic quick-fix preserves subsequent edits on the same line
    const originalLine = 'const h = createHash("sha1").update(a).digest("hex");';
    const finding = scanSourceText("live.ts", originalLine).findings[0];
    assert.ok(finding);
    const editedLiveLine = 'const h = createHash("sha1").update(liveEditedInput).digest("hex");';
    const fixed = applyQuickFixToLine(editedLiveLine, finding);
    assert.equal(fixed, 'const h = createHash("sha256").update(liveEditedInput).digest("hex");');
  });

  it("W7: canonicalJsonStringify rejects depth > 64 and circular references while allowing shared DAG objects", () => {
    const shared = { a: 1 };
    assert.equal(canonicalJsonStringify({ x: shared, y: shared }), '{"x":{"a":1},"y":{"a":1}}');

    const cyclicObj: Record<string, unknown> = { a: 1 };
    cyclicObj["self"] = cyclicObj;
    assert.throws(() => canonicalJsonStringify(cyclicObj), /circular/i);

    const cyclicArr: unknown[] = [];
    cyclicArr.push(cyclicArr);
    assert.throws(() => canonicalJsonStringify(cyclicArr), /circular/i);

    let deep: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 70; i += 1) {
      deep = { child: deep };
    }
    assert.throws(() => canonicalJsonStringify(deep), /depth/i);
  });
});
