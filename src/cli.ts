#!/usr/bin/env node
import { promises as fs } from "node:fs";
import * as path from "node:path";
import {
  compareCodeUnits,
  DEFAULT_MAX_JSON_DEPTH,
  diffCboms,
  findingsToCbom,
  generateCbomDiffReceipt,
  MAX_CBOM_BYTES,
  MAX_SCAN_BYTES,
  parseCbomJson,
  parseSafeJson,
  renderCbomDiffDashboardHtml,
  scanSourceText,
  TOOL_NAME,
  TOOL_VERSION,
  toSarif210,
  verifyCbomDiffReceipt
} from "./core";
import type { CbomDiffReport, PqcFinding } from "./core";
import { readRegularFileBounded, SafeFsError, writeRegularFileNoFollow } from "./safe_fs";

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "dist-test",
  "vendor",
  "target",
  "build",
  ".venv",
  "__pycache__"
]);

function printUsage(): void {
  process.stdout.write(
    [
      `${TOOL_NAME} v${TOOL_VERSION} - CycloneDX 1.6 CBOM Diff & PQC Risk Scorer`,
      "",
      "Usage:",
      "  pba-cbom-diff diff <baseline.json> <current.json> [--html out.html] [--sarif out.sarif.json] [--receipt out.receipt.json] [--json out.diff.json] [--fail-on-regression]",
      "  pba-cbom-diff scan <file-or-dir> [--cbom out.cbom.json] [--sarif out.sarif.json] [--json]",
      "  pba-cbom-diff verify-receipt <receipt.json> [--diff diff.json]",
      "  pba-cbom-diff --version | --help",
      ""
    ].join("\n")
  );
}

function getFlagValue(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) {
    return undefined;
  }
  const value = args[idx + 1];
  if (!value || value.startsWith("--")) {
    throw new Error(`Flag ${flag} requires a value.`);
  }
  return value;
}

async function writeTextFile(filePath: string, content: string): Promise<void> {
  await writeRegularFileNoFollow(filePath, content);
}

async function collectFiles(targetPath: string, maxFiles = 2000): Promise<string[]> {
  const targetStat = await fs.lstat(targetPath);
  if (targetStat.isSymbolicLink()) {
    throw new SafeFsError(`Refusing to scan symlink target: ${targetPath}`);
  }
  if (targetStat.isFile()) {
    return [targetPath];
  }
  if (!targetStat.isDirectory()) {
    throw new SafeFsError(`Target path is neither a regular file nor directory: ${targetPath}`);
  }

  const out: string[] = [];
  async function walk(dir: string): Promise<void> {
    if (out.length >= maxFiles) {
      return;
    }
    const entries = await fs.readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => compareCodeUnits(a.name, b.name));
    for (const entry of entries) {
      if (out.length >= maxFiles) {
        break;
      }
      if (entry.isSymbolicLink()) {
        continue;
      }
      const full = path.join(dir, entry.name);
      const st = await fs.lstat(full);
      if (st.isSymbolicLink()) {
        continue;
      }
      if (st.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) {
          await walk(full);
        }
      } else if (st.isFile()) {
        out.push(full);
      }
    }
  }
  await walk(targetPath);
  return out;
}

async function runDiffCommand(args: readonly string[]): Promise<number> {
  const positional = args.filter((arg, idx) => {
    if (arg.startsWith("--")) {
      return false;
    }
    const prev = args[idx - 1];
    return prev !== "--html" && prev !== "--sarif" && prev !== "--receipt" && prev !== "--json";
  });
  const baselinePath = positional[0];
  const currentPath = positional[1];
  if (!baselinePath || !currentPath) {
    throw new Error("diff requires <baseline.json> and <current.json>.");
  }

  const htmlOut = getFlagValue(args, "--html");
  const sarifOut = getFlagValue(args, "--sarif");
  const receiptOut = getFlagValue(args, "--receipt");
  const jsonOut = getFlagValue(args, "--json");
  const failOnRegression = args.includes("--fail-on-regression");

  const baselineRaw = await readRegularFileBounded(baselinePath, MAX_CBOM_BYTES);
  const currentRaw = await readRegularFileBounded(currentPath, MAX_CBOM_BYTES);
  const baselineDoc = parseCbomJson(baselineRaw);
  const currentDoc = parseCbomJson(currentRaw);
  const report = diffCboms(baselineDoc, currentDoc);
  const receipt = generateCbomDiffReceipt(baselineRaw, currentRaw, report, TOOL_VERSION);

  if (htmlOut) {
    const html = renderCbomDiffDashboardHtml(report, { receipt });
    await writeTextFile(htmlOut, html);
  }
  if (sarifOut) {
    const sarif = toSarif210(report, [], TOOL_VERSION);
    await writeTextFile(sarifOut, `${JSON.stringify(sarif, null, 2)}\n`);
  }
  if (receiptOut) {
    await writeTextFile(receiptOut, `${JSON.stringify(receipt, null, 2)}\n`);
  }
  if (jsonOut) {
    await writeTextFile(jsonOut, `${JSON.stringify(report, null, 2)}\n`);
  }

  process.stdout.write(
    `${JSON.stringify(
      {
        grade: report.summary.grade,
        pqcRiskScore: report.summary.pqcRiskScore,
        postureScore: report.summary.postureScore,
        migrationVelocityDelta: report.summary.migrationVelocityDelta,
        counts: {
          addedVulnerable: report.summary.addedVulnerableCount,
          regressed: report.summary.regressedCount,
          remediated: report.summary.remediatedCount,
          addedQuantumSafe: report.summary.addedQuantumSafeCount,
          unchangedVulnerable: report.summary.unchangedVulnerableCount,
          unchangedSafe: report.summary.unchangedSafeCount
        },
        receiptSha256: receipt.receiptSha256
      },
      null,
      2
    )}\n`
  );

  if (failOnRegression && report.summary.grade === "fail") {
    return 2;
  }
  return 0;
}

async function runScanCommand(args: readonly string[]): Promise<number> {
  const positional = args.filter((arg, idx) => {
    if (arg.startsWith("--")) {
      return false;
    }
    const prev = args[idx - 1];
    return prev !== "--cbom" && prev !== "--sarif";
  });
  const targetPath = positional[0];
  if (!targetPath) {
    throw new Error("scan requires <file-or-dir>.");
  }

  const cbomOut = getFlagValue(args, "--cbom");
  const sarifOut = getFlagValue(args, "--sarif");
  const files = await collectFiles(targetPath);
  const targetLstat = await fs.lstat(targetPath);
  const rootDir = targetLstat.isDirectory()
    ? path.resolve(targetPath)
    : path.dirname(path.resolve(targetPath));

  const findings: PqcFinding[] = [];
  let scannedCount = 0;
  let skippedCount = 0;

  for (const file of files) {
    const rel = path.relative(rootDir, path.resolve(file)) || path.basename(file);
    let content: string;
    try {
      content = await readRegularFileBounded(file, MAX_SCAN_BYTES);
    } catch {
      skippedCount += 1;
      continue;
    }
    const res = scanSourceText(rel, content);
    if (res.skipped) {
      skippedCount += 1;
    } else {
      scannedCount += 1;
      findings.push(...res.findings);
    }
  }

  if (cbomOut) {
    const cbom = findingsToCbom(path.basename(path.resolve(targetPath)), findings, TOOL_VERSION);
    await writeTextFile(cbomOut, `${JSON.stringify(cbom, null, 2)}\n`);
  }
  if (sarifOut) {
    const sarif = toSarif210(null, findings, TOOL_VERSION);
    await writeTextFile(sarifOut, `${JSON.stringify(sarif, null, 2)}\n`);
  }

  process.stdout.write(
    `${JSON.stringify(
      {
        target: path.basename(path.resolve(targetPath)),
        filesScanned: scannedCount,
        filesSkipped: skippedCount,
        findingCount: findings.length,
        findings
      },
      null,
      2
    )}\n`
  );
  return 0;
}

async function runVerifyReceiptCommand(args: readonly string[]): Promise<number> {
  const positional = args.filter((arg, idx) => {
    if (arg.startsWith("--")) {
      return false;
    }
    const prev = args[idx - 1];
    return prev !== "--diff";
  });
  const receiptPath = positional[0];
  if (!receiptPath) {
    throw new Error("verify-receipt requires <receipt.json>.");
  }
  const diffPath = getFlagValue(args, "--diff");

  const receiptRaw = await readRegularFileBounded(receiptPath, MAX_CBOM_BYTES);
  const receipt = parseSafeJson(receiptRaw, MAX_CBOM_BYTES, DEFAULT_MAX_JSON_DEPTH);

  let report: CbomDiffReport | undefined;
  if (diffPath) {
    const diffRaw = await readRegularFileBounded(diffPath, MAX_CBOM_BYTES);
    report = parseSafeJson(diffRaw, MAX_CBOM_BYTES, DEFAULT_MAX_JSON_DEPTH) as CbomDiffReport;
  }

  const result = verifyCbomDiffReceipt(receipt, report);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  return result.valid ? 0 : 1;
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  const command = argv[0];
  if (!command || command === "--help" || command === "-h") {
    printUsage();
    return 0;
  }
  if (command === "--version" || command === "-v") {
    process.stdout.write(`${TOOL_NAME} ${TOOL_VERSION}\n`);
    return 0;
  }

  if (command === "diff") {
    return runDiffCommand(argv.slice(1));
  }
  if (command === "scan") {
    return runScanCommand(argv.slice(1));
  }
  if (command === "verify-receipt") {
    return runVerifyReceiptCommand(argv.slice(1));
  }

  throw new Error(`Unknown command "${command}". Run --help for usage.`);
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  });
