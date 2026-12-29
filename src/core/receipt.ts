import { createHash, timingSafeEqual } from "node:crypto";
import { compareCodeUnits, isPlainRecord } from "./safe_json";
import type {
  CbomDiffEntry,
  CbomDiffReceipt,
  CbomDiffReceiptBody,
  CbomDiffReport,
  CbomDiffSummary,
  PqcFinding,
  ReceiptVerificationResult,
  SarifLog,
  SarifResult,
  SarifRule
} from "./types";

export const TOOL_NAME = "pba-cbom-diff";
export const TOOL_VERSION = "0.1.0";
export const TOOL_INFO_URI = "https://purposebuiltautomation.com";
export const SARIF_SCHEMA_URI =
  "https://json.schemastore.org/sarif-2.1.0.json";

const MAX_CANONICAL_DEPTH = 64;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

const EXPECTED_RECEIPT_KEYS = [
  "baselineSha256",
  "currentSha256",
  "diffSha256",
  "receiptSha256",
  "schemaVersion",
  "summary",
  "toolName",
  "toolVersion"
] as const;

const EXPECTED_SUMMARY_KEYS = [
  "addedQuantumSafeCount",
  "addedVulnerableCount",
  "baselinePostureScore",
  "baselineRiskScore",
  "baselineTotal",
  "currentRiskScore",
  "currentTotal",
  "grade",
  "migrationVelocityDelta",
  "postureScore",
  "pqcRiskScore",
  "regressedCount",
  "remediatedCount",
  "unchangedSafeCount",
  "unchangedVulnerableCount"
] as const;

const VALID_GRADES = new Set(["pass", "warn", "fail"]);

function escapeAsciiJsonString(str: string): string {
  const json = JSON.stringify(str);
  let out = "";
  for (let i = 0; i < json.length; i += 1) {
    const code = json.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += json[i];
    } else {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    }
  }
  return out;
}

function canonicalizeInner(
  value: unknown,
  depth: number,
  ancestors: WeakSet<object>
): string {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new RangeError(`Cannot canonicalize value exceeding depth ${MAX_CANONICAL_DEPTH}.`);
  }
  if (value === null) {
    return "null";
  }
  const kind = typeof value;
  if (kind === "boolean") {
    return value ? "true" : "false";
  }
  if (kind === "number") {
    if (!Number.isFinite(value as number)) {
      throw new TypeError("Cannot canonicalize non-finite number.");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (kind === "string") {
    return escapeAsciiJsonString(value as string);
  }
  if (Array.isArray(value)) {
    if (ancestors.has(value)) {
      throw new TypeError("Cannot canonicalize circular array reference.");
    }
    ancestors.add(value);
    try {
      const items = value.map((item) =>
        item === undefined ? "null" : canonicalizeInner(item, depth + 1, ancestors)
      );
      return `[${items.join(",")}]`;
    } finally {
      ancestors.delete(value);
    }
  }
  if (kind === "object") {
    const obj = value as object;
    if (ancestors.has(obj)) {
      throw new TypeError("Cannot canonicalize circular object reference.");
    }
    ancestors.add(obj);
    try {
      const record = value as Record<string, unknown>;
      const keys = Object.keys(record)
        .filter((k) => record[k] !== undefined)
        .sort(compareCodeUnits);
      const pairs = keys.map(
        (k) => `${escapeAsciiJsonString(k)}:${canonicalizeInner(record[k], depth + 1, ancestors)}`
      );
      return `{${pairs.join(",")}}`;
    } finally {
      ancestors.delete(obj);
    }
  }
  throw new TypeError(`Unsupported value type for canonical JSON: ${kind}`);
}

/**
 * Deterministic canonical sorted-key ASCII JSON serializer with depth and cycle guards.
 * Produces identical bytes across platforms, locales, and V8 key insertion orders.
 */
export function canonicalJsonStringify(value: unknown): string {
  return canonicalizeInner(value, 0, new WeakSet<object>());
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  if (bufA.length !== bufB.length || bufA.length === 0) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function hasExactKeys(
  record: Record<string, unknown>,
  expectedSorted: readonly string[]
): boolean {
  const actual = Object.keys(record).sort(compareCodeUnits);
  if (actual.length !== expectedSorted.length) {
    return false;
  }
  for (let i = 0; i < actual.length; i += 1) {
    if (actual[i] !== expectedSorted[i]) {
      return false;
    }
  }
  return true;
}

function isValidSummary(raw: unknown): raw is CbomDiffSummary {
  if (!isPlainRecord(raw)) {
    return false;
  }
  if (!hasExactKeys(raw, EXPECTED_SUMMARY_KEYS)) {
    return false;
  }
  const nonNegativeInts = [
    "baselineTotal",
    "currentTotal",
    "addedVulnerableCount",
    "remediatedCount",
    "regressedCount",
    "addedQuantumSafeCount",
    "unchangedVulnerableCount",
    "unchangedSafeCount"
  ] as const;
  for (const key of nonNegativeInts) {
    const v = raw[key];
    if (typeof v !== "number" || !Number.isInteger(v) || v < 0) {
      return false;
    }
  }
  const scoreKeys = [
    "baselineRiskScore",
    "currentRiskScore",
    "pqcRiskScore",
    "baselinePostureScore",
    "postureScore"
  ] as const;
  for (const key of scoreKeys) {
    const v = raw[key];
    if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 100) {
      return false;
    }
  }
  const velocity = raw["migrationVelocityDelta"];
  if (typeof velocity !== "number" || !Number.isInteger(velocity) || velocity < -100 || velocity > 100) {
    return false;
  }
  const grade = raw["grade"];
  if (typeof grade !== "string" || !VALID_GRADES.has(grade)) {
    return false;
  }
  return true;
}

/**
 * Generate a verifiable SHA-256 CbomDiffReceipt.v1 over canonical JSON.
 */
export function generateCbomDiffReceipt(
  baselineRaw: string,
  currentRaw: string,
  report: CbomDiffReport,
  toolVersion = TOOL_VERSION
): CbomDiffReceipt {
  const baselineSha256 = sha256Hex(baselineRaw);
  const currentSha256 = sha256Hex(currentRaw);
  const diffSha256 = sha256Hex(canonicalJsonStringify(report));

  const body: CbomDiffReceiptBody = {
    schemaVersion: "CbomDiffReceipt.v1",
    toolName: TOOL_NAME,
    toolVersion,
    baselineSha256,
    currentSha256,
    diffSha256,
    summary: report.summary
  };

  const receiptSha256 = sha256Hex(canonicalJsonStringify(body));
  return {
    ...body,
    receiptSha256
  };
}

/**
 * Fail-closed verification of a CbomDiffReceipt.v1 integrity hash and optional bound CbomDiffReport.
 */
export function verifyCbomDiffReceipt(
  receipt: unknown,
  report?: CbomDiffReport
): ReceiptVerificationResult {
  if (!isPlainRecord(receipt)) {
    return { valid: false, reason: "Receipt must be a plain JSON object." };
  }
  if (!hasExactKeys(receipt, EXPECTED_RECEIPT_KEYS)) {
    return {
      valid: false,
      reason: "Receipt has missing or unexpected extra fields."
    };
  }
  if (receipt["schemaVersion"] !== "CbomDiffReceipt.v1") {
    return {
      valid: false,
      reason: `Unsupported receipt schemaVersion: ${String(receipt["schemaVersion"])}`
    };
  }
  const toolName = receipt["toolName"];
  const toolVersion = receipt["toolVersion"];
  if (typeof toolName !== "string" || toolName.trim().length === 0) {
    return { valid: false, reason: "Receipt toolName must be a non-empty string." };
  }
  if (typeof toolVersion !== "string" || toolVersion.trim().length === 0) {
    return { valid: false, reason: "Receipt toolVersion must be a non-empty string." };
  }

  const shaFields = [
    "baselineSha256",
    "currentSha256",
    "diffSha256",
    "receiptSha256"
  ] as const;
  for (const field of shaFields) {
    const val = receipt[field];
    if (typeof val !== "string" || !SHA256_HEX_RE.test(val)) {
      return { valid: false, reason: `Receipt field ${field} must be a 64-char lowercase hex SHA-256.` };
    }
  }

  const summary = receipt["summary"];
  if (!isValidSummary(summary)) {
    return { valid: false, reason: "Receipt summary failed schema/range validation." };
  }

  const body: CbomDiffReceiptBody = {
    schemaVersion: "CbomDiffReceipt.v1",
    toolName,
    toolVersion,
    baselineSha256: receipt["baselineSha256"] as string,
    currentSha256: receipt["currentSha256"] as string,
    diffSha256: receipt["diffSha256"] as string,
    summary
  };

  try {
    const expectedReceiptSha = sha256Hex(canonicalJsonStringify(body));
    if (!timingSafeHexEqual(receipt["receiptSha256"] as string, expectedReceiptSha)) {
      return {
        valid: false,
        reason: "Receipt SHA-256 mismatch: receipt payload has been modified."
      };
    }

    if (report !== undefined) {
      const expectedDiffSha = sha256Hex(canonicalJsonStringify(report));
      if (!timingSafeHexEqual(receipt["diffSha256"] as string, expectedDiffSha)) {
        return {
          valid: false,
          reason: "Diff SHA-256 mismatch: CBOM diff report does not match receipt."
        };
      }
      const receiptSummaryHash = sha256Hex(canonicalJsonStringify(summary));
      const reportSummaryHash = sha256Hex(canonicalJsonStringify(report.summary));
      if (!timingSafeHexEqual(receiptSummaryHash, reportSummaryHash)) {
        return {
          valid: false,
          reason: "Summary mismatch: receipt summary does not match CBOM diff report summary."
        };
      }
    }
  } catch (err) {
    return {
      valid: false,
      reason: `Receipt canonicalization failed: ${err instanceof Error ? err.message : String(err)}`
    };
  }

  return { valid: true };
}

function parseLocationUriAndLine(location: string): { uri: string; line: number } {
  const colonIdx = location.lastIndexOf(":");
  if (colonIdx > 0) {
    const maybeLine = Number.parseInt(location.slice(colonIdx + 1), 10);
    if (Number.isInteger(maybeLine) && maybeLine >= 1) {
      return { uri: location.slice(0, colonIdx), line: maybeLine };
    }
  }
  return { uri: location || "cbom.json", line: 1 };
}

function diffEntryToSarifLevel(entry: CbomDiffEntry): "error" | "warning" | "note" {
  if (entry.category === "regressed" || entry.category === "addedVulnerable") {
    return "error";
  }
  if (entry.category === "unchangedVulnerable") {
    const sev = entry.current?.severity ?? "medium";
    return sev === "critical" ? "error" : "warning";
  }
  return "note";
}

function findingSeverityToSarifLevel(severity: PqcFinding["severity"]): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") {
    return "error";
  }
  if (severity === "medium") {
    return "warning";
  }
  return "note";
}

/**
 * Export a CBOM diff report (and optional direct source scan findings) as SARIF 2.1.0.
 */
export function toSarif210(
  report: CbomDiffReport | null,
  findings: readonly PqcFinding[] = [],
  toolVersion = TOOL_VERSION
): SarifLog {
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  if (report) {
    const actionableEntries = [
      ...report.regressed,
      ...report.addedVulnerable,
      ...report.unchangedVulnerable
    ];

    for (const entry of actionableEntries) {
      const asset = entry.current ?? entry.baseline;
      const ruleId = asset?.ruleId ?? `PBA-CBOM-${entry.category.toUpperCase()}`;
      if (!ruleMap.has(ruleId)) {
        ruleMap.set(ruleId, {
          id: ruleId,
          name: asset ? `${asset.name} (${asset.quantumRisk})` : entry.category,
          shortDescription: {
            text: asset
              ? `PQC CBOM risk: ${asset.name} (${asset.quantumRisk})`
              : `PQC CBOM diff finding (${entry.category})`
          },
          help: {
            text: asset
              ? `${asset.nistGuidance} Remediation: ${asset.remediation}`
              : "Review CycloneDX 1.6 CBOM cryptographic asset posture."
          },
          properties: {
            tags: ["security", "pqc", "cbom", "cyclonedx-1.6"],
            ...(asset ? { cnsa20Status: asset.cnsa20Status, quantumRisk: asset.quantumRisk } : {})
          }
        });
      }

      const loc = parseLocationUriAndLine(entry.location);
      const fingerprint = sha256Hex(`${entry.category}|${entry.assetKey}|${entry.name}`).slice(0, 32);

      results.push({
        ruleId,
        level: diffEntryToSarifLevel(entry),
        message: {
          text: `[${entry.category}] ${entry.summary}`
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: loc.uri },
              region: { startLine: loc.line }
            }
          }
        ],
        partialFingerprints: {
          "pba/cbomAssetFingerprint/v1": fingerprint
        },
        properties: {
          category: entry.category,
          assetKey: entry.assetKey,
          riskDelta: entry.riskDelta,
          ...(asset
            ? {
                algorithm: asset.name,
                quantumRisk: asset.quantumRisk,
                cnsa20Status: asset.cnsa20Status,
                nistQuantumSecurityLevel: asset.nistQuantumSecurityLevel,
                nistGuidance: asset.nistGuidance,
                remediation: asset.remediation
              }
            : {})
        }
      });
    }
  }

  for (const f of findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.algorithm,
        shortDescription: { text: f.title },
        help: { text: `${f.nistGuidance} Remediation: ${f.remediation}` },
        properties: {
          tags: ["security", "pqc", f.cwe],
          cnsa20Status: f.cnsa20Status,
          quantumRisk: f.quantumRisk
        }
      });
    }

    const fingerprint = sha256Hex(
      `${f.ruleId}|${f.filePath}|${f.line}|${f.startCol}|${f.algorithm}`
    ).slice(0, 32);

    results.push({
      ruleId: f.ruleId,
      level: findingSeverityToSarifLevel(f.severity),
      message: {
        text: `${f.title}: ${f.algorithm} (${f.quantumRisk}). ${f.remediation}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.filePath },
            region: {
              startLine: f.line,
              startColumn: f.startCol + 1,
              endColumn: f.endCol + 1
            }
          }
        }
      ],
      partialFingerprints: {
        "pba/pqcSourceFinding/v1": fingerprint
      },
      properties: {
        algorithm: f.algorithm,
        severity: f.severity,
        quantumRisk: f.quantumRisk,
        cnsa20Status: f.cnsa20Status,
        nistQuantumSecurityLevel: f.nistQuantumSecurityLevel,
        nistGuidance: f.nistGuidance,
        remediation: f.remediation,
        redacted: f.redacted
      }
    });
  }

  const rules = Array.from(ruleMap.values()).sort((a, b) => compareCodeUnits(a.id, b.id));

  return {
    $schema: SARIF_SCHEMA_URI,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: toolVersion,
            informationUri: TOOL_INFO_URI,
            rules
          }
        },
        results,
        ...(report
          ? {
              properties: {
                pqcRiskScore: report.summary.pqcRiskScore,
                postureScore: report.summary.postureScore,
                migrationVelocityDelta: report.summary.migrationVelocityDelta,
                grade: report.summary.grade
              }
            }
          : {})
      }
    ]
  };
}
