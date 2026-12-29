import { createHash } from "node:crypto";
import { PQC_RULES, PQC_RULE_BY_ID, REDACTED_PRIVATE_KEY_MARKER } from "./rules";
import { compareCodeUnits } from "./safe_json";
import type {
  CbomComponent,
  CbomDocument,
  CbomProperty,
  FindingQuickFix,
  PqcFinding,
  PqcRule,
  ScanFileResult
} from "./types";

export const MAX_SCAN_BYTES = 512 * 1024; // 512 KiB
export const MAX_SCAN_LINES = 15_000;
export const MAX_LINE_CHARS = 4_096;

const PEM_BEGIN_PRIVATE_RE = /-----BEGIN [A-Z0-9 -]{0,40}PRIVATE KEY(?:\s+BLOCK)?-----/;
const PEM_END_PRIVATE_RE = /-----END [A-Z0-9 -]{0,40}PRIVATE KEY(?:\s+BLOCK)?-----/;

// Redact secret-like assignments and long opaque string literals in non-PEM excerpts.
const SECRET_ASSIGN_RE =
  /(\b(?:secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|access[_-]?key|auth)\b\s*[:=]\s*)(["'`])([^"'`\r\n]{4,})\2/gi;
const BEARER_LITERAL_RE = /\b(Bearer\s+)[A-Za-z0-9._~+/-]{12,}={0,2}\b/gi;
const LONG_OPAQUE_QUOTED_RE = /(["'`])([A-Za-z0-9+/_=-]{32,})\1/g;

const SEVERITY_RANK: Readonly<Record<string, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0
};

export interface ScanOptions {
  readonly maxBytes?: number;
  readonly maxLines?: number;
}

function hasBinaryNullByte(text: string): boolean {
  const probeLen = Math.min(text.length, 8192);
  for (let i = 0; i < probeLen; i += 1) {
    if (text.charCodeAt(i) === 0) {
      return true;
    }
  }
  return false;
}

function redactSecretLiterals(lineText: string): string {
  return lineText
    .replace(SECRET_ASSIGN_RE, "$1$2[REDACTED_SECRET]$2")
    .replace(BEARER_LITERAL_RE, "$1[REDACTED_TOKEN]")
    .replace(LONG_OPAQUE_QUOTED_RE, "$1[REDACTED_LITERAL]$1");
}

function buildQuickFixForLine(
  rule: PqcRule,
  rawLine: string,
  inspectLine: string
): FindingQuickFix | undefined {
  const spec = rule.quickFix;
  if (!spec) {
    return undefined;
  }
  // Never emit deterministic replacement when rawLine exceeded MAX_LINE_CHARS.
  if (rawLine.length <= MAX_LINE_CHARS && spec.deterministic && spec.replacements) {
    for (const candidate of spec.replacements) {
      if (candidate.pattern.test(inspectLine)) {
        const replaced = inspectLine.replace(candidate.pattern, candidate.replacement);
        if (replaced !== inspectLine) {
          return {
            title: spec.title,
            deterministic: true
          };
        }
      }
    }
  }
  if (spec.todoComment) {
    return {
      title: spec.title,
      deterministic: false,
      todoComment: spec.todoComment
    };
  }
  return undefined;
}

function trimExcerpt(lineText: string, maxLen = 140): string {
  const sanitized = redactSecretLiterals(lineText.trim());
  if (sanitized.length <= maxLen) {
    return sanitized;
  }
  return `${sanitized.slice(0, maxLen - 3)}...`;
}

/**
 * Scan source or config text for PQC and weak-cryptography issues.
 * Strictly bounded by byte size and line count; redacts private key bodies and secret literals.
 */
export function scanSourceText(
  filePath: string,
  content: string,
  options: ScanOptions = {}
): ScanFileResult {
  const maxBytes = options.maxBytes ?? MAX_SCAN_BYTES;
  const maxLines = options.maxLines ?? MAX_SCAN_LINES;
  const bytesScanned = Buffer.byteLength(content, "utf8");

  if (bytesScanned > maxBytes) {
    return {
      filePath,
      skipped: true,
      skipReason: `File exceeds ${maxBytes} byte scan cap (${bytesScanned} bytes).`,
      findings: [],
      linesScanned: 0,
      bytesScanned
    };
  }

  if (hasBinaryNullByte(content)) {
    return {
      filePath,
      skipped: true,
      skipReason: "Binary content detected (NUL byte present).",
      findings: [],
      linesScanned: 0,
      bytesScanned
    };
  }

  const lines = content.split(/\r?\n/);
  if (lines.length > maxLines) {
    return {
      filePath,
      skipped: true,
      skipReason: `File exceeds ${maxLines} line scan cap (${lines.length} lines).`,
      findings: [],
      linesScanned: 0,
      bytesScanned
    };
  }

  const findings: PqcFinding[] = [];
  let insidePrivateKeyBlock = false;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx] ?? "";
    const lineNum = idx + 1;

    if (insidePrivateKeyBlock) {
      if (PEM_END_PRIVATE_RE.test(rawLine)) {
        insidePrivateKeyBlock = false;
      }
      // Never scan or echo raw private key body lines.
      continue;
    }

    if (PEM_BEGIN_PRIVATE_RE.test(rawLine)) {
      insidePrivateKeyBlock = !PEM_END_PRIVATE_RE.test(rawLine);
      const pemRule = PQC_RULE_BY_ID.get("PBA-PQC-013");
      if (pemRule) {
        const match = PEM_BEGIN_PRIVATE_RE.exec(rawLine);
        const startCol = match ? match.index : 0;
        const endCol = match ? startCol + match[0].length : rawLine.length;
        findings.push({
          ruleId: pemRule.id,
          title: pemRule.title,
          filePath,
          line: lineNum,
          startCol,
          endCol,
          severity: pemRule.severity,
          algorithm: pemRule.algorithm,
          primitive: pemRule.primitive,
          assetType: pemRule.assetType,
          quantumRisk: pemRule.quantumRisk,
          cnsa20Status: pemRule.cnsa20Status,
          nistQuantumSecurityLevel: pemRule.nistQuantumSecurityLevel,
          nistGuidance: pemRule.nistGuidance,
          remediation: pemRule.remediation,
          cwe: pemRule.cwe,
          excerpt: REDACTED_PRIVATE_KEY_MARKER,
          redacted: true
        });
      }
      continue;
    }

    // Cap single-line inspection length to stay strictly linear-time on minified assets.
    const inspectLine = rawLine.length > MAX_LINE_CHARS ? rawLine.slice(0, MAX_LINE_CHARS) : rawLine;
    if (inspectLine.trim().length === 0) {
      continue;
    }

    const matchedRuleIds = new Set<string>();
    for (const rule of PQC_RULES) {
      if (rule.id === "PBA-PQC-013" || matchedRuleIds.has(rule.id)) {
        continue;
      }
      for (const pattern of rule.patterns) {
        const match = pattern.exec(inspectLine);
        if (!match) {
          continue;
        }
        matchedRuleIds.add(rule.id);
        const startCol = match.index;
        const endCol = startCol + match[0].length;
        const quickFix = buildQuickFixForLine(rule, rawLine, inspectLine);
        const baseFinding: PqcFinding = {
          ruleId: rule.id,
          title: rule.title,
          filePath,
          line: lineNum,
          startCol,
          endCol,
          severity: rule.severity,
          algorithm: rule.algorithm,
          primitive: rule.primitive,
          assetType: rule.assetType,
          quantumRisk: rule.quantumRisk,
          cnsa20Status: rule.cnsa20Status,
          nistQuantumSecurityLevel: rule.nistQuantumSecurityLevel,
          nistGuidance: rule.nistGuidance,
          remediation: rule.remediation,
          cwe: rule.cwe,
          excerpt: rule.redactMatch ? REDACTED_PRIVATE_KEY_MARKER : trimExcerpt(inspectLine),
          redacted: rule.redactMatch
        };
        if (quickFix) {
          findings.push({ ...baseFinding, quickFix });
        } else {
          findings.push(baseFinding);
        }
        break;
      }
    }
  }

  findings.sort((a, b) => {
    const pathCmp = compareCodeUnits(a.filePath, b.filePath);
    if (pathCmp !== 0) {
      return pathCmp;
    }
    if (a.line !== b.line) {
      return a.line - b.line;
    }
    if (a.startCol !== b.startCol) {
      return a.startCol - b.startCol;
    }
    const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sevDiff !== 0) {
      return sevDiff;
    }
    return compareCodeUnits(a.ruleId, b.ruleId);
  });

  return {
    filePath,
    skipped: false,
    findings,
    linesScanned: lines.length,
    bytesScanned
  };
}

/**
 * Pure helper to apply a finding's quick-fix dynamically against the live source line.
 * Never returns stale precomputed line text and refuses oversized lines.
 */
export function applyQuickFixToLine(
  lineText: string,
  finding: PqcFinding,
  commentPrefix = "//"
): string | null {
  const qf = finding.quickFix;
  if (!qf) {
    return null;
  }
  const rule = PQC_RULE_BY_ID.get(finding.ruleId);
  if (qf.deterministic) {
    if (lineText.length > MAX_LINE_CHARS) {
      return null;
    }
    const replacements = rule?.quickFix?.replacements;
    if (!replacements) {
      return null;
    }
    for (const candidate of replacements) {
      if (candidate.pattern.test(lineText)) {
        const replaced = lineText.replace(candidate.pattern, candidate.replacement);
        if (replaced !== lineText) {
          return replaced;
        }
      }
    }
    return null;
  }
  if (qf.todoComment) {
    const indentMatch = /^(\s*)/.exec(lineText);
    const indent = indentMatch ? indentMatch[1] ?? "" : "";
    return `${indent}${commentPrefix} ${qf.todoComment}\n${lineText}`;
  }
  return null;
}

/**
 * Convert static scan findings into a CycloneDX 1.6 CBOM compatible with pba-cryptoscan.
 * Never echoes raw source lines into CBOM component descriptions.
 */
export function findingsToCbom(
  targetName: string,
  findings: readonly PqcFinding[],
  toolVersion = "0.1.0"
): CbomDocument {
  const components: CbomComponent[] = findings.map((f) => {
    const idHash = createHash("sha256")
      .update(`${f.filePath}|${f.line}|${f.startCol}|${f.ruleId}|${f.algorithm}`)
      .digest("hex")
      .slice(0, 16);

    const policySeverity =
      f.severity === "critical" || f.severity === "high"
        ? "fail"
        : f.severity === "medium"
          ? "warn"
          : "pass";

    const props: CbomProperty[] = [
      { name: "pba:policy_severity", value: policySeverity },
      { name: "pba:finding_path", value: `${f.filePath}:${f.line}` },
      { name: "pba:rule_id", value: f.ruleId },
      { name: "pba:nist_guidance", value: f.nistGuidance },
      { name: "pba:remediation", value: f.remediation },
      { name: "pba:cnsa20_status", value: f.cnsa20Status }
    ];
    if (f.redacted) {
      props.push({ name: "pba:redacted", value: "true" });
    }

    const safeDescription = f.redacted
      ? REDACTED_PRIVATE_KEY_MARKER
      : `${f.title} (${f.filePath}:${f.line})`;

    if (f.assetType === "related-crypto-material") {
      return {
        type: "cryptographic-asset",
        "bom-ref": `crypto-${idHash}`,
        name: f.algorithm,
        description: REDACTED_PRIVATE_KEY_MARKER,
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "private-key",
            state: "compromised"
          }
        },
        properties: props
      };
    }

    if (f.assetType === "protocol") {
      return {
        type: "cryptographic-asset",
        "bom-ref": `crypto-${idHash}`,
        name: f.algorithm,
        description: safeDescription,
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: {
            type: "tls",
            version: f.algorithm.replace(/^TLS-/i, "")
          }
        },
        properties: props
      };
    }

    return {
      type: "cryptographic-asset",
      "bom-ref": `crypto-${idHash}`,
      name: f.algorithm,
      description: safeDescription,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: f.primitive,
          nistQuantumSecurityLevel: f.nistQuantumSecurityLevel
        }
      },
      properties: props
    };
  });

  const serialHash = createHash("sha256")
    .update(`pba-cbom-diff:${toolVersion}|${targetName}|${components.length}`)
    .digest("hex");
  const serialUuid = [
    serialHash.slice(0, 8),
    serialHash.slice(8, 12),
    `5${serialHash.slice(13, 16)}`,
    `8${serialHash.slice(17, 20)}`,
    serialHash.slice(20, 32)
  ].join("-");

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      tools: {
        components: [
          {
            type: "application",
            name: "pba-cbom-diff",
            version: toolVersion,
            publisher: "PurposeBuiltAutomation"
          }
        ]
      },
      component: {
        type: "application",
        name: targetName
      }
    },
    components
  };
}
