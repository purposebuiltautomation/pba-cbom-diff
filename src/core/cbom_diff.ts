import {
  compareCodeUnits,
  DEFAULT_MAX_JSON_DEPTH,
  isPlainRecord,
  parseSafeJson,
  SafeJsonError
} from "./safe_json";
import type {
  AlgorithmProperties,
  CbomAssetType,
  CbomComponent,
  CbomDiffCategory,
  CbomDiffEntry,
  CbomDiffReport,
  CbomDiffSummary,
  CbomDocument,
  CbomDocumentMetaSummary,
  CbomMetadata,
  CbomProperty,
  CertificateProperties,
  Cnsa20Status,
  CryptoProperties,
  NormalizedCryptoAsset,
  ProtocolProperties,
  QuantumRisk,
  RelatedCryptoMaterialProperties,
  RiskGrade,
  Severity
} from "./types";

export const MAX_CBOM_BYTES = 5 * 1024 * 1024; // 5 MiB
export const MAX_CBOM_COMPONENTS = 10_000;

const VALID_ASSET_TYPES = new Set<CbomAssetType>([
  "algorithm",
  "certificate",
  "related-crypto-material",
  "protocol"
]);

export class CbomValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CbomValidationError";
  }
}

function parseProperties(raw: unknown): readonly CbomProperty[] | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (!Array.isArray(raw)) {
    throw new CbomValidationError("CycloneDX properties must be an array.");
  }
  const out: CbomProperty[] = [];
  for (const item of raw) {
    if (!isPlainRecord(item) || typeof item["name"] !== "string" || typeof item["value"] !== "string") {
      throw new CbomValidationError("Each CycloneDX property must have string name and value.");
    }
    out.push({ name: item["name"], value: item["value"] });
  }
  return out;
}

function parseAlgorithmProperties(raw: unknown): AlgorithmProperties {
  if (!isPlainRecord(raw)) {
    throw new CbomValidationError("algorithmProperties must be an object.");
  }
  let nistQuantumSecurityLevel: number | undefined;
  if (raw["nistQuantumSecurityLevel"] !== undefined) {
    if (
      typeof raw["nistQuantumSecurityLevel"] !== "number" ||
      !Number.isInteger(raw["nistQuantumSecurityLevel"]) ||
      raw["nistQuantumSecurityLevel"] < 0 ||
      raw["nistQuantumSecurityLevel"] > 5
    ) {
      throw new CbomValidationError("algorithmProperties.nistQuantumSecurityLevel must be an integer 0..5.");
    }
    nistQuantumSecurityLevel = raw["nistQuantumSecurityLevel"];
  }
  let classicalSecurityLevel: number | undefined;
  if (raw["classicalSecurityLevel"] !== undefined) {
    if (
      typeof raw["classicalSecurityLevel"] !== "number" ||
      !Number.isFinite(raw["classicalSecurityLevel"]) ||
      raw["classicalSecurityLevel"] < 0
    ) {
      throw new CbomValidationError("algorithmProperties.classicalSecurityLevel must be a non-negative number.");
    }
    classicalSecurityLevel = raw["classicalSecurityLevel"];
  }
  let cryptoFunctions: readonly string[] | undefined;
  if (raw["cryptoFunctions"] !== undefined) {
    if (!Array.isArray(raw["cryptoFunctions"]) || !raw["cryptoFunctions"].every((v) => typeof v === "string")) {
      throw new CbomValidationError("algorithmProperties.cryptoFunctions must be a string array.");
    }
    cryptoFunctions = [...raw["cryptoFunctions"]];
  }

  return {
    ...(typeof raw["primitive"] === "string" ? { primitive: raw["primitive"] } : {}),
    ...(typeof raw["parameterSetIdentifier"] === "string"
      ? { parameterSetIdentifier: raw["parameterSetIdentifier"] }
      : {}),
    ...(typeof raw["executionEnvironment"] === "string"
      ? { executionEnvironment: raw["executionEnvironment"] }
      : {}),
    ...(cryptoFunctions ? { cryptoFunctions } : {}),
    ...(classicalSecurityLevel !== undefined ? { classicalSecurityLevel } : {}),
    ...(nistQuantumSecurityLevel !== undefined ? { nistQuantumSecurityLevel } : {})
  };
}

function parseCertificateProperties(raw: unknown): CertificateProperties {
  if (!isPlainRecord(raw)) {
    throw new CbomValidationError("certificateProperties must be an object.");
  }
  return {
    ...(typeof raw["subjectName"] === "string" ? { subjectName: raw["subjectName"] } : {}),
    ...(typeof raw["issuerName"] === "string" ? { issuerName: raw["issuerName"] } : {}),
    ...(typeof raw["notValidBefore"] === "string" ? { notValidBefore: raw["notValidBefore"] } : {}),
    ...(typeof raw["notValidAfter"] === "string" ? { notValidAfter: raw["notValidAfter"] } : {}),
    ...(typeof raw["signatureAlgorithmRef"] === "string"
      ? { signatureAlgorithmRef: raw["signatureAlgorithmRef"] }
      : {}),
    ...(typeof raw["subjectPublicKeyRef"] === "string"
      ? { subjectPublicKeyRef: raw["subjectPublicKeyRef"] }
      : {}),
    ...(typeof raw["certificateFormat"] === "string"
      ? { certificateFormat: raw["certificateFormat"] }
      : {}),
    ...(typeof raw["certificateExtension"] === "string"
      ? { certificateExtension: raw["certificateExtension"] }
      : {})
  };
}

function parseRelatedMaterialProperties(raw: unknown): RelatedCryptoMaterialProperties {
  if (!isPlainRecord(raw) || typeof raw["type"] !== "string" || raw["type"].trim() === "") {
    throw new CbomValidationError("relatedCryptoMaterialProperties.type must be a non-empty string.");
  }
  return {
    type: raw["type"],
    ...(typeof raw["state"] === "string" ? { state: raw["state"] } : {})
  };
}

function parseProtocolProperties(raw: unknown): ProtocolProperties {
  if (!isPlainRecord(raw) || typeof raw["type"] !== "string" || raw["type"].trim() === "") {
    throw new CbomValidationError("protocolProperties.type must be a non-empty string.");
  }
  return {
    type: raw["type"],
    ...(typeof raw["version"] === "string" ? { version: raw["version"] } : {})
  };
}

function parseCryptoProperties(raw: unknown, index: number): CryptoProperties {
  if (!isPlainRecord(raw)) {
    throw new CbomValidationError(`components[${index}].cryptoProperties must be an object.`);
  }
  const assetType = raw["assetType"];
  if (typeof assetType !== "string" || !VALID_ASSET_TYPES.has(assetType as CbomAssetType)) {
    throw new CbomValidationError(
      `components[${index}].cryptoProperties.assetType must be one of algorithm, certificate, related-crypto-material, protocol.`
    );
  }
  return {
    assetType: assetType as CbomAssetType,
    ...(raw["algorithmProperties"] !== undefined
      ? { algorithmProperties: parseAlgorithmProperties(raw["algorithmProperties"]) }
      : {}),
    ...(raw["certificateProperties"] !== undefined
      ? { certificateProperties: parseCertificateProperties(raw["certificateProperties"]) }
      : {}),
    ...(raw["relatedCryptoMaterialProperties"] !== undefined
      ? {
          relatedCryptoMaterialProperties: parseRelatedMaterialProperties(
            raw["relatedCryptoMaterialProperties"]
          )
        }
      : {}),
    ...(raw["protocolProperties"] !== undefined
      ? { protocolProperties: parseProtocolProperties(raw["protocolProperties"]) }
      : {}),
    ...(typeof raw["oid"] === "string" ? { oid: raw["oid"] } : {})
  };
}

function parseMetadata(raw: unknown): CbomMetadata | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (!isPlainRecord(raw)) {
    throw new CbomValidationError("metadata must be an object.");
  }
  const props = parseProperties(raw["properties"]);
  let component: CbomMetadata["component"];
  if (raw["component"] !== undefined) {
    if (!isPlainRecord(raw["component"])) {
      throw new CbomValidationError("metadata.component must be an object.");
    }
    component = {
      ...(typeof raw["component"]["type"] === "string" ? { type: raw["component"]["type"] } : {}),
      ...(typeof raw["component"]["name"] === "string" ? { name: raw["component"]["name"] } : {}),
      ...(typeof raw["component"]["version"] === "string"
        ? { version: raw["component"]["version"] }
        : {})
    };
  }
  let tools: CbomMetadata["tools"];
  if (raw["tools"] !== undefined && isPlainRecord(raw["tools"])) {
    const rawComps = raw["tools"]["components"];
    if (Array.isArray(rawComps)) {
      const comps = rawComps
        .filter((c): c is Record<string, unknown> => isPlainRecord(c))
        .map((c) => ({
          type: typeof c["type"] === "string" ? c["type"] : "application",
          name: typeof c["name"] === "string" ? c["name"] : "unknown",
          ...(typeof c["version"] === "string" ? { version: c["version"] } : {}),
          ...(typeof c["publisher"] === "string" ? { publisher: c["publisher"] } : {})
        }));
      tools = { components: comps };
    }
  }
  return {
    ...(typeof raw["timestamp"] === "string" ? { timestamp: raw["timestamp"] } : {}),
    ...(tools ? { tools } : {}),
    ...(component ? { component } : {}),
    ...(props ? { properties: props } : {})
  };
}

/**
 * Parse and fail-closed validate a CycloneDX 1.6 CBOM JSON document.
 */
export function parseCbomJson(rawJson: string): CbomDocument {
  let parsed: unknown;
  try {
    parsed = parseSafeJson(rawJson, MAX_CBOM_BYTES, DEFAULT_MAX_JSON_DEPTH);
  } catch (err) {
    if (err instanceof SafeJsonError) {
      throw new CbomValidationError(err.message);
    }
    throw new CbomValidationError(
      `Invalid CBOM JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (!isPlainRecord(parsed)) {
    throw new CbomValidationError("CycloneDX CBOM root must be a JSON object.");
  }
  if (parsed["bomFormat"] !== "CycloneDX") {
    throw new CbomValidationError(
      `Unsupported bomFormat "${String(parsed["bomFormat"])}"; expected "CycloneDX".`
    );
  }
  if (parsed["specVersion"] !== "1.6") {
    throw new CbomValidationError(
      `Unsupported specVersion "${String(parsed["specVersion"])}"; expected "1.6".`
    );
  }
  if (!Array.isArray(parsed["components"])) {
    throw new CbomValidationError("CycloneDX CBOM requires a components array.");
  }
  if (parsed["components"].length > MAX_CBOM_COMPONENTS) {
    throw new CbomValidationError(
      `CycloneDX CBOM exceeds ${MAX_CBOM_COMPONENTS} component limit (${parsed["components"].length}).`
    );
  }

  const components: CbomComponent[] = [];
  for (let i = 0; i < parsed["components"].length; i += 1) {
    const rawComp = parsed["components"][i];
    if (!isPlainRecord(rawComp)) {
      throw new CbomValidationError(`components[${i}] must be an object.`);
    }
    if (typeof rawComp["name"] !== "string" || rawComp["name"].trim() === "") {
      throw new CbomValidationError(`components[${i}].name must be a non-empty string.`);
    }
    const compType = typeof rawComp["type"] === "string" ? rawComp["type"] : "cryptographic-asset";
    const bomRef =
      typeof rawComp["bom-ref"] === "string" && rawComp["bom-ref"].trim() !== ""
        ? rawComp["bom-ref"]
        : `component-${i}`;
    const cryptoProperties = parseCryptoProperties(rawComp["cryptoProperties"], i);
    const props = parseProperties(rawComp["properties"]);

    components.push({
      type: compType,
      "bom-ref": bomRef,
      name: rawComp["name"].trim(),
      ...(typeof rawComp["description"] === "string" ? { description: rawComp["description"] } : {}),
      cryptoProperties,
      ...(props ? { properties: props } : {})
    });
  }

  const metadata = parseMetadata(parsed["metadata"]);
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    ...(typeof parsed["serialNumber"] === "string" ? { serialNumber: parsed["serialNumber"] } : {}),
    ...(typeof parsed["version"] === "number" && Number.isInteger(parsed["version"])
      ? { version: parsed["version"] }
      : {}),
    ...(metadata ? { metadata } : {}),
    components
  };
}

function propLookup(props: readonly CbomProperty[] | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!props) {
    return map;
  }
  for (const p of props) {
    map.set(p.name, p.value);
  }
  return map;
}

function classifyComponentRisk(comp: CbomComponent, propMap: Map<string, string>): {
  readonly vulnerable: boolean;
  readonly severity: Severity;
  readonly riskWeight: number;
  readonly quantumRisk: QuantumRisk;
  readonly cnsa20Status: Cnsa20Status;
  readonly nistQuantumSecurityLevel: number;
  readonly classicalSecurityLevel: number;
} {
  const upperName = comp.name.toUpperCase();
  const cp = comp.cryptoProperties;
  const policySev = (propMap.get("pba:policy_severity") ?? "").toLowerCase();
  const certExpired = (propMap.get("pba:cert_expired") ?? "").toLowerCase() === "true";

  // 1. Related crypto material (private keys / keystores)
  if (cp.assetType === "related-crypto-material") {
    const matType = (cp.relatedCryptoMaterialProperties?.type ?? "other").toLowerCase();
    const state = (cp.relatedCryptoMaterialProperties?.state ?? "").toLowerCase();
    if (matType === "private-key" || state === "compromised" || policySev === "fail") {
      return {
        vulnerable: true,
        severity: "critical",
        riskWeight: 25,
        quantumRisk: "key-exposure",
        cnsa20Status: "prohibited",
        nistQuantumSecurityLevel: 0,
        classicalSecurityLevel: 0
      };
    }
    return {
      vulnerable: true,
      severity: "medium",
      riskWeight: 8,
      quantumRisk: "key-exposure",
      cnsa20Status: "transition-required",
      nistQuantumSecurityLevel: 0,
      classicalSecurityLevel: 0
    };
  }

  // 2. Protocol assets (TLS 1.0/1.1/1.2/1.3)
  if (cp.assetType === "protocol") {
    const version = (cp.protocolProperties?.version ?? "").trim();
    if (version === "1.0" || version === "1.1" || upperName.includes("TLS-1.0") || upperName.includes("TLS-1.1")) {
      return {
        vulnerable: true,
        severity: "high",
        riskWeight: 18,
        quantumRisk: "protocol-legacy",
        cnsa20Status: "prohibited",
        nistQuantumSecurityLevel: 0,
        classicalSecurityLevel: 80
      };
    }
    if (version === "1.2" || upperName.includes("TLS-1.2")) {
      const isWarn = policySev === "fail" || policySev === "warn";
      return {
        vulnerable: isWarn,
        severity: isWarn ? "medium" : "low",
        riskWeight: isWarn ? 8 : 0,
        quantumRisk: isWarn ? "quantum-weakened" : "quantum-safe",
        cnsa20Status: isWarn ? "transition-required" : "approved-classical-only",
        nistQuantumSecurityLevel: 0,
        classicalSecurityLevel: 128
      };
    }
    if (version === "1.3" || upperName.includes("TLS-1.3")) {
      return {
        vulnerable: false,
        severity: "info",
        riskWeight: 0,
        quantumRisk: "quantum-safe",
        cnsa20Status: "compliant",
        nistQuantumSecurityLevel: 3,
        classicalSecurityLevel: 192
      };
    }
  }

  // 3. Certificate assets
  if (cp.assetType === "certificate") {
    const isPqcCert =
      upperName.includes("ML-DSA") ||
      upperName.includes("SLH-DSA") ||
      upperName.includes("LMS") ||
      upperName.includes("XMSS");
    if (certExpired) {
      return {
        vulnerable: true,
        severity: "critical",
        riskWeight: 25,
        quantumRisk: "classical-broken",
        cnsa20Status: "prohibited",
        nistQuantumSecurityLevel: 0,
        classicalSecurityLevel: 0
      };
    }
    if (isPqcCert && policySev !== "fail") {
      return {
        vulnerable: false,
        severity: "info",
        riskWeight: 0,
        quantumRisk: "quantum-safe",
        cnsa20Status: "compliant",
        nistQuantumSecurityLevel: 3,
        classicalSecurityLevel: 192
      };
    }
    const isWeakCert = upperName.includes("RSA-1024") || upperName.includes("SHA-1") || upperName.includes("MD5");
    return {
      vulnerable: true,
      severity: isWeakCert ? "critical" : "high",
      riskWeight: isWeakCert ? 25 : 18,
      quantumRisk: isWeakCert ? "classical-broken" : "quantum-broken",
      cnsa20Status: isWeakCert ? "prohibited" : "transition-required",
      nistQuantumSecurityLevel: 0,
      classicalSecurityLevel: isWeakCert ? 80 : 112
    };
  }

  // 4. Algorithm assets
  const algoProps = cp.algorithmProperties;
  const nistQsl = algoProps?.nistQuantumSecurityLevel ?? inferNistQuantumSecurityLevel(upperName);
  const classicalBits = algoProps?.classicalSecurityLevel ?? 0;

  const isClassicalBrokenCritical =
    upperName === "MD5" ||
    upperName === "DES" ||
    upperName === "3DES" ||
    upperName === "RC4" ||
    upperName === "DSA" ||
    upperName.includes("RSA-1024");

  if (isClassicalBrokenCritical) {
    return {
      vulnerable: true,
      severity: "critical",
      riskWeight: 25,
      quantumRisk: "classical-broken",
      cnsa20Status: "prohibited",
      nistQuantumSecurityLevel: 0,
      classicalSecurityLevel: classicalBits
    };
  }

  const isClassicalBrokenHigh =
    upperName === "SHA-1" ||
    upperName === "SHA1" ||
    upperName.includes("ECB") ||
    upperName.includes("PKCS1V15");

  if (isClassicalBrokenHigh) {
    return {
      vulnerable: true,
      severity: "high",
      riskWeight: 18,
      quantumRisk: "classical-broken",
      cnsa20Status: "prohibited",
      nistQuantumSecurityLevel: 0,
      classicalSecurityLevel: classicalBits
    };
  }

  const isQuantumSafeNamed =
    upperName.includes("ML-KEM") ||
    upperName.includes("ML-DSA") ||
    upperName.includes("SLH-DSA") ||
    upperName.includes("X25519MLKEM") ||
    upperName === "AES-256-GCM" ||
    upperName === "SHA-384" ||
    upperName === "SHA-512" ||
    upperName === "SHA3-384" ||
    upperName === "SHA3-512";

  if ((isQuantumSafeNamed || nistQsl >= 3) && policySev !== "fail") {
    return {
      vulnerable: false,
      severity: "info",
      riskWeight: 0,
      quantumRisk: "quantum-safe",
      cnsa20Status: "compliant",
      nistQuantumSecurityLevel: Math.max(3, nistQsl),
      classicalSecurityLevel: Math.max(192, classicalBits)
    };
  }

  // SHA-256 (QSL 1): safe unless explicitly failed by policy
  if (upperName === "SHA-256" && policySev !== "fail" && policySev !== "warn") {
    return {
      vulnerable: false,
      severity: "info",
      riskWeight: 0,
      quantumRisk: "quantum-safe",
      cnsa20Status: "approved-classical-only",
      nistQuantumSecurityLevel: Math.max(1, nistQsl),
      classicalSecurityLevel: Math.max(128, classicalBits)
    };
  }

  // AES-128 or explicit warn with QSL >= 1
  if (upperName.includes("AES-128") || (nistQsl >= 1 && (policySev === "warn" || policySev === "fail"))) {
    return {
      vulnerable: true,
      severity: "medium",
      riskWeight: 8,
      quantumRisk: "quantum-weakened",
      cnsa20Status: "approved-classical-only",
      nistQuantumSecurityLevel: Math.max(1, nistQsl),
      classicalSecurityLevel: Math.max(128, classicalBits)
    };
  }

  // Quantum-broken asymmetric algorithms (RSA-2048+, ECDSA, Ed25519, DH, etc.) or QSL == 0
  if (
    nistQsl === 0 ||
    upperName.startsWith("RSA") ||
    upperName.includes("ECDSA") ||
    upperName.includes("ECDH") ||
    upperName.includes("ED25519") ||
    upperName.startsWith("DH") ||
    policySev === "fail"
  ) {
    return {
      vulnerable: true,
      severity: "high",
      riskWeight: 18,
      quantumRisk: "quantum-broken",
      cnsa20Status: "transition-required",
      nistQuantumSecurityLevel: 0,
      classicalSecurityLevel: classicalBits
    };
  }

  return {
    vulnerable: false,
    severity: "info",
    riskWeight: 0,
    quantumRisk: "quantum-safe",
    cnsa20Status: "compliant",
    nistQuantumSecurityLevel: nistQsl,
    classicalSecurityLevel: classicalBits
  };
}

function inferNistQuantumSecurityLevel(upperName: string): number {
  if (
    upperName === "AES-256-GCM" ||
    upperName === "SHA-512" ||
    upperName === "ML-KEM-1024" ||
    upperName === "ML-DSA-87" ||
    upperName.startsWith("SLH-DSA")
  ) {
    return 5;
  }
  if (
    upperName === "SHA-384" ||
    upperName === "ML-KEM-768" ||
    upperName === "X25519MLKEM768" ||
    upperName === "ML-DSA" ||
    upperName === "ML-DSA-65"
  ) {
    return 3;
  }
  if (upperName === "AES-128-GCM" || upperName === "SHA-256") {
    return 1;
  }
  return 0;
}

function normalizeComponents(doc: CbomDocument): readonly NormalizedCryptoAsset[] {
  const seenKeyCounts = new Map<string, number>();
  const assets: NormalizedCryptoAsset[] = [];

  for (const comp of doc.components) {
    const propMap = propLookup(comp.properties);
    const findingPath = (propMap.get("pba:finding_path") ?? "").trim();
    const location = findingPath || comp["bom-ref"];
    const baseKey = findingPath
      ? `${comp.cryptoProperties.assetType}|${findingPath}`
      : `${comp.cryptoProperties.assetType}|${comp["bom-ref"]}`;

    const count = seenKeyCounts.get(baseKey) ?? 0;
    seenKeyCounts.set(baseKey, count + 1);
    const assetKey = count === 0 ? baseKey : `${baseKey}#${count}`;

    const risk = classifyComponentRisk(comp, propMap);
    const ruleId = propMap.get("pba:rule_id") ?? `CBOM-${comp.cryptoProperties.assetType.toUpperCase()}`;
    const policySeverity = propMap.get("pba:policy_severity") ?? (risk.vulnerable ? "fail" : "pass");
    const hndlClass = propMap.get("pba:hndl_class") ?? (risk.quantumRisk === "quantum-broken" ? "HNDL-HIGH" : "STANDARD");
    const nistGuidance = propMap.get("pba:nist_guidance") ?? defaultNistGuidance(risk.quantumRisk);
    const remediation = propMap.get("pba:remediation") ?? defaultRemediation(risk.quantumRisk);
    const redacted = propMap.get("pba:redacted") === "true";

    assets.push({
      assetKey,
      bomRef: comp["bom-ref"],
      name: comp.name,
      assetType: comp.cryptoProperties.assetType,
      location,
      ruleId,
      nistQuantumSecurityLevel: risk.nistQuantumSecurityLevel,
      classicalSecurityLevel: risk.classicalSecurityLevel,
      policySeverity,
      severity: risk.severity,
      quantumRisk: risk.quantumRisk,
      cnsa20Status: risk.cnsa20Status,
      hndlClass,
      nistGuidance,
      remediation,
      vulnerable: risk.vulnerable,
      riskWeight: risk.riskWeight,
      redacted
    });
  }

  assets.sort((a, b) => compareCodeUnits(a.assetKey, b.assetKey));
  return assets;
}

function defaultNistGuidance(risk: QuantumRisk): string {
  switch (risk) {
    case "quantum-broken":
      return "Migrate to NIST FIPS 203 (ML-KEM) or FIPS 204 (ML-DSA) per NIST IR 8547.";
    case "quantum-weakened":
      return "Upgrade to CNSA 2.0 compliant AES-256-GCM or SHA-384/512.";
    case "classical-broken":
      return "Disallowed by NIST SP 800-131A; replace immediately.";
    case "protocol-legacy":
      return "RFC 8996 deprecates TLS 1.0/1.1; enforce TLS 1.3.";
    case "key-exposure":
      return "Rotate exposed private key and move to Vault/KMS SecretRef.";
    case "quantum-safe":
      return "Aligned with NIST PQC / CNSA 2.0 baseline.";
  }
}

function defaultRemediation(risk: QuantumRisk): string {
  switch (risk) {
    case "quantum-broken":
      return "Replace with ML-KEM-768/1024, X25519MLKEM768, or ML-DSA-65/87.";
    case "quantum-weakened":
      return "Upgrade key length to 256-bit symmetric or SHA-384/512.";
    case "classical-broken":
      return "Migrate to AES-256-GCM, SHA-384, or FIPS 203/204 algorithms.";
    case "protocol-legacy":
      return "Set minimum TLS version to TLS 1.3.";
    case "key-exposure":
      return "Remove key from repository and rotate credentials.";
    case "quantum-safe":
      return "No remediation required.";
  }
}

function extractMetaSummary(doc: CbomDocument): CbomDocumentMetaSummary {
  const firstTool = doc.metadata?.tools?.components?.[0];
  return {
    targetName: doc.metadata?.component?.name ?? "unknown-target",
    serialNumber: doc.serialNumber ?? "unspecified",
    toolName: firstTool?.name ?? "unknown-tool",
    toolVersion: firstTool?.version ?? "0.0.0",
    componentCount: doc.components.length
  };
}

/**
 * Deterministic 0..100 PQC Risk Score and 0..100 Posture Score.
 */
export function computeRiskAndPostureScores(assets: readonly NormalizedCryptoAsset[]): {
  readonly riskScore: number;
  readonly postureScore: number;
} {
  if (assets.length === 0) {
    return { riskScore: 0, postureScore: 100 };
  }
  let totalWeight = 0;
  let criticalCount = 0;
  let highCount = 0;
  for (const a of assets) {
    totalWeight += a.riskWeight;
    if (a.vulnerable) {
      if (a.severity === "critical") {
        criticalCount += 1;
      } else if (a.severity === "high") {
        highCount += 1;
      }
    }
  }
  if (totalWeight === 0) {
    return { riskScore: 0, postureScore: 100 };
  }
  const maxPossible = assets.length * 25;
  const densityScore = (totalWeight / maxPossible) * 85;
  const pressureBoost = Math.min(15, criticalCount * 7 + highCount * 3);
  const riskScore = Math.min(100, Math.max(1, Math.round(densityScore + pressureBoost)));
  return {
    riskScore,
    postureScore: 100 - riskScore
  };
}

const CATEGORY_ORDER: Readonly<Record<CbomDiffCategory, number>> = {
  regressed: 0,
  addedVulnerable: 1,
  unchangedVulnerable: 2,
  remediated: 3,
  addedQuantumSafe: 4,
  unchangedSafe: 5
};

/**
 * Deterministically diff a baseline CycloneDX 1.6 CBOM against a current CycloneDX 1.6 CBOM.
 */
export function diffCboms(baseline: CbomDocument, current: CbomDocument): CbomDiffReport {
  const baselineAssets = normalizeComponents(baseline);
  const currentAssets = normalizeComponents(current);

  const baselineMap = new Map<string, NormalizedCryptoAsset>(
    baselineAssets.map((asset) => [asset.assetKey, asset])
  );
  const currentMap = new Map<string, NormalizedCryptoAsset>(
    currentAssets.map((asset) => [asset.assetKey, asset])
  );

  const allKeys = Array.from(new Set([...baselineMap.keys(), ...currentMap.keys()])).sort(
    compareCodeUnits
  );

  const addedVulnerable: CbomDiffEntry[] = [];
  const remediated: CbomDiffEntry[] = [];
  const regressed: CbomDiffEntry[] = [];
  const addedQuantumSafe: CbomDiffEntry[] = [];
  const unchangedVulnerable: CbomDiffEntry[] = [];
  const unchangedSafe: CbomDiffEntry[] = [];

  for (const key of allKeys) {
    const base = baselineMap.get(key);
    const curr = currentMap.get(key);

    if (!base && curr) {
      if (curr.vulnerable) {
        addedVulnerable.push({
          category: "addedVulnerable",
          assetKey: key,
          name: curr.name,
          assetType: curr.assetType,
          location: curr.location,
          current: curr,
          riskDelta: curr.riskWeight,
          summary: `New vulnerable asset introduced: ${curr.name} (${curr.quantumRisk}, QSL ${curr.nistQuantumSecurityLevel})`
        });
      } else {
        addedQuantumSafe.push({
          category: "addedQuantumSafe",
          assetKey: key,
          name: curr.name,
          assetType: curr.assetType,
          location: curr.location,
          current: curr,
          riskDelta: 0,
          summary: `New quantum-safe asset adopted: ${curr.name} (QSL ${curr.nistQuantumSecurityLevel})`
        });
      }
      continue;
    }

    if (base && !curr) {
      if (base.vulnerable) {
        remediated.push({
          category: "remediated",
          assetKey: key,
          name: base.name,
          assetType: base.assetType,
          location: base.location,
          baseline: base,
          riskDelta: -base.riskWeight,
          summary: `Remediated by removal: ${base.name} removed from current CBOM`
        });
      } else {
        // Removal of a previously safe asset is tracked neutrally unless replaced by vulnerable.
        unchangedSafe.push({
          category: "unchangedSafe",
          assetKey: key,
          name: base.name,
          assetType: base.assetType,
          location: base.location,
          baseline: base,
          riskDelta: 0,
          summary: `Quantum-safe asset retired: ${base.name}`
        });
      }
      continue;
    }

    if (base && curr) {
      const riskDelta = curr.riskWeight - base.riskWeight;
      if (base.vulnerable && !curr.vulnerable) {
        remediated.push({
          category: "remediated",
          assetKey: key,
          name: `${base.name} -> ${curr.name}`,
          assetType: curr.assetType,
          location: curr.location,
          baseline: base,
          current: curr,
          riskDelta,
          summary: `Upgraded ${base.name} (QSL ${base.nistQuantumSecurityLevel}) to quantum-safe ${curr.name} (QSL ${curr.nistQuantumSecurityLevel})`
        });
      } else if (!base.vulnerable && curr.vulnerable) {
        regressed.push({
          category: "regressed",
          assetKey: key,
          name: `${base.name} -> ${curr.name}`,
          assetType: curr.assetType,
          location: curr.location,
          baseline: base,
          current: curr,
          riskDelta,
          summary: `Security regression: downgraded ${base.name} to vulnerable ${curr.name} (${curr.quantumRisk})`
        });
      } else if (base.vulnerable && curr.vulnerable) {
        if (riskDelta > 0) {
          regressed.push({
            category: "regressed",
            assetKey: key,
            name: `${base.name} -> ${curr.name}`,
            assetType: curr.assetType,
            location: curr.location,
            baseline: base,
            current: curr,
            riskDelta,
            summary: `Severity regression: ${base.name} degraded to higher-risk ${curr.name}`
          });
        } else if (riskDelta < 0) {
          remediated.push({
            category: "remediated",
            assetKey: key,
            name: `${base.name} -> ${curr.name}`,
            assetType: curr.assetType,
            location: curr.location,
            baseline: base,
            current: curr,
            riskDelta,
            summary: `Partial risk reduction: ${base.name} improved to ${curr.name}`
          });
        } else {
          unchangedVulnerable.push({
            category: "unchangedVulnerable",
            assetKey: key,
            name: curr.name,
            assetType: curr.assetType,
            location: curr.location,
            baseline: base,
            current: curr,
            riskDelta: 0,
            summary: `Persisting vulnerable asset: ${curr.name} (${curr.quantumRisk}, QSL ${curr.nistQuantumSecurityLevel})`
          });
        }
      } else {
        unchangedSafe.push({
          category: "unchangedSafe",
          assetKey: key,
          name: base.name === curr.name ? curr.name : `${base.name} -> ${curr.name}`,
          assetType: curr.assetType,
          location: curr.location,
          baseline: base,
          current: curr,
          riskDelta: 0,
          summary: `Quantum-safe posture maintained: ${curr.name} (QSL ${curr.nistQuantumSecurityLevel})`
        });
      }
    }
  }

  const entries: CbomDiffEntry[] = [
    ...regressed,
    ...addedVulnerable,
    ...unchangedVulnerable,
    ...remediated,
    ...addedQuantumSafe,
    ...unchangedSafe
  ].sort((a, b) => {
    const catDiff = CATEGORY_ORDER[a.category] - CATEGORY_ORDER[b.category];
    if (catDiff !== 0) {
      return catDiff;
    }
    return compareCodeUnits(a.assetKey, b.assetKey);
  });

  const baseScores = computeRiskAndPostureScores(baselineAssets);
  const currScores = computeRiskAndPostureScores(currentAssets);
  const migrationVelocityDelta = currScores.postureScore - baseScores.postureScore;
  const hasCriticalKeyExposure = currentAssets.some(
    (a) => a.vulnerable && a.quantumRisk === "key-exposure"
  );

  let grade: RiskGrade = "pass";
  if (addedVulnerable.length > 0 || regressed.length > 0 || hasCriticalKeyExposure) {
    grade = "fail";
  } else if (unchangedVulnerable.length > 0 || currScores.riskScore >= 25) {
    grade = "warn";
  }

  const summary: CbomDiffSummary = {
    baselineTotal: baselineAssets.length,
    currentTotal: currentAssets.length,
    addedVulnerableCount: addedVulnerable.length,
    remediatedCount: remediated.length,
    regressedCount: regressed.length,
    addedQuantumSafeCount: addedQuantumSafe.length,
    unchangedVulnerableCount: unchangedVulnerable.length,
    unchangedSafeCount: unchangedSafe.length,
    baselineRiskScore: baseScores.riskScore,
    currentRiskScore: currScores.riskScore,
    pqcRiskScore: currScores.riskScore,
    baselinePostureScore: baseScores.postureScore,
    postureScore: currScores.postureScore,
    migrationVelocityDelta,
    grade
  };

  return {
    schemaVersion: "pba.cbom.diff.v1",
    baselineMeta: extractMetaSummary(baseline),
    currentMeta: extractMetaSummary(current),
    summary,
    addedVulnerable,
    remediated,
    regressed,
    addedQuantumSafe,
    unchangedVulnerable,
    unchangedSafe,
    entries
  };
}
