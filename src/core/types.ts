export type CbomAssetType =
  | "algorithm"
  | "certificate"
  | "related-crypto-material"
  | "protocol";

export interface CbomProperty {
  readonly name: string;
  readonly value: string;
}

export interface CbomToolComponent {
  readonly type: string;
  readonly name: string;
  readonly version?: string;
  readonly publisher?: string;
}

export interface CbomTools {
  readonly components?: readonly CbomToolComponent[];
}

export interface CbomTargetComponent {
  readonly type?: string;
  readonly name?: string;
  readonly version?: string;
}

export interface CbomMetadata {
  readonly timestamp?: string;
  readonly tools?: CbomTools;
  readonly component?: CbomTargetComponent;
  readonly properties?: readonly CbomProperty[];
}

export interface AlgorithmProperties {
  readonly primitive?: string;
  readonly parameterSetIdentifier?: string;
  readonly executionEnvironment?: string;
  readonly cryptoFunctions?: readonly string[];
  readonly classicalSecurityLevel?: number;
  readonly nistQuantumSecurityLevel?: number;
}

export interface CertificateProperties {
  readonly subjectName?: string;
  readonly issuerName?: string;
  readonly notValidBefore?: string;
  readonly notValidAfter?: string;
  readonly signatureAlgorithmRef?: string;
  readonly subjectPublicKeyRef?: string;
  readonly certificateFormat?: string;
  readonly certificateExtension?: string;
}

export interface RelatedCryptoMaterialProperties {
  readonly type: string;
  readonly state?: string;
}

export interface ProtocolProperties {
  readonly type: string;
  readonly version?: string;
}

export interface CryptoProperties {
  readonly assetType: CbomAssetType;
  readonly algorithmProperties?: AlgorithmProperties;
  readonly certificateProperties?: CertificateProperties;
  readonly relatedCryptoMaterialProperties?: RelatedCryptoMaterialProperties;
  readonly protocolProperties?: ProtocolProperties;
  readonly oid?: string;
}

export interface CbomComponent {
  readonly type: string;
  readonly "bom-ref": string;
  readonly name: string;
  readonly description?: string;
  readonly cryptoProperties: CryptoProperties;
  readonly properties?: readonly CbomProperty[];
}

export interface CbomDocument {
  readonly bomFormat: "CycloneDX";
  readonly specVersion: "1.6";
  readonly serialNumber?: string;
  readonly version?: number;
  readonly metadata?: CbomMetadata;
  readonly components: readonly CbomComponent[];
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type QuantumRisk =
  | "quantum-broken"
  | "quantum-weakened"
  | "classical-broken"
  | "protocol-legacy"
  | "key-exposure"
  | "quantum-safe";

export type Cnsa20Status =
  | "prohibited"
  | "transition-required"
  | "approved-classical-only"
  | "compliant";

export interface QuickFixReplacement {
  readonly pattern: RegExp;
  readonly replacement: string;
}

export interface QuickFixSpec {
  readonly title: string;
  readonly deterministic: boolean;
  readonly replacements?: readonly QuickFixReplacement[];
  readonly todoComment?: string;
}

export interface PqcRule {
  readonly id: string;
  readonly title: string;
  readonly algorithm: string;
  readonly primitive: string;
  readonly assetType: CbomAssetType;
  readonly severity: Severity;
  readonly quantumRisk: QuantumRisk;
  readonly cnsa20Status: Cnsa20Status;
  readonly nistQuantumSecurityLevel: number;
  readonly classicalSecurityLevel: number;
  readonly nistGuidance: string;
  readonly remediation: string;
  readonly cwe: string;
  readonly redactMatch: boolean;
  readonly patterns: readonly RegExp[];
  readonly quickFix?: QuickFixSpec;
}

export interface FindingQuickFix {
  readonly title: string;
  readonly deterministic: boolean;
  readonly todoComment?: string;
}

export interface PqcFinding {
  readonly ruleId: string;
  readonly title: string;
  readonly filePath: string;
  readonly line: number;
  readonly startCol: number;
  readonly endCol: number;
  readonly severity: Severity;
  readonly algorithm: string;
  readonly primitive: string;
  readonly assetType: CbomAssetType;
  readonly quantumRisk: QuantumRisk;
  readonly cnsa20Status: Cnsa20Status;
  readonly nistQuantumSecurityLevel: number;
  readonly nistGuidance: string;
  readonly remediation: string;
  readonly cwe: string;
  readonly excerpt: string;
  readonly redacted: boolean;
  readonly quickFix?: FindingQuickFix;
}

export interface ScanFileResult {
  readonly filePath: string;
  readonly skipped: boolean;
  readonly skipReason?: string;
  readonly findings: readonly PqcFinding[];
  readonly linesScanned: number;
  readonly bytesScanned: number;
}

export type CbomDiffCategory =
  | "addedVulnerable"
  | "remediated"
  | "regressed"
  | "addedQuantumSafe"
  | "unchangedVulnerable"
  | "unchangedSafe";

export type RiskGrade = "pass" | "warn" | "fail";

export interface NormalizedCryptoAsset {
  readonly assetKey: string;
  readonly bomRef: string;
  readonly name: string;
  readonly assetType: CbomAssetType;
  readonly location: string;
  readonly ruleId: string;
  readonly nistQuantumSecurityLevel: number;
  readonly classicalSecurityLevel: number;
  readonly policySeverity: string;
  readonly severity: Severity;
  readonly quantumRisk: QuantumRisk;
  readonly cnsa20Status: Cnsa20Status;
  readonly hndlClass: string;
  readonly nistGuidance: string;
  readonly remediation: string;
  readonly vulnerable: boolean;
  readonly riskWeight: number;
  readonly redacted: boolean;
}

export interface CbomDiffEntry {
  readonly category: CbomDiffCategory;
  readonly assetKey: string;
  readonly name: string;
  readonly assetType: CbomAssetType;
  readonly location: string;
  readonly baseline?: NormalizedCryptoAsset;
  readonly current?: NormalizedCryptoAsset;
  readonly riskDelta: number;
  readonly summary: string;
}

export interface CbomDocumentMetaSummary {
  readonly targetName: string;
  readonly serialNumber: string;
  readonly toolName: string;
  readonly toolVersion: string;
  readonly componentCount: number;
}

export interface CbomDiffSummary {
  readonly baselineTotal: number;
  readonly currentTotal: number;
  readonly addedVulnerableCount: number;
  readonly remediatedCount: number;
  readonly regressedCount: number;
  readonly addedQuantumSafeCount: number;
  readonly unchangedVulnerableCount: number;
  readonly unchangedSafeCount: number;
  readonly baselineRiskScore: number;
  readonly currentRiskScore: number;
  readonly pqcRiskScore: number;
  readonly baselinePostureScore: number;
  readonly postureScore: number;
  readonly migrationVelocityDelta: number;
  readonly grade: RiskGrade;
}

export interface CbomDiffReport {
  readonly schemaVersion: "pba.cbom.diff.v1";
  readonly baselineMeta: CbomDocumentMetaSummary;
  readonly currentMeta: CbomDocumentMetaSummary;
  readonly summary: CbomDiffSummary;
  readonly addedVulnerable: readonly CbomDiffEntry[];
  readonly remediated: readonly CbomDiffEntry[];
  readonly regressed: readonly CbomDiffEntry[];
  readonly addedQuantumSafe: readonly CbomDiffEntry[];
  readonly unchangedVulnerable: readonly CbomDiffEntry[];
  readonly unchangedSafe: readonly CbomDiffEntry[];
  readonly entries: readonly CbomDiffEntry[];
}

export interface CbomDiffReceiptBody {
  readonly schemaVersion: "CbomDiffReceipt.v1";
  readonly toolName: string;
  readonly toolVersion: string;
  readonly baselineSha256: string;
  readonly currentSha256: string;
  readonly diffSha256: string;
  readonly summary: CbomDiffSummary;
}

export interface CbomDiffReceipt extends CbomDiffReceiptBody {
  readonly receiptSha256: string;
}

export interface ReceiptVerificationResult {
  readonly valid: boolean;
  readonly reason?: string;
}

export interface SarifMessage {
  readonly text: string;
}

export interface SarifRule {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: SarifMessage;
  readonly fullDescription?: SarifMessage;
  readonly help?: SarifMessage;
  readonly properties?: Readonly<Record<string, unknown>>;
}

export interface SarifLocation {
  readonly physicalLocation: {
    readonly artifactLocation: {
      readonly uri: string;
    };
    readonly region?: {
      readonly startLine: number;
      readonly startColumn?: number;
      readonly endColumn?: number;
    };
  };
}

export interface SarifResult {
  readonly ruleId: string;
  readonly level: "error" | "warning" | "note";
  readonly message: SarifMessage;
  readonly locations: readonly SarifLocation[];
  readonly partialFingerprints: Readonly<Record<string, string>>;
  readonly properties: Readonly<Record<string, unknown>>;
}

export interface SarifLog {
  readonly $schema: string;
  readonly version: "2.1.0";
  readonly runs: readonly [
    {
      readonly tool: {
        readonly driver: {
          readonly name: string;
          readonly version: string;
          readonly informationUri: string;
          readonly rules: readonly SarifRule[];
        };
      };
      readonly results: readonly SarifResult[];
      readonly properties?: Readonly<Record<string, unknown>>;
    }
  ];
}
