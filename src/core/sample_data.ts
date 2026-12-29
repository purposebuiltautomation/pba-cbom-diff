import type { CbomDocument } from "./types";

/**
 * Bundled realistic CycloneDX 1.6 baseline CBOM compatible with pba-cryptoscan.
 */
export const SAMPLE_BASELINE_CBOM: CbomDocument = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: "urn:uuid:11111111-2222-5333-8444-555555555551",
  version: 1,
  metadata: {
    tools: {
      components: [
        {
          type: "application",
          name: "pba-cryptoscan",
          version: "0.1.0",
          publisher: "PurposeBuiltAutomation"
        }
      ]
    },
    component: {
      type: "application",
      name: "acme-payments-gateway"
    }
  },
  components: [
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-base-rsa2048",
      name: "RSA-2048",
      description: "rsa.GenerateKey(rand.Reader, 2048)",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "2048",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["keygen", "sign", "verify"],
          classicalSecurityLevel: 112,
          nistQuantumSecurityLevel: 0
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "fail" },
        { name: "pba:hndl_class", value: "HNDL-HIGH" },
        { name: "pba:finding_path", value: "services/auth/jwt_signer.go:42" },
        { name: "pba:rule_id", value: "PBA-PQC-002" },
        { name: "pba:nist_guidance", value: "Migrate RSA-2048 signatures to ML-DSA-65/87 (FIPS 204)." },
        { name: "pba:remediation", value: "Adopt ML-DSA-65 for token signing." }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-base-md5",
      name: "MD5",
      description: "crypto.createHash('md5')",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "hash",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["digest"],
          classicalSecurityLevel: 0,
          nistQuantumSecurityLevel: 0
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "fail" },
        { name: "pba:hndl_class", value: "CLASSICAL-BROKEN" },
        { name: "pba:finding_path", value: "services/ledger/checksum.ts:19" },
        { name: "pba:rule_id", value: "PBA-PQC-006" },
        { name: "pba:nist_guidance", value: "MD5 is collision-broken; migrate to SHA-384 or SHA-256." },
        { name: "pba:remediation", value: "Replace MD5 with SHA-384." }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-base-tls10",
      name: "TLS-1.0",
      description: "ssl_protocols TLSv1 TLSv1.1;",
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: {
          type: "tls",
          version: "1.0"
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "fail" },
        { name: "pba:finding_path", value: "deploy/nginx/edge_gateway.conf:27" },
        { name: "pba:rule_id", value: "PBA-PQC-011" },
        { name: "pba:nist_guidance", value: "RFC 8996 deprecates TLS 1.0/1.1; enforce TLS 1.3." },
        { name: "pba:remediation", value: "Set ssl_protocols TLSv1.3;" }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-base-ecdsa",
      name: "ECDSA-P256",
      description: "elliptic.P256()",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "256",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["keygen", "sign", "verify"],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "fail" },
        { name: "pba:hndl_class", value: "HNDL-HIGH" },
        { name: "pba:finding_path", value: "services/webhooks/verify_signature.go:88" },
        { name: "pba:rule_id", value: "PBA-PQC-003" },
        { name: "pba:nist_guidance", value: "ECDSA is vulnerable to Shor's algorithm; plan ML-DSA migration." },
        { name: "pba:remediation", value: "Transition webhook verification to ML-DSA-65 (FIPS 204)." }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-base-aes256",
      name: "AES-256-GCM",
      description: "cipher.NewGCM(block)",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "ae",
          parameterSetIdentifier: "256",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["encrypt", "decrypt"],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "pass" },
        { name: "pba:finding_path", value: "services/vault/envelope_cipher.go:34" },
        { name: "pba:rule_id", value: "PBA-PQC-SAFE" }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-base-sha384",
      name: "SHA-384",
      description: "sha512.New384()",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "hash",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["digest"],
          classicalSecurityLevel: 192,
          nistQuantumSecurityLevel: 3
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "pass" },
        { name: "pba:finding_path", value: "services/audit/receipt_chain.go:15" },
        { name: "pba:rule_id", value: "PBA-PQC-SAFE" }
      ]
    }
  ]
};

/**
 * Bundled realistic CycloneDX 1.6 current CBOM showing PQC remediations,
 * new quantum-safe adoption, one persisting asset, one new finding, and one regression.
 */
export const SAMPLE_CURRENT_CBOM: CbomDocument = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: "urn:uuid:11111111-2222-5333-8444-555555555552",
  version: 2,
  metadata: {
    tools: {
      components: [
        {
          type: "application",
          name: "pba-cryptoscan",
          version: "0.1.0",
          publisher: "PurposeBuiltAutomation"
        }
      ]
    },
    component: {
      type: "application",
      name: "acme-payments-gateway"
    }
  },
  components: [
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-curr-mldsa65",
      name: "ML-DSA-65",
      description: "mldsa65.Sign(sk, payload)",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "65",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["keygen", "sign", "verify"],
          classicalSecurityLevel: 192,
          nistQuantumSecurityLevel: 3
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "pass" },
        { name: "pba:finding_path", value: "services/auth/jwt_signer.go:42" },
        { name: "pba:rule_id", value: "PBA-PQC-SAFE" },
        { name: "pba:nist_guidance", value: "Compliant with NIST FIPS 204 (ML-DSA-65)." },
        { name: "pba:remediation", value: "No remediation required." }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-curr-tls13",
      name: "TLS-1.3",
      description: "ssl_protocols TLSv1.3;",
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: {
          type: "tls",
          version: "1.3"
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "pass" },
        { name: "pba:finding_path", value: "deploy/nginx/edge_gateway.conf:27" },
        { name: "pba:rule_id", value: "PBA-PQC-SAFE" },
        { name: "pba:nist_guidance", value: "TLS 1.3 enabled; pair with X25519MLKEM768 key share." },
        { name: "pba:remediation", value: "No remediation required." }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-curr-ecdsa",
      name: "ECDSA-P256",
      description: "elliptic.P256()",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "256",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["keygen", "sign", "verify"],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "fail" },
        { name: "pba:hndl_class", value: "HNDL-HIGH" },
        { name: "pba:finding_path", value: "services/webhooks/verify_signature.go:88" },
        { name: "pba:rule_id", value: "PBA-PQC-003" },
        { name: "pba:nist_guidance", value: "ECDSA is vulnerable to Shor's algorithm; plan ML-DSA migration." },
        { name: "pba:remediation", value: "Transition webhook verification to ML-DSA-65 (FIPS 204)." }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-curr-aes128-regressed",
      name: "AES-128-GCM",
      description: "aes-128-gcm fallback enabled for partner bridge",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "ae",
          parameterSetIdentifier: "128",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["encrypt", "decrypt"],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 1
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "warn" },
        { name: "pba:finding_path", value: "services/vault/envelope_cipher.go:34" },
        { name: "pba:rule_id", value: "PBA-PQC-014" },
        { name: "pba:nist_guidance", value: "CNSA 2.0 requires AES-256-GCM (QSL 5); AES-128 is Grover-weakened." },
        { name: "pba:remediation", value: "Restore AES-256-GCM in envelope_cipher.go." }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-curr-sha384",
      name: "SHA-384",
      description: "sha512.New384()",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "hash",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["digest"],
          classicalSecurityLevel: 192,
          nistQuantumSecurityLevel: 3
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "pass" },
        { name: "pba:finding_path", value: "services/audit/receipt_chain.go:15" },
        { name: "pba:rule_id", value: "PBA-PQC-SAFE" }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-curr-hybrid-kem",
      name: "X25519MLKEM768",
      description: "tls.X25519MLKEM768 curve preference",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "kem",
          parameterSetIdentifier: "768",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["keygen", "encapsulate", "decapsulate"],
          classicalSecurityLevel: 192,
          nistQuantumSecurityLevel: 3
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "pass" },
        { name: "pba:finding_path", value: "services/mesh/tls_config.go:51" },
        { name: "pba:rule_id", value: "PBA-PQC-SAFE" },
        { name: "pba:nist_guidance", value: "Hybrid NIST FIPS 203 ML-KEM-768 + X25519 active." },
        { name: "pba:remediation", value: "No remediation required." }
      ]
    },
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto-curr-sha1-new",
      name: "SHA-1",
      description: "crypto.createHash('sha1')",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "hash",
          executionEnvironment: "software-plain-ram",
          cryptoFunctions: ["digest"],
          classicalSecurityLevel: 80,
          nistQuantumSecurityLevel: 0
        }
      },
      properties: [
        { name: "pba:policy_severity", value: "fail" },
        { name: "pba:finding_path", value: "services/reporting/legacy_export_adapter_with_long_module_name.ts:112" },
        { name: "pba:rule_id", value: "PBA-PQC-007" },
        { name: "pba:nist_guidance", value: "NIST SP 800-131A prohibits SHA-1; upgrade to SHA-256 or SHA-384." },
        { name: "pba:remediation", value: "Upgrade createHash('sha1') to createHash('sha256')." }
      ]
    }
  ]
};
