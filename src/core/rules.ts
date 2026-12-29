import type { PqcRule } from "./types";

export const REDACTED_PRIVATE_KEY_MARKER = "[REDACTED PRIVATE KEY MATERIAL]";

/**
 * Canonical deterministic PQC and weak-cryptography static rule catalog.
 * All regular expressions are linear-time and free of nested quantifiers (ReDoS-safe).
 */
export const PQC_RULES: readonly PqcRule[] = [
  {
    id: "PBA-PQC-001",
    title: "Weak RSA-1024 key size or signature",
    algorithm: "RSA-1024",
    primitive: "pke",
    assetType: "algorithm",
    severity: "critical",
    quantumRisk: "classical-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 80,
    nistGuidance: "NIST SP 800-131A Rev. 2 disallowed; migrate to ML-KEM-768/1024 (FIPS 203) or ML-DSA-65/87 (FIPS 204).",
    remediation: "Eliminate 1024-bit RSA immediately; adopt ML-KEM (FIPS 203) for key establishment and ML-DSA (FIPS 204) for signatures.",
    cwe: "CWE-326",
    redactMatch: false,
    patterns: [
      /\bRSA[-_ ]?1024\b/i,
      /\bGenerateKey\s*\([^,\n]{1,64},\s*1024\s*\)/,
      /\bmodulusLength\s*:\s*1024\b/,
      /\bkey_size\s*=\s*1024\b/,
      /\brsa_bits\s*[:=]\s*1024\b/i
    ],
    quickFix: {
      title: "Insert PQC migration TODO (RSA-1024 -> ML-KEM-1024 / ML-DSA-87)",
      deterministic: false,
      todoComment: "TODO(pba-pqc): Replace prohibited RSA-1024 with ML-KEM-1024 (FIPS 203) or ML-DSA-87 (FIPS 204)"
    }
  },
  {
    id: "PBA-PQC-002",
    title: "Quantum-vulnerable RSA-2048/3072/4096 usage",
    algorithm: "RSA-2048",
    primitive: "pke",
    assetType: "algorithm",
    severity: "high",
    quantumRisk: "quantum-broken",
    cnsa20Status: "transition-required",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 112,
    nistGuidance: "Vulnerable to Shor's algorithm (HNDL exposure); NIST IR 8547 deprecation roadmap to FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).",
    remediation: "Plan hybrid transition (X25519MLKEM768) and migrate signatures to ML-DSA-65/87 (FIPS 204) per CNSA 2.0.",
    cwe: "CWE-327",
    redactMatch: false,
    patterns: [
      /\bRSA[-_ ]?(?:2048|3072|4096)\b/i,
      /\brsa\.GenerateKey\s*\([^,\n]{1,64},\s*(?:2048|3072|4096)\s*\)/,
      /\bmodulusLength\s*:\s*(?:2048|3072|4096)\b/,
      /\bkey_size\s*=\s*(?:2048|3072|4096)\b/,
      /\bRSASSA-PKCS1-v1_5\b/,
      /\bRSA-OAEP\b/,
      /\bRS256\b|\bRS384\b|\bRS512\b/
    ],
    quickFix: {
      title: "Insert PQC migration TODO (RSA -> ML-KEM-768/1024 or ML-DSA-65/87)",
      deterministic: false,
      todoComment: "TODO(pba-pqc): Migrate quantum-vulnerable RSA to ML-KEM-768/1024 (FIPS 203) or ML-DSA-65/87 (FIPS 204)"
    }
  },
  {
    id: "PBA-PQC-003",
    title: "Quantum-vulnerable ECDSA / ECDH elliptic curve usage",
    algorithm: "ECDSA-P256",
    primitive: "signature",
    assetType: "algorithm",
    severity: "high",
    quantumRisk: "quantum-broken",
    cnsa20Status: "transition-required",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    nistGuidance: "Elliptic curve discrete logarithm is broken by Shor's algorithm; NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) supersede ECDSA.",
    remediation: "Migrate key exchange to X25519MLKEM768 / ML-KEM-768 and digital signatures to ML-DSA-65/87 (FIPS 204).",
    cwe: "CWE-327",
    redactMatch: false,
    patterns: [
      /\bECDSA[-_ ]?(?:P[-_ ]?256|P[-_ ]?384|P[-_ ]?521|SHA256|SHA384)?\b/,
      /\belliptic\.P(?:256|384|521)\s*\(\s*\)/,
      /\bnamedCurve\s*:\s*["'](?:P-256|P-384|P-521|secp256r1|secp384r1|prime256v1)["']/,
      /\b(?:secp256r1|secp384r1|prime256v1)\b/,
      /\bES256\b|\bES384\b|\bES512\b/
    ],
    quickFix: {
      title: "Insert PQC migration TODO (ECDSA -> ML-DSA-65/87 FIPS 204)",
      deterministic: false,
      todoComment: "TODO(pba-pqc): Migrate quantum-vulnerable ECDSA/ECDH to ML-DSA-65/87 (FIPS 204) or X25519MLKEM768 (FIPS 203)"
    }
  },
  {
    id: "PBA-PQC-004",
    title: "Deprecated and quantum-broken DSA signature algorithm",
    algorithm: "DSA",
    primitive: "signature",
    assetType: "algorithm",
    severity: "critical",
    quantumRisk: "classical-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 80,
    nistGuidance: "NIST FIPS 186-5 removed DSA for signature generation; replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
    remediation: "Remove DSA key generation and signing; migrate to ML-DSA-65/87 (FIPS 204).",
    cwe: "CWE-327",
    redactMatch: false,
    patterns: [
      /\bcrypto\/dsa\b/,
      /\bdsa\.GenerateKey\b/,
      /\bDSAWithSHA(?:1|256)\b/,
      /\bcreateSign\s*\(\s*["']DSA(?:-SHA\d+)?["']\s*\)/i,
      /\bssh-dss\b/
    ],
    quickFix: {
      title: "Insert PQC migration TODO (DSA -> ML-DSA-65/87 FIPS 204)",
      deterministic: false,
      todoComment: "TODO(pba-pqc): Replace prohibited DSA signatures with ML-DSA-65/87 (FIPS 204)"
    }
  },
  {
    id: "PBA-PQC-005",
    title: "Finite-field Diffie-Hellman (DH-1024/2048) key exchange",
    algorithm: "DH-2048",
    primitive: "key-agree",
    assetType: "algorithm",
    severity: "high",
    quantumRisk: "quantum-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 112,
    nistGuidance: "Finite-field DH is broken by Shor's algorithm and weak at <= 2048 bits; replace with ML-KEM-768/1024 (FIPS 203).",
    remediation: "Replace finite-field DH with hybrid X25519MLKEM768 or pure ML-KEM-1024 (FIPS 203).",
    cwe: "CWE-327",
    redactMatch: false,
    patterns: [
      /\bcreateDiffieHellman(?:Group)?\s*\(/,
      /\bDH[-_ ]?(?:1024|2048)\b/i,
      /\bmodp(?:14|15|16)\b/i,
      /\bssl_dhparam\b/,
      /\bdh\.generate_parameters\b/
    ],
    quickFix: {
      title: "Insert PQC migration TODO (DH -> X25519MLKEM768 / ML-KEM-1024)",
      deterministic: false,
      todoComment: "TODO(pba-pqc): Replace finite-field DH key exchange with X25519MLKEM768 or ML-KEM-1024 (FIPS 203)"
    }
  },
  {
    id: "PBA-PQC-006",
    title: "Broken MD5 cryptographic hash function",
    algorithm: "MD5",
    primitive: "hash",
    assetType: "algorithm",
    severity: "critical",
    quantumRisk: "classical-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 0,
    nistGuidance: "MD5 is collision-broken (RFC 6151); CNSA 2.0 requires SHA-384 or SHA-512 (minimum SHA-256 for general hashing).",
    remediation: "Replace MD5 with SHA-256, SHA-384, or SHA-512.",
    cwe: "CWE-328",
    redactMatch: false,
    patterns: [
      /\bcreateHash\s*\(\s*["']md5["']\s*\)/i,
      /\bhashlib\.md5\s*\(/,
      /\bmd5\.New\s*\(\s*\)/,
      /\bmd5\.Sum\s*\(/,
      /\bcrypto\/md5\b/,
      /\bMessageDigest\.getInstance\s*\(\s*["']MD5["']\s*\)/i
    ],
    quickFix: {
      title: "Replace MD5 with SHA-256",
      deterministic: true,
      replacements: [
        { pattern: /\bcreateHash\s*\(\s*(["'])md5\1\s*\)/i, replacement: "createHash($1sha256$1)" },
        { pattern: /\bhashlib\.md5\s*\(/, replacement: "hashlib.sha256(" },
        { pattern: /\bmd5\.New\s*\(\s*\)/, replacement: "sha256.New()" },
        { pattern: /\bmd5\.Sum\s*\(/, replacement: "sha256.Sum256(" },
        { pattern: /\bMessageDigest\.getInstance\s*\(\s*(["'])MD5\1\s*\)/i, replacement: "MessageDigest.getInstance($1SHA-256$1)" }
      ]
    }
  },
  {
    id: "PBA-PQC-007",
    title: "Collision-broken SHA-1 hash function",
    algorithm: "SHA-1",
    primitive: "hash",
    assetType: "algorithm",
    severity: "high",
    quantumRisk: "classical-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 80,
    nistGuidance: "NIST SP 800-131A prohibits SHA-1 for digital signatures and collision-resistant hashing; migrate to SHA-256 or SHA-384.",
    remediation: "Upgrade SHA-1 digests to SHA-256 or CNSA 2.0 compliant SHA-384/SHA-512.",
    cwe: "CWE-328",
    redactMatch: false,
    patterns: [
      /\bcreateHash\s*\(\s*["']sha-?1["']\s*\)/i,
      /\bcreateHmac\s*\(\s*["']sha-?1["']\s*,/i,
      /\bhashlib\.sha1\s*\(/,
      /\bsha1\.New\s*\(\s*\)/,
      /\bsha1\.Sum\s*\(/,
      /\bcrypto\/sha1\b/,
      /\bMessageDigest\.getInstance\s*\(\s*["']SHA-?1["']\s*\)/i
    ],
    quickFix: {
      title: "Upgrade SHA-1 to SHA-256",
      deterministic: true,
      replacements: [
        { pattern: /\bcreateHash\s*\(\s*(["'])sha-?1\1\s*\)/i, replacement: "createHash($1sha256$1)" },
        { pattern: /\bcreateHmac\s*\(\s*(["'])sha-?1\1\s*,/i, replacement: "createHmac($1sha256$1," },
        { pattern: /\bhashlib\.sha1\s*\(/, replacement: "hashlib.sha256(" },
        { pattern: /\bsha1\.New\s*\(\s*\)/, replacement: "sha256.New()" },
        { pattern: /\bsha1\.Sum\s*\(/, replacement: "sha256.Sum256(" },
        { pattern: /\bMessageDigest\.getInstance\s*\(\s*(["'])SHA-?1\1\s*\)/i, replacement: "MessageDigest.getInstance($1SHA-256$1)" }
      ]
    }
  },
  {
    id: "PBA-PQC-008",
    title: "Deprecated 3DES / DES 64-bit block cipher",
    algorithm: "3DES",
    primitive: "block-cipher",
    assetType: "algorithm",
    severity: "critical",
    quantumRisk: "classical-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 80,
    nistGuidance: "NIST SP 800-131A disallowed DES and deprecated 3DES (Sweet32 64-bit block vulnerability); migrate to AES-256-GCM.",
    remediation: "Replace DES and 3DES with authenticated encryption AES-256-GCM.",
    cwe: "CWE-327",
    redactMatch: false,
    patterns: [
      /\bcrypto\/des\b/,
      /\bdes\.New(?:TripleDES)?Cipher\b/,
      /\b(?:des-ede3|des-cbc|des-ecb|3des)\b/i,
      /\bTripleDES\b/,
      /\bCipher\.getInstance\s*\(\s*["'](?:DES|DESede)(?:\/[^"']{1,32})?["']\s*\)/
    ],
    quickFix: {
      title: "Insert PQC migration TODO (3DES/DES -> AES-256-GCM)",
      deterministic: false,
      todoComment: "TODO(pba-pqc): Replace prohibited DES/3DES cipher with AES-256-GCM (CNSA 2.0 compliant)"
    }
  },
  {
    id: "PBA-PQC-009",
    title: "Broken RC4 stream cipher",
    algorithm: "RC4",
    primitive: "stream-cipher",
    assetType: "algorithm",
    severity: "critical",
    quantumRisk: "classical-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 0,
    nistGuidance: "RFC 7465 prohibits RC4 in TLS and cryptographic protocols; migrate to AES-256-GCM.",
    remediation: "Remove RC4 and migrate to AES-256-GCM or ChaCha20-Poly1305.",
    cwe: "CWE-327",
    redactMatch: false,
    patterns: [
      /\bcrypto\/rc4\b/,
      /\brc4\.NewCipher\b/,
      /\bcreateCipheriv\s*\(\s*["']rc4(?:-hmac-md5)?["']/i,
      /\bARC4\b/,
      /\bRC4-(?:SHA|MD5)\b/i
    ],
    quickFix: {
      title: "Insert PQC migration TODO (RC4 -> AES-256-GCM)",
      deterministic: false,
      todoComment: "TODO(pba-pqc): Remove prohibited RC4 cipher and replace with AES-256-GCM"
    }
  },
  {
    id: "PBA-PQC-010",
    title: "Insecure ECB block cipher mode",
    algorithm: "AES-ECB",
    primitive: "block-cipher",
    assetType: "algorithm",
    severity: "high",
    quantumRisk: "classical-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 0,
    nistGuidance: "ECB mode leaks plaintext block equality and lacks authentication; use AES-256-GCM (NIST SP 800-38D).",
    remediation: "Replace ECB mode with authenticated AES-256-GCM.",
    cwe: "CWE-327",
    redactMatch: false,
    patterns: [
      /\baes-(?:128|192|256)-ecb\b/i,
      /\bAES\/ECB\//i,
      /\bmodes\.ECB\s*\(/,
      /\bMODE_ECB\b/
    ],
    quickFix: {
      title: "Upgrade AES-ECB to AES-256-GCM",
      deterministic: true,
      replacements: [
        { pattern: /\baes-(?:128|192|256)-ecb\b/i, replacement: "aes-256-gcm" },
        { pattern: /\bAES\/ECB\/NoPadding\b/i, replacement: "AES/GCM/NoPadding" },
        { pattern: /\bAES\/ECB\/PKCS5Padding\b/i, replacement: "AES/GCM/NoPadding" }
      ]
    }
  },
  {
    id: "PBA-PQC-011",
    title: "Deprecated legacy TLS 1.0 or TLS 1.1 protocol",
    algorithm: "TLS-1.0",
    primitive: "other",
    assetType: "protocol",
    severity: "high",
    quantumRisk: "protocol-legacy",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 80,
    nistGuidance: "RFC 8996 deprecates TLS 1.0 and TLS 1.1; enforce TLS 1.3 with hybrid PQC key exchange (X25519MLKEM768).",
    remediation: "Set minimum protocol version to TLS 1.3.",
    cwe: "CWE-327",
    redactMatch: false,
    patterns: [
      /\btls\.VersionTLS1[01]\b/,
      /\bTLSv1(?:\.[01])?\b(?!\.[23])/,
      /\bPROTOCOL_TLSv1(?:_1)?\b/,
      /\bTLSVersion\.TLSv1(?:_1)?\b/,
      /\bminVersion\s*:\s*["']TLSv1(?:\.[01])?["']/
    ],
    quickFix: {
      title: "Upgrade legacy TLS 1.0/1.1 to TLS 1.3",
      deterministic: true,
      replacements: [
        { pattern: /\btls\.VersionTLS1[01]\b/, replacement: "tls.VersionTLS13" },
        { pattern: /\bminVersion\s*:\s*(["'])TLSv1(?:\.[01])?\1/, replacement: "minVersion: $1TLSv1.3$1" },
        { pattern: /\bTLSVersion\.TLSv1(?:_1)?\b/, replacement: "TLSVersion.TLSv1_3" },
        { pattern: /\bPROTOCOL_TLSv1(?:_1)?\b/, replacement: "PROTOCOL_TLS_CLIENT" },
        { pattern: /\bTLSv1(?:\.[01])?\b(?!\.[23])/, replacement: "TLSv1.3" }
      ]
    }
  },
  {
    id: "PBA-PQC-012",
    title: "Legacy RSA PKCS#1 v1.5 encryption padding",
    algorithm: "RSA-PKCS1v15",
    primitive: "pke",
    assetType: "algorithm",
    severity: "high",
    quantumRisk: "classical-broken",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 80,
    nistGuidance: "RSA PKCS#1 v1.5 encryption is susceptible to Bleichenbacher adaptive chosen-ciphertext attacks and Shor's algorithm.",
    remediation: "Replace PKCS#1 v1.5 encryption with ML-KEM-768/1024 (FIPS 203) or RSA-OAEP with SHA-256 during migration.",
    cwe: "CWE-780",
    redactMatch: false,
    patterns: [
      /\brsa\.(?:Encrypt|Decrypt)PKCS1v15\b/,
      /\bRSA_PKCS1_PADDING\b/,
      /\bPKCS1v15\b/,
      /\bRSA\/(?:ECB|None)\/PKCS1Padding\b/i
    ],
    quickFix: {
      title: "Insert PQC migration TODO (PKCS1v15 -> ML-KEM-768/1024 FIPS 203)",
      deterministic: false,
      todoComment: "TODO(pba-pqc): Replace vulnerable RSA PKCS1v15 padding with ML-KEM-768/1024 (FIPS 203)"
    }
  },
  {
    id: "PBA-PQC-013",
    title: "Hardcoded PEM private key material detected",
    algorithm: "PEM-PRIVATE-KEY",
    primitive: "other",
    assetType: "related-crypto-material",
    severity: "critical",
    quantumRisk: "key-exposure",
    cnsa20Status: "prohibited",
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 0,
    nistGuidance: "Private key material must never be committed to source trees; store in Vault/KMS and inject via SecretRef.",
    remediation: "Rotate the exposed key immediately, purge from source control, and load via Vault/KMS SecretRef.",
    cwe: "CWE-798",
    redactMatch: true,
    patterns: [
      /-----BEGIN [A-Z0-9 -]{0,40}PRIVATE KEY(?:\s+BLOCK)?-----/
    ]
  },
  {
    id: "PBA-PQC-014",
    title: "Grover-weakened AES-128 symmetric cipher",
    algorithm: "AES-128-GCM",
    primitive: "ae",
    assetType: "algorithm",
    severity: "medium",
    quantumRisk: "quantum-weakened",
    cnsa20Status: "approved-classical-only",
    nistQuantumSecurityLevel: 1,
    classicalSecurityLevel: 128,
    nistGuidance: "Grover's algorithm halves symmetric key strength; CNSA 2.0 requires AES-256 (NIST Quantum Security Level 5) for long-term confidentiality.",
    remediation: "Upgrade AES-128 cipher suites to AES-256-GCM.",
    cwe: "CWE-326",
    redactMatch: false,
    patterns: [
      /\baes-128-(?:gcm|cbc|ctr)\b/i,
      /\bAES_128_GCM\b/
    ],
    quickFix: {
      title: "Upgrade AES-128 to CNSA 2.0 AES-256-GCM",
      deterministic: true,
      replacements: [
        { pattern: /\baes-128-gcm\b/i, replacement: "aes-256-gcm" },
        { pattern: /\baes-128-cbc\b/i, replacement: "aes-256-gcm" },
        { pattern: /\baes-128-ctr\b/i, replacement: "aes-256-gcm" },
        { pattern: /\bAES_128_GCM\b/, replacement: "AES_256_GCM" }
      ]
    }
  }
];

export const PQC_RULE_BY_ID: ReadonlyMap<string, PqcRule> = new Map(
  PQC_RULES.map((rule) => [rule.id, rule])
);
