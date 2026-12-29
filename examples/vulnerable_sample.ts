// Synthetic PQC test fixture for PBA CBOM-Diff & PQC Risk Scorer.
// Contains intentionally weak cryptographic patterns and zero real secrets.

import { createHash, generateKeyPairSync } from "node:crypto";

export function legacyDigest(input: string): string {
  const brokenMd5 = createHash("md5").update(input).digest("hex");
  const brokenSha1 = createHash("sha1").update(brokenMd5).digest("hex");
  return brokenSha1;
}

export function legacyTlsOptions(): { minVersion: string } {
  return {
    minVersion: "TLSv1.1"
  };
}

export function generateLegacyRsa(): void {
  generateKeyPairSync("rsa", {
    modulusLength: 2048
  });
}

export const legacyCurveConfig = {
  namedCurve: "P-256",
  cipher: "aes-128-ecb"
};

// Synthetic PEM header marker for redaction verification (NOT a real key).
export const syntheticKeyMarker = [
  "-----BEGIN PRIVATE KEY-----",
  "SYNTHETIC-TEST-PLACEHOLDER-NEVER-ECHOED",
  "-----END PRIVATE KEY-----"
].join("\n");
