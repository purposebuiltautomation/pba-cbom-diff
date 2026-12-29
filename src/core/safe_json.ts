const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export const DEFAULT_MAX_JSON_DEPTH = 48;

export class SafeJsonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SafeJsonError";
  }
}

/**
 * Deterministic UTF-16 code-unit comparator (locale-independent).
 */
export function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sanitizeJsonValue(value: unknown, depth: number, maxDepth: number): unknown {
  if (depth > maxDepth) {
    throw new SafeJsonError(`JSON exceeds maximum nesting depth (${maxDepth}).`);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeJsonValue(item, depth + 1, maxDepth));
  }
  if (isPlainRecord(value)) {
    const out = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        throw new SafeJsonError(`Forbidden prototype-pollution key rejected: ${key}`);
      }
      out[key] = sanitizeJsonValue(value[key], depth + 1, maxDepth);
    }
    return out;
  }
  return value;
}

/**
 * Fail-closed prototype-pollution-safe, byte-bounded, depth-bounded JSON parser.
 */
export function parseSafeJson(
  rawJson: string,
  maxBytes: number,
  maxDepth = DEFAULT_MAX_JSON_DEPTH
): unknown {
  if (typeof rawJson !== "string") {
    throw new SafeJsonError("JSON input must be a string.");
  }
  const bytes = Buffer.byteLength(rawJson, "utf8");
  if (bytes === 0) {
    throw new SafeJsonError("JSON input is empty.");
  }
  if (bytes > maxBytes) {
    throw new SafeJsonError(`JSON input exceeds ${maxBytes} byte limit (${bytes} bytes).`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson, (key, value) => {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        throw new SafeJsonError(`Forbidden prototype-pollution key rejected: ${key}`);
      }
      return value;
    });
  } catch (err) {
    if (err instanceof SafeJsonError) {
      throw err;
    }
    throw new SafeJsonError(
      `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  return sanitizeJsonValue(parsed, 0, maxDepth);
}
