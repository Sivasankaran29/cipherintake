import { utf8ToBytes } from "./encoding";

/**
 * Compares two strings strictly by UTF-16 code unit lexicographical order per RFC 8785 §3.2.3.
 */
function compareCodeUnits(a: string, b: string): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) {
      return ca < cb ? -1 : 1;
    }
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

function serializeJcsValue(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("RFC 8785 JCS prohibits non-finite numbers (NaN/Infinity).");
    }
    // JSON.stringify normalizes -0 to "0" and uses ES2015 shortest IEEE-754 representation
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "bigint") {
    throw new Error("RFC 8785 JCS does not support bigint values.");
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      if (item === undefined || typeof item === "function" || typeof item === "symbol") {
        parts.push("null");
      } else {
        parts.push(serializeJcsValue(item));
      }
    }
    return `[${parts.join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const toJson = (obj as { toJSON?: () => unknown }).toJSON;
    if (typeof toJson === "function") {
      return serializeJcsValue(toJson.call(obj));
    }
    const keys = Object.keys(obj).sort(compareCodeUnits);
    const parts: string[] = [];
    for (const key of keys) {
      const v = obj[key];
      if (v === undefined || typeof v === "function" || typeof v === "symbol") {
        continue;
      }
      parts.push(`${JSON.stringify(key)}:${serializeJcsValue(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported JCS value type: ${typeof value}`);
}

/**
 * Serializes a JSON-compatible value into deterministic RFC 8785 JCS string.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === undefined) {
    throw new Error("Top-level undefined cannot be canonicalized to JSON.");
  }
  return serializeJcsValue(value);
}

/**
 * Serializes a JSON-compatible value into UTF-8 RFC 8785 JCS bytes.
 */
export function canonicalizeJsonBytes(value: unknown): Uint8Array<ArrayBuffer> {
  return utf8ToBytes(canonicalizeJson(value));
}
