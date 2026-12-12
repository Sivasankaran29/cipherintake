import { ulid } from 'ulid';

export function nowIso(): string {
  return new Date().toISOString();
}

export function prefixedUlid(prefix: string): string {
  return `${prefix}_${ulid()}`;
}

export function asIso(value: unknown): string {
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value === 'string') {
    return value;
  }
  throw new Error(`Expected ISO timestamp string or Date, got ${typeof value}`);
}

export function asNullableIso(value: unknown): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  return asIso(value);
}

export function asBool(value: unknown): boolean {
  if (typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'bigint') {
    return Number(value) !== 0;
  }
  if (typeof value === 'string') {
    return value === '1' || value.toLowerCase() === 'true';
  }
  return Boolean(value);
}

export function asInt(value: unknown): number {
  if (typeof value === 'number') {
    return value;
  }
  if (typeof value === 'bigint') {
    return Number(value);
  }
  if (typeof value === 'string') {
    const parsed = Number.parseInt(value, 10);
    if (Number.isNaN(parsed)) {
      throw new Error(`Invalid integer value: "${value}"`);
    }
    return parsed;
  }
  throw new Error(`Expected integer, got ${typeof value}`);
}

export function asNullableInt(value: unknown): number | null {
  if (value === null || value === undefined) {
    return null;
  }
  return asInt(value);
}

export function asJson<T>(value: unknown): T {
  if (typeof value === 'string') {
    return JSON.parse(value) as T;
  }
  return value as T;
}

export function asNullableJson<T>(value: unknown): T | null {
  if (value === null || value === undefined) {
    return null;
  }
  return asJson<T>(value);
}

export function asNullableString(value: unknown): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  return String(value);
}
