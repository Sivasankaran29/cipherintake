import { createHash } from 'node:crypto';
import type { AuditActorType, AuditEventType } from './types';

export const GENESIS_PREV_HASH = '0'.repeat(64);
const AUDIT_ENTRY_DOMAIN = 'CipherIntake-v1-AuditEntry\x00';

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
 * Self-contained inside src/lib/db to avoid Wave 1 import cycles with src/lib/crypto.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null) {
    return 'null';
  }
  const kind = typeof value;
  if (kind === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (kind === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new Error('Cannot canonicalize non-finite number in JCS');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (kind === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts = value.map((item) =>
      item === undefined || typeof item === 'function' || typeof item === 'symbol'
        ? 'null'
        : canonicalizeJson(item),
    );
    return `[${parts.join(',')}]`;
  }
  if (kind === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => {
        const v = record[k];
        return v !== undefined && typeof v !== 'function' && typeof v !== 'symbol';
      })
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    const entries = keys.map(
      (k) => `${JSON.stringify(k)}:${canonicalizeJson(record[k])}`,
    );
    return `{${entries.join(',')}}`;
  }
  throw new Error(`Unsupported JCS type: ${kind}`);
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex');
}

export function computeAuditPayloadHash(payload: Record<string, unknown>): string {
  const canonical = canonicalizeJson(payload);
  return sha256Hex(Buffer.from(canonical, 'utf8'));
}

export interface AuditEntryHashInput {
  prevHash: string;
  sequence: number;
  timestampIsoUtc: string;
  eventType: AuditEventType;
  actorType: AuditActorType;
  actorId: string;
  requestId: string | null;
  payloadHash: string;
}

export function computeAuditEntryHash(input: AuditEntryHashInput): string {
  const seqBuf = Buffer.alloc(8);
  seqBuf.writeBigUInt64BE(BigInt(input.sequence), 0);

  const zero = Buffer.from([0x00]);
  const preimage = Buffer.concat([
    Buffer.from(AUDIT_ENTRY_DOMAIN, 'utf8'),
    Buffer.from(input.prevHash, 'utf8'),
    zero,
    seqBuf,
    Buffer.from(input.timestampIsoUtc, 'utf8'),
    zero,
    Buffer.from(input.eventType, 'utf8'),
    zero,
    Buffer.from(input.actorType, 'utf8'),
    zero,
    Buffer.from(input.actorId, 'utf8'),
    zero,
    Buffer.from(input.requestId ?? 'NONE', 'utf8'),
    zero,
    Buffer.from(input.payloadHash, 'utf8'),
  ]);

  return sha256Hex(preimage);
}
