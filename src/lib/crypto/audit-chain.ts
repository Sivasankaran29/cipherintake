import { sha256Hex } from "./aead";
import { AUDIT_GENESIS_PREV_HASH, DOMAIN_PREFIX } from "./constants";
import { concatBytes, uint64BE, utf8ToBytes } from "./encoding";
import { canonicalizeJsonBytes } from "./jcs";

export type AuditActorType = "OWNER" | "STAFF_REVIEWER" | "CLIENT" | "SYSTEM";

export interface AuditChainEntryInput {
  sequence: number;
  prevHash: string;
  entryHash: string;
  timestampIsoUtc: string;
  eventType: string;
  actorType: AuditActorType;
  actorId: string;
  requestId?: string | null;
  payload: unknown;
  payloadHash?: string;
}

export interface AuditChainVerificationResult {
  chainValid: boolean;
  verifiedCount: number;
  brokenAtSequence?: number;
  expectedHash?: string;
  actualHash?: string;
  reason?: string;
}

/**
 * Computes canonical RFC 8785 JCS SHA-256 hash of an audit event payload.
 */
export function computeAuditPayloadHash(payload: unknown): string {
  return sha256Hex(canonicalizeJsonBytes(payload));
}

/**
 * Computes `entryHash` per PQC_SECURITY_SPEC.md §6.1:
 * SHA-256("CipherIntake-v1-AuditEntry\x00" || prevHash || 0x00 || uint64BE(seq) || ...)
 */
export function computeAuditEntryHash(params: {
  prevHash: string;
  sequence: number;
  timestampIsoUtc: string;
  eventType: string;
  actorType: AuditActorType;
  actorId: string;
  requestId?: string | null;
  payloadHash: string;
}): string {
  const preimage = concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.AUDIT_ENTRY),
    utf8ToBytes(params.prevHash),
    new Uint8Array([0]),
    uint64BE(params.sequence),
    utf8ToBytes(params.timestampIsoUtc),
    new Uint8Array([0]),
    utf8ToBytes(params.eventType),
    new Uint8Array([0]),
    utf8ToBytes(params.actorType),
    new Uint8Array([0]),
    utf8ToBytes(params.actorId),
    new Uint8Array([0]),
    utf8ToBytes(params.requestId ?? "NONE"),
    new Uint8Array([0]),
    utf8ToBytes(params.payloadHash),
  );
  return sha256Hex(preimage);
}

/**
 * Walks an ordered (or unordered) list of audit log entries from sequence 1..N
 * and detects any mutation, deletion, insertion, or sequence gap.
 */
export function verifyAuditLogChain(
  entries: readonly AuditChainEntryInput[],
): AuditChainVerificationResult {
  if (entries.length === 0) {
    return { chainValid: true, verifiedCount: 0 };
  }

  const sorted = [...entries].sort((a, b) => a.sequence - b.sequence);
  let expectedSeq = 1;
  let expectedPrevHash = AUDIT_GENESIS_PREV_HASH;
  let verifiedCount = 0;

  for (const row of sorted) {
    if (row.sequence !== expectedSeq) {
      return {
        chainValid: false,
        verifiedCount,
        brokenAtSequence: row.sequence,
        expectedHash: expectedPrevHash,
        actualHash: row.prevHash,
        reason: `Sequence gap or duplicate detected: expected ${expectedSeq}, found ${row.sequence}.`,
      };
    }

    if (row.prevHash !== expectedPrevHash) {
      return {
        chainValid: false,
        verifiedCount,
        brokenAtSequence: row.sequence,
        expectedHash: expectedPrevHash,
        actualHash: row.prevHash,
        reason: `prevHash mismatch at sequence ${row.sequence}.`,
      };
    }

    const computedPayloadHash = computeAuditPayloadHash(row.payload);
    if (row.payloadHash !== undefined && row.payloadHash !== computedPayloadHash) {
      return {
        chainValid: false,
        verifiedCount,
        brokenAtSequence: row.sequence,
        expectedHash: computedPayloadHash,
        actualHash: row.payloadHash,
        reason: `payloadHash mismatch at sequence ${row.sequence}.`,
      };
    }

    const computedEntryHash = computeAuditEntryHash({
      prevHash: row.prevHash,
      sequence: row.sequence,
      timestampIsoUtc: row.timestampIsoUtc,
      eventType: row.eventType,
      actorType: row.actorType,
      actorId: row.actorId,
      requestId: row.requestId,
      payloadHash: computedPayloadHash,
    });

    if (row.entryHash !== computedEntryHash) {
      return {
        chainValid: false,
        verifiedCount,
        brokenAtSequence: row.sequence,
        expectedHash: computedEntryHash,
        actualHash: row.entryHash,
        reason: `entryHash mismatch at sequence ${row.sequence}.`,
      };
    }

    verifiedCount += 1;
    expectedSeq += 1;
    expectedPrevHash = computedEntryHash;
  }

  return { chainValid: true, verifiedCount };
}
