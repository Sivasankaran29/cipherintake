import { NextResponse } from 'next/server';
import type { z } from 'zod';

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

/**
 * Builds a standardized JSON error response matching the MASTER_PLAN.md error envelope.
 */
export function jsonError(
  status: number,
  code: string,
  message: string,
  details?: unknown,
  headers?: HeadersInit,
): NextResponse<ApiErrorBody> {
  const body: ApiErrorBody = {
    error: {
      code,
      message,
      ...(details !== undefined ? { details } : {}),
    },
  };
  return NextResponse.json(body, { status, headers });
}

/**
 * Builds a standardized JSON success response.
 */
export function jsonOk<T>(
  data: T,
  status = 200,
  headers?: HeadersInit,
): NextResponse<T> {
  return NextResponse.json(data, { status, headers });
}

/**
 * Safely parses and validates a JSON request body against a Zod schema.
 */
export async function parseJsonBody<T>(
  req: Request,
  schema: z.ZodType<T>,
  validationStatus = 400,
): Promise<
  | { ok: true; data: T }
  | { ok: false; response: NextResponse<ApiErrorBody> }
> {
  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    return {
      ok: false,
      response: jsonError(400, 'INVALID_JSON', 'Request body must be valid JSON.'),
    };
  }

  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    return {
      ok: false,
      response: jsonError(
        validationStatus,
        'VALIDATION_ERROR',
        'Request validation failed.',
        parsed.error.issues,
      ),
    };
  }

  return { ok: true, data: parsed.data };
}

/**
 * Client IP used for rate limiting. `X-Forwarded-For` can be written by anyone,
 * so it is only read when `TRUSTED_PROXY_HOPS` says how many reverse proxies
 * sit in front of the app: the address is the one the outermost of those proxies
 * appended, counted from the right. Otherwise every caller is `unknown` and
 * shares the same rate-limit buckets.
 */
export function getClientIp(req: Request): string {
  const hops = Number(process.env.TRUSTED_PROXY_HOPS);
  if (!Number.isInteger(hops) || hops < 1) {
    return 'unknown';
  }
  const chain = req.headers.get('x-forwarded-for')?.split(',') ?? [];
  return chain[chain.length - hops]?.trim() || 'unknown';
}

/**
 * Resolves the canonical application origin for invite URL previews and CSRF checks.
 */
export function getAppOrigin(req?: Request): string {
  const envOrigin = process.env.APP_ORIGIN?.trim();
  if (envOrigin) {
    try {
      return new URL(envOrigin).origin;
    } catch {
      // Fallback to request origin
    }
  }
  if (req) {
    const proto =
      req.headers.get('x-forwarded-proto')?.split(',')[0]?.trim() ||
      (req.url.startsWith('https://') ? 'https' : 'http');
    const host =
      req.headers.get('x-forwarded-host')?.split(',')[0]?.trim() ||
      req.headers.get('host')?.trim();
    if (host) {
      return `${proto}://${host}`;
    }
    try {
      return new URL(req.url).origin;
    } catch {
      // ignore
    }
  }
  return 'http://localhost:3000';
}
