import { afterEach, describe, expect, it, vi } from 'vitest';
import { getClientIp } from '@/lib/server/http';

const request = (forwardedFor?: string) =>
  new Request('http://localhost/', {
    headers: forwardedFor ? { 'x-forwarded-for': forwardedFor, 'x-real-ip': '9.9.9.9' } : {},
  });

describe('getClientIp', () => {
  afterEach(() => vi.unstubAllEnvs());

  it('ignores client-supplied headers when no proxy is trusted', () => {
    vi.stubEnv('TRUSTED_PROXY_HOPS', '');
    expect(getClientIp(request('1.2.3.4'))).toBe('unknown');
  });

  it('takes the address appended by the trusted proxy, not a spoofed one', () => {
    vi.stubEnv('TRUSTED_PROXY_HOPS', '1');
    expect(getClientIp(request('6.6.6.6, 203.0.113.7'))).toBe('203.0.113.7');
    expect(getClientIp(request())).toBe('unknown');
  });

  it('counts back through several proxies', () => {
    vi.stubEnv('TRUSTED_PROXY_HOPS', '2');
    expect(getClientIp(request('6.6.6.6, 203.0.113.7, 10.0.0.1'))).toBe('203.0.113.7');
    expect(getClientIp(request('203.0.113.7'))).toBe('unknown');
  });
});
