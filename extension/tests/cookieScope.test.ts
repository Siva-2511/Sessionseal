import { describe, expect, it } from 'vitest';
import { parseSetCookieHeader, shouldInjectCookie } from '../src/core/cookieScope';

describe('Cookie Scope Engine (RFC 6265bis)', () => {
  it('enforces Secure attribute over HTTP', () => {
    const cookie = parseSetCookieHeader(
      'sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/',
      new URL('https://example.com/login')
    );
    expect(cookie).not.toBeNull();
    expect(
      shouldInjectCookie(cookie!, {
        url: new URL('http://example.com/app'),
        isTopLevelNavigation: true,
      })
    ).toBe(false);
    expect(
      shouldInjectCookie(cookie!, {
        url: new URL('https://example.com/app'),
        isTopLevelNavigation: true,
      })
    ).toBe(true);
  });

  it('enforces SameSite=Strict on cross-site navigation', () => {
    const cookie = parseSetCookieHeader(
      'sid=abc; Secure; SameSite=Strict; Path=/',
      new URL('https://bank.com/')
    )!;
    expect(
      shouldInjectCookie(cookie, {
        url: new URL('https://bank.com/transfer'),
        isTopLevelNavigation: true,
        initiatorOrigin: 'https://attacker.com',
      })
    ).toBe(false);
  });

  it('rejects __Host- cookie with Domain attribute', () => {
    const cookie = parseSetCookieHeader(
      '__Host-sid=abc; Domain=example.com; Secure; Path=/',
      new URL('https://example.com/')
    );
    expect(cookie).toBeNull();
  });
});
