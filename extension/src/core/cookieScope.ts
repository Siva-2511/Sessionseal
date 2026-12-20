import type { SealedCookie } from '../types/models';

export interface RequestContext {
  url: URL;
  isTopLevelNavigation: boolean;
  initiatorOrigin?: string;
  nowMs?: number;
}

/**
 * Deny-by-default RFC 6265bis cookie scope matcher.
 * Determines whether a stored SealedCookie may be injected into an outgoing request.
 */
export function shouldInjectCookie(cookie: SealedCookie, ctx: RequestContext): boolean {
  const now = ctx.nowMs ?? Date.now();

  // 1. Expiration check
  if (cookie.expiresAt !== undefined && cookie.expiresAt <= now) {
    return false;
  }

  // 2. Secure attribute: only send over HTTPS
  if (cookie.secure && ctx.url.protocol !== 'https:') {
    return false;
  }

  // 3. Domain matching
  const reqHost = ctx.url.hostname.toLowerCase();
  const cookieDomain = cookie.domain.toLowerCase().replace(/^\./, '');
  if (cookie.hostOnly) {
    if (reqHost !== cookieDomain) {
      return false;
    }
  } else {
    if (reqHost !== cookieDomain && !reqHost.endsWith(`.${cookieDomain}`)) {
      return false;
    }
  }

  // 4. Path matching (RFC 6265bis section 5.1.4)
  const reqPath = ctx.url.pathname || '/';
  const cookiePath = cookie.path || '/';
  if (!pathMatches(reqPath, cookiePath)) {
    return false;
  }

  // 5. SameSite enforcement
  if (cookie.sameSite === 'none' && !cookie.secure) {
    return false;
  }

  if (ctx.initiatorOrigin) {
    try {
      const initUrl = new URL(ctx.initiatorOrigin);
      const isSameSite = getRegistrableSite(initUrl.hostname) === getRegistrableSite(reqHost);
      if (!isSameSite) {
        if (cookie.sameSite === 'strict') {
          return false;
        }
        if (cookie.sameSite === 'lax' && !ctx.isTopLevelNavigation) {
          return false;
        }
      }
    } catch {
      // Invalid initiator origin -> deny by default
      return false;
    }
  }

  return true;
}

function pathMatches(requestPath: string, cookiePath: string): boolean {
  if (requestPath === cookiePath) return true;
  if (requestPath.startsWith(cookiePath)) {
    if (cookiePath.endsWith('/')) return true;
    if (requestPath[cookiePath.length] === '/') return true;
  }
  return false;
}

function getRegistrableSite(hostname: string): string {
  const parts = hostname.toLowerCase().split('.');
  if (parts.length <= 2) return hostname.toLowerCase();
  return parts.slice(-2).join('.');
}

/**
 * Parses a Set-Cookie response header into a SealedCookie.
 * Returns null if the header is malformed or has an invalid __Host- / __Secure- prefix.
 */
export function parseSetCookieHeader(headerValue: string, requestUrl: URL): SealedCookie | null {
  const parts = headerValue.split(';').map((p) => p.trim());
  const nameValue = parts[0];
  if (!nameValue) return null;

  const eqIdx = nameValue.indexOf('=');
  if (eqIdx <= 0) return null;

  const name = nameValue.slice(0, eqIdx).trim();
  const value = nameValue.slice(eqIdx + 1).trim();
  if (!name) return null;

  let domain = requestUrl.hostname.toLowerCase();
  let hostOnly = true;
  let path = defaultPath(requestUrl.pathname);
  let secure = false;
  let httpOnly = false;
  let sameSite: SealedCookie['sameSite'] = 'lax';
  let expiresAt: number | undefined;

  for (let i = 1; i < parts.length; i++) {
    const attr = parts[i]!;
    const attrEq = attr.indexOf('=');
    const attrName = (attrEq === -1 ? attr : attr.slice(0, attrEq)).trim().toLowerCase();
    const attrVal = attrEq === -1 ? '' : attr.slice(attrEq + 1).trim();

    switch (attrName) {
      case 'domain':
        if (attrVal) {
          const cleanDomain = attrVal.toLowerCase().replace(/^\./, '');
          // Reject domain if it doesn't domain-match the request host
          if (
            requestUrl.hostname.toLowerCase() !== cleanDomain &&
            !requestUrl.hostname.toLowerCase().endsWith(`.${cleanDomain}`)
          ) {
            return null;
          }
          domain = cleanDomain;
          hostOnly = false;
        }
        break;
      case 'path':
        if (attrVal.startsWith('/')) {
          path = attrVal;
        }
        break;
      case 'secure':
        secure = true;
        break;
      case 'httponly':
        httpOnly = true;
        break;
      case 'samesite':
        if (attrVal.toLowerCase() === 'strict') sameSite = 'strict';
        else if (attrVal.toLowerCase() === 'none') sameSite = 'none';
        else sameSite = 'lax';
        break;
      case 'max-age': {
        const secs = Number(attrVal);
        if (Number.isFinite(secs)) {
          expiresAt = Date.now() + secs * 1000;
        }
        break;
      }
      case 'expires': {
        const parsed = Date.parse(attrVal);
        if (!Number.isNaN(parsed) && expiresAt === undefined) {
          expiresAt = parsed;
        }
        break;
      }
    }
  }

  // Enforce __Secure- and __Host- prefix rules
  if (name.startsWith('__Secure-') && (!secure || requestUrl.protocol !== 'https:')) {
    return null;
  }
  if (
    name.startsWith('__Host-') &&
    (!secure || requestUrl.protocol !== 'https:' || !hostOnly || path !== '/')
  ) {
    return null;
  }

  const result: SealedCookie = {
    name,
    value,
    domain,
    path,
    secure,
    httpOnly,
    sameSite,
    hostOnly,
  };
  if (expiresAt !== undefined) {
    result.expiresAt = expiresAt;
  }
  return result;
}

function defaultPath(requestPath: string): string {
  if (!requestPath.startsWith('/')) return '/';
  const lastSlash = requestPath.lastIndexOf('/');
  if (lastSlash <= 0) return '/';
  return requestPath.slice(0, lastSlash);
}
