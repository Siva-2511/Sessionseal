export interface DbscRegistrationInstruction {
  registrationUrl: string;
  challenge?: string;
}

/**
 * Parses and validates a Sec-Session-Registration header.
 * Enforces HTTPS-only and same-origin/same-site policy (T-08) to prevent SSRF.
 */
export function parseDbscRegistrationHeader(
  headerValue: string,
  pageOrigin: string
): DbscRegistrationInstruction | null {
  try {
    const pageUrl = new URL(pageOrigin);
    if (pageUrl.protocol !== 'https:' && pageUrl.hostname !== 'localhost' && pageUrl.hostname !== '127.0.0.1') {
      return null;
    }

    // Structured-header-like extraction: path="/dbsc/register"; challenge="..."
    const pathMatch = /path\s*=\s*"([^"]+)"/i.exec(headerValue);
    if (!pathMatch?.[1]) return null;

    const targetUrl = new URL(pathMatch[1], pageUrl.origin);
    if (targetUrl.origin !== pageUrl.origin) {
      // Strict same-origin check for DBSC registration endpoint
      return null;
    }

    const challengeMatch = /challenge\s*=\s*"([^"]+)"/i.exec(headerValue);
    const result: DbscRegistrationInstruction = {
      registrationUrl: targetUrl.toString(),
    };
    if (challengeMatch?.[1]) {
      result.challenge = challengeMatch[1];
    }
    return result;
  } catch {
    return null;
  }
}
