const SENSITIVE_KEYS = new Set([
  'value',
  'cookie',
  'set-cookie',
  'dekb64',
  'wrappeddekb64',
  'ciphertext',
  'signatureb64',
  'challengeb64',
  'token',
  'secret',
  'password',
  'authorization',
]);

export interface LogEntry {
  ts: string;
  level: 'info' | 'warn' | 'error';
  event: string;
  meta?: Record<string, string | number | boolean>;
}

const ringBuffer: LogEntry[] = [];
const MAX_LOGS = 200;

function sanitizeMeta(
  meta?: Record<string, unknown>
): Record<string, string | number | boolean> | undefined {
  if (!meta) return undefined;
  const clean: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(meta)) {
    if (SENSITIVE_KEYS.has(k.toLowerCase())) {
      clean[k] = '[REDACTED]';
    } else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      clean[k] = v;
    } else {
      clean[k] = '[OMITTED]';
    }
  }
  return clean;
}

export const logger = {
  info(event: string, meta?: Record<string, unknown>): void {
    push('info', event, meta);
  },
  warn(event: string, meta?: Record<string, unknown>): void {
    push('warn', event, meta);
  },
  error(event: string, meta?: Record<string, unknown>): void {
    push('error', event, meta);
  },
  exportDiagnostics(): LogEntry[] {
    return [...ringBuffer];
  },
  clear(): void {
    ringBuffer.length = 0;
  },
};

function push(level: LogEntry['level'], event: string, meta?: Record<string, unknown>): void {
  const entry: LogEntry = {
    ts: new Date().toISOString(),
    level,
    event,
  };
  const clean = sanitizeMeta(meta);
  if (clean) {
    entry.meta = clean;
  }
  ringBuffer.push(entry);
  if (ringBuffer.length > MAX_LOGS) {
    ringBuffer.shift();
  }
}
