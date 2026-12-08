import { redactSecrets, redactUrl } from '@core/security/sanitizer';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface LogRecord {
  timestamp: string;
  level: LogLevel;
  component: string;
  event: string;
  runId?: string;
  correlationId?: string;
  message: string;
  data?: Record<string, unknown>;
}

export interface KaroLogger {
  child(component: string, extra?: { runId?: string; correlationId?: string }): KaroLogger;
  debug(event: string, message: string, data?: Record<string, unknown>): void;
  info(event: string, message: string, data?: Record<string, unknown>): void;
  warn(event: string, message: string, data?: Record<string, unknown>): void;
  error(event: string, message: string, data?: Record<string, unknown>): void;
}

export interface CreateLoggerOptions {
  component?: string;
  minLevel?: LogLevel;
  quiet?: boolean;
  jsonLines?: boolean;
  noColor?: boolean;
  sink?: (line: string) => void;
  runId?: string;
  correlationId?: string;
}

const LEVEL_PRIORITY: Record<LogLevel, number> = {
  debug: 0,
  info: 1,
  warn: 2,
  error: 3,
};

const MAX_SCRUB_DEPTH = 6;
const MAX_LOG_STRING_LEN = 4000;
const SENSITIVE_KEY_RE =
  /^(authorization|cookie|set-cookie|password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credential)$/i;

function scrubString(raw: string): string {
  return redactSecrets(redactUrl(raw)).slice(0, MAX_LOG_STRING_LEN);
}

function scrubLogValue(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (depth > MAX_SCRUB_DEPTH) {
    return '[TRUNCATED]';
  }
  if (typeof value === 'string') {
    return scrubString(value);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    return '[CIRCULAR]';
  }
  seen.add(value);

  if (value instanceof Error) {
    return {
      name: value.name,
      message: scrubString(value.message),
    };
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubLogValue(item, depth + 1, seen));
  }
  const scrubbed: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (SENSITIVE_KEY_RE.test(key) && typeof entry === 'string') {
      scrubbed[key] = '[REDACTED]';
    } else {
      scrubbed[key] = scrubLogValue(entry, depth + 1, seen);
    }
  }
  return scrubbed;
}

function scrubData(data?: Record<string, unknown>): Record<string, unknown> | undefined {
  if (!data) return undefined;
  return scrubLogValue(data, 0, new WeakSet<object>()) as Record<string, unknown>;
}

function defaultStderrSink(line: string): void {
  process.stderr.write(line);
}

function formatTextLine(record: LogRecord): string {
  const prefix = `[${record.timestamp}] [${record.level.toUpperCase()}] [${record.component}] ${record.event}: ${record.message}`;
  if (!record.data || Object.keys(record.data).length === 0) {
    return `${prefix}\n`;
  }
  return `${prefix} ${JSON.stringify(record.data)}\n`;
}

export function createLogger(opts: CreateLoggerOptions = {}): KaroLogger {
  const component = opts.component ?? 'karo';
  const minLevel: LogLevel = opts.quiet ? 'error' : (opts.minLevel ?? 'info');
  const jsonLines = opts.jsonLines ?? true;
  const sink = opts.sink ?? defaultStderrSink;
  const runId = opts.runId;
  const correlationId = opts.correlationId;

  const emit = (
    level: LogLevel,
    event: string,
    message: string,
    data?: Record<string, unknown>
  ): void => {
    if (LEVEL_PRIORITY[level] < LEVEL_PRIORITY[minLevel]) {
      return;
    }
    const record: LogRecord = {
      timestamp: new Date().toISOString(),
      level,
      component,
      event: scrubString(event),
      ...(runId ? { runId } : {}),
      ...(correlationId ? { correlationId } : {}),
      message: scrubString(message),
      ...(data !== undefined ? { data: scrubData(data) } : {}),
    };
    const serialized = jsonLines ? `${JSON.stringify(record)}\n` : formatTextLine(record);
    sink(serialized);
  };

  return {
    child(childComponent, extra) {
      return createLogger({
        component: `${component}.${childComponent}`,
        minLevel: opts.minLevel,
        quiet: opts.quiet,
        jsonLines,
        noColor: opts.noColor,
        sink,
        runId: extra?.runId ?? runId,
        correlationId: extra?.correlationId ?? correlationId,
      });
    },
    debug(event, message, data) {
      emit('debug', event, message, data);
    },
    info(event, message, data) {
      emit('info', event, message, data);
    },
    warn(event, message, data) {
      emit('warn', event, message, data);
    },
    error(event, message, data) {
      emit('error', event, message, data);
    },
  };
}
