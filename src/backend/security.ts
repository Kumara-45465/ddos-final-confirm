import path from 'path';
import { Request, Response, NextFunction } from 'express';

/** API endpoints reachable without a session. Everything else is denied by default. */
const PUBLIC_API = new Set([
  'GET /api/health',
  'HEAD /api/health',
  'GET /api/auth/status',
  'POST /api/auth/login',
  'POST /api/auth/employee/login',
  'POST /api/auth/logout',
  'POST /api/auth/setup',
]);

export function normalizePath(p: string): string {
  // Express routes are case-insensitive and ignore a trailing slash, so compare the same way.
  return p.toLowerCase().replace(/\/+$/, '') || '/';
}

export function isApiPath(p: string): boolean {
  const n = normalizePath(p);
  return n === '/api' || n.startsWith('/api/');
}

export function isPublicApi(method: string, p: string): boolean {
  return PUBLIC_API.has(`${method.toUpperCase()} ${normalizePath(p)}`);
}

/**
 * Everything an employee (SECURITY_OPERATOR or ANALYST) may call. Administrators may call anything.
 * Add a route here only if it cannot change firewall, settings, datasets, models or accounts.
 */
const EMPLOYEE_API: ReadonlyArray<[method: 'GET' | 'POST', path: RegExp]> = [
  // Read-only monitoring
  ['GET', /^\/api\/dashboard\/stats$/],
  ['GET', /^\/api\/simulation\/status$/],
  ['GET', /^\/api\/monitoring\/interfaces$/],
  ['GET', /^\/api\/traffic$/],
  ['GET', /^\/api\/ips\/blacklist$/],
  ['GET', /^\/api\/security\/ids\/events$/],
  // Alerts and incident handling
  ['GET', /^\/api\/alerts$/],
  ['POST', /^\/api\/alerts\/[^/]+\/ack$/],
  ['GET', /^\/api\/incidents$/],
  ['GET', /^\/api\/incidents\/[^/]+\/history$/],
  ['POST', /^\/api\/incidents\/[^/]+\/status$/],
  ['POST', /^\/api\/incidents\/[^/]+\/notes$/],
  // Reports
  ['GET', /^\/api\/reports\/data$/],
  ['POST', /^\/api\/reports\/download-log$/],
  // Own account
  ['GET', /^\/api\/auth\/my-activity$/],
  ['POST', /^\/api\/auth\/change-password$/],
];

export function isEmployeeAllowed(method: string, p: string): boolean {
  const verb = method.toUpperCase() === 'HEAD' ? 'GET' : method.toUpperCase();
  const normalized = normalizePath(p);
  return EMPLOYEE_API.some(([m, pattern]) => m === verb && pattern.test(normalized));
}

/** While on a temporary password an employee may only replace it (or sign out, which is public). */
export function isPasswordChangeRoute(method: string, p: string): boolean {
  return method.toUpperCase() === 'POST' && normalizePath(p) === '/api/auth/change-password';
}

/** Response fields employees never receive: raw unmasked addresses and OS firewall commands. */
const EMPLOYEE_HIDDEN_FIELDS = new Set(['unmaskedRealIp', 'firewallRule', 'firewallCommand', 'command']);

export function redactForEmployee(body: unknown): unknown {
  if (body === undefined || body === null) return body;
  return JSON.parse(JSON.stringify(body, (key, value) => (EMPLOYEE_HIDDEN_FIELDS.has(key) ? undefined : value)));
}

export function isCrossOrigin(req: Request): boolean {
  const origin = req.headers.origin;
  if (!origin) return req.headers['sec-fetch-site'] === 'cross-site'; // curl and scripts send neither
  const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0]
    .trim();
  try {
    return new URL(origin).host !== expectedHost;
  } catch {
    return true;
  }
}

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

/** First-run setup is only accepted from the machine running the server (not proxied, no DNS rebinding). */
export function isLocalSetupRequest(req: Request): boolean {
  const host = String(req.headers.host || '').replace(/:\d+$/, '').toLowerCase();
  return (
    LOOPBACK.has(req.socket.remoteAddress || '') &&
    !req.headers['x-forwarded-for'] &&
    !req.headers.forwarded &&
    ['localhost', '127.0.0.1', '[::1]'].includes(host)
  );
}

export function securityHeaders(production: boolean) {
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "img-src 'self' data: blob: https://tile.openstreetmap.org https://*.tile.openstreetmap.org",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
  return (req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    // OpenStreetMap tile servers require a referrer, so send the origin only.
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (production) res.setHeader('Content-Security-Policy', csp);
    if (isApiPath(req.path)) res.setHeader('Cache-Control', 'no-store');
    next();
  };
}

/** Small fixed-window limiter for sign-in attempts per client address, across all usernames. */
export function loginRateLimiter(max = 20, windowMs = 15 * 60 * 1000) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    if (hits.size > 5000) for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
    const key = req.ip || 'unknown';
    let entry = hits.get(key);
    if (!entry || entry.resetAt <= now) hits.set(key, (entry = { count: 0, resetAt: now + windowMs }));
    if (++entry.count > max) {
      res.setHeader('Retry-After', String(Math.ceil((entry.resetAt - now) / 1000)));
      return res.status(429).json({ error: 'Too many sign-in attempts. Please wait and try again.' });
    }
    next();
  };
}

/** True when `candidate` is `root` itself or lives inside it. */
export function isInsideDirectory(root: string, candidate: string): boolean {
  const rel = path.relative(path.resolve(root), path.resolve(candidate));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}
