import type { IncomingMessage, ServerResponse } from 'http';
import app, { ensureBackendInitialized } from '../server.ts';

/**
 * Vercel Serverless Function entrypoint forwarding /api/* requests to the Express SOC app.
 */
export default async function handler(req: IncomingMessage, res: ServerResponse) {
  const parsed = new URL(req.url || '/api', 'http://localhost');
  const rewrittenPath = parsed.searchParams.get('__vercel_path');
  if (rewrittenPath !== null) {
    parsed.searchParams.delete('__vercel_path');
    const qs = parsed.searchParams.toString();
    req.url = `/api/${rewrittenPath}${qs ? `?${qs}` : ''}`;
  }
  await ensureBackendInitialized();
  return app(req as any, res as any);
}
