import './src/backend/envConfig.ts';
import express, { Request, Response, NextFunction } from 'express';
import multer from 'multer';
import fs from 'fs';
import net from 'net';
import path from 'path';
import crypto from 'crypto';
import AdmZip from 'adm-zip';
import { fileURLToPath } from 'url';
import { SQLiteService } from './src/backend/db.ts';
import { SimulationService } from './src/backend/simulationService.ts';
import { IpForensicsEngine } from './src/ml/ipForensics.ts';
import { AntivirusEngine } from './src/backend/antivirusEngine.ts';
import type { AdminUser, Incident } from './src/ml/types.ts';
import { AuthService } from './src/backend/authService.ts';
import { IncidentService, IncidentError } from './src/backend/incidentService.ts';
import { FEATURE_NAMES_21 } from './src/ml/preprocessor.ts';
import {
  getEnvironmentValidationReport,
  isVercelServerless,
  resolveRuntimeDataDir,
  resolveTrustProxySetting,
} from './src/backend/envConfig.ts';
import {
  securityHeaders,
  loginRateLimiter,
  isApiPath,
  isPublicApi,
  isCrossOrigin,
  isLocalSetupRequest,
  isInsideDirectory,
  isEmployeeAllowed,
  isPasswordChangeRoute,
  redactForEmployee,
} from './src/backend/security.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT || 3000);
// Local-only by default. Set HOST=0.0.0.0 (with a strong ADMIN_PASSCODE and HTTPS) to expose it.
const HOST = process.env.HOST || '127.0.0.1';
app.set('trust proxy', resolveTrustProxySetting(process.env.TRUST_PROXY));

app.disable('x-powered-by');
const isProduction = process.env.NODE_ENV === 'production';
app.use(securityHeaders(isProduction));

// Access control runs before any body is parsed or any file is accepted.
app.use(async (req: Request, res: Response, next: NextFunction) => {
  if (!isApiPath(req.path)) return next();
  try {
    await ensureBackendInitialized();
  } catch (err) {
    return next(err);
  }
  const safeMethod = ['GET', 'HEAD', 'OPTIONS'].includes(req.method);
  if (!safeMethod && isCrossOrigin(req)) {
    return res.status(403).json({ error: 'Cross-origin request rejected.' });
  }
  if (isPublicApi(req.method, req.path)) return next();
  // Unauthenticated traffic is still counted by the live monitor.
  const session = authService.getSession(extractToken(req));
  if (!session) {
    simService?.observeLiveHttpRequest(getClientIp(req), req.method, req.originalUrl, 256, true);
    if (safeMethod) return res.status(401).json({ error: 'Authentication required.' });
    return requireAdmin(req, res, next);
  }
  if (session.user.role === 'SUPER_ADMIN') return requireAdmin(req, res, next);

  // Employee session: default deny.
  if (session.mustChangePassword && !isPasswordChangeRoute(req.method, req.path)) {
    return res.status(403).json({
      error: 'Change your temporary password before continuing.',
      code: 'PASSWORD_CHANGE_REQUIRED',
    });
  }
  if (!isEmployeeAllowed(req.method, req.path)) {
    authService.recordEmployeeActivity(
      session.user, 'ACCESS_DENIED', `${req.method} ${req.path}`, getClientIp(req), 'WARNING'
    );
    return res.status(403).json({ error: 'Your role does not permit this operation.', code: 'FORBIDDEN' });
  }
  (req as any).userSession = session;
  const sendJson = res.json.bind(res);
  res.json = (body: any) => sendJson(redactForEmployee(body));
  next();
});

app.use('/api/auth', express.json({ limit: '16kb' }));
app.use('/api/auth/login', loginRateLimiter());
app.use('/api/auth/employee/login', loginRateLimiter());
app.use(express.json({ limit: '25mb' }));

// Upload directories & multer instances
const runtimeDataDir = resolveRuntimeDataDir();
const uploadDir = path.join(runtimeDataDir, 'uploads');
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const datasetUpload = multer({
  dest: uploadDir,
  limits: { fileSize: 500 * 1024 * 1024 }, // 500 MB for large Orion 2026 CSV/ZIP archives
});

const avMemoryUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024 },
});

// Singletons
const db = new SQLiteService(runtimeDataDir);
let simService: SimulationService;
const avEngine = new AntivirusEngine();
const authService = new AuthService();
authService.attachEmployeeStore(db);
const incidents = new IncidentService(db);

let backendInitPromise: Promise<void> | null = null;

async function initBackend() {
  await db.initialize();
  simService = new SimulationService(db);
  console.log('Database, DatasetManager (TSD-DDoS 2026 / Orion 2026), and RL Defense Engine initialized.');
}

export function ensureBackendInitialized(): Promise<void> {
  if (!backendInitPromise) {
    backendInitPromise = initBackend().catch((err) => {
      backendInitPromise = null;
      throw err;
    });
  }
  return backendInitPromise;
}

function getClientIp(req: Request): string {
  // Rely exclusively on Express req.ip governed by explicit `trust proxy` configuration
  // so untrusted clients cannot spoof arbitrary X-Forwarded-For source IPs.
  const raw = req.ip || req.socket?.remoteAddress || '127.0.0.1';
  return String(raw).replace(/^::ffff:/, '').trim() || '127.0.0.1';
}

function extractToken(req: Request): string | undefined {
  const authHeader = req.headers.authorization;
  if (authHeader?.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const cookieHeader = req.headers.cookie;
  if (cookieHeader) {
    const parts = cookieHeader.split(';');
    for (const part of parts) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const key = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).trim();
      if (key === 'sentinel_session' && val) {
        return decodeURIComponent(val);
      }
    }
  }
  return undefined;
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const attrs = [
    `sentinel_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${12 * 3600}`,
    'SameSite=Strict',
    ...(isHttps ? ['Secure'] : []),
  ];
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const attrs = [
    'sentinel_session=',
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    'SameSite=Strict',
    ...(isHttps ? ['Secure'] : []),
  ];
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function requireAdmin(req: Request, res: Response, next: NextFunction) {
  const token = extractToken(req);
  const session = authService.getSession(token);
  const clientIp = getClientIp(req);

  if (!session) {
    authService.recordSystemAudit(
      'UNAUTHORIZED_ATTEMPT',
      'anonymous',
      clientIp,
      'WARNING',
      `Blocked unauthenticated request to ${req.method} ${req.originalUrl}`
    );
    return res.status(401).json({
      error: 'Administrator authentication required for this operation.',
      setupRequired: authService.isSetupRequired(),
    });
  }

  if (session.user.role !== 'SUPER_ADMIN') {
    return res.status(403).json({ error: 'Administrator role required for this operation.', code: 'FORBIDDEN' });
  }

  (req as any).adminSession = session;
  (req as any).userSession = session;
  next();
}

/** Any signed-in user. Which routes employees reach is decided by the API gate above. */
function requireSession(req: Request, res: Response, next: NextFunction) {
  const session = authService.getSession(extractToken(req));
  if (!session) return res.status(401).json({ error: 'Authentication required.' });
  (req as any).userSession = session;
  next();
}

// WAF & Honeypot Interception + Live Monitor Telemetry Middleware
app.use((req: Request, res: Response, next) => {
  const url = req.originalUrl || req.url;
  if (
    url.startsWith('/@') ||
    url.startsWith('/node_modules') ||
    url.startsWith('/src') ||
    url.startsWith('/assets') ||
    url.endsWith('.tsx') ||
    url.endsWith('.ts') ||
    url.endsWith('.js') ||
    url.endsWith('.css') ||
    url.endsWith('.ico') ||
    url.endsWith('.svg') ||
    url.endsWith('.png') ||
    url.endsWith('.jpg')
  ) {
    return next();
  }

  const clientIp = getClientIp(req);
  const lowerUrl = url.toLowerCase();

  if (simService && url.startsWith('/api')) {
    const pathOnly = lowerUrl.split('?')[0];
    const isSimulationOrManualControl =
      pathOnly.startsWith('/api/map/probe-ip') ||
      pathOnly.startsWith('/api/simulation/') ||
      pathOnly.startsWith('/api/rl/distributed/simulate') ||
      pathOnly.startsWith('/api/distributed-rl/simulate') ||
      pathOnly.startsWith('/api/distributed-rl/benchmark') ||
      pathOnly.startsWith('/api/train') ||
      pathOnly === '/api/predict/batch' ||
      pathOnly.startsWith('/api/antivirus/simulate');
    const isUiBackgroundPoll =
      req.method === 'GET' &&
      (pathOnly === '/api/health' ||
        pathOnly.startsWith('/api/map/attacks') ||
        pathOnly.startsWith('/api/map/stream') ||
        pathOnly === '/api/simulation/status' ||
        pathOnly === '/api/auth/status' ||
        pathOnly === '/api/auth/audit-logs' ||
        pathOnly === '/api/dashboard/stats' ||
        pathOnly === '/api/model/status' ||
        pathOnly === '/api/rewards' ||
        pathOnly === '/api/ips/blacklist' ||
        pathOnly === '/api/dataset/info' ||
        pathOnly === '/api/alerts' ||
        pathOnly.startsWith('/api/incidents') ||
        pathOnly === '/api/employees' ||
        pathOnly === '/api/employees/activity' ||
        pathOnly === '/api/security/ids/events' ||
        pathOnly === '/api/security/investigations' ||
        pathOnly === '/api/reports/data' ||
        pathOnly === '/api/auth/my-activity' ||
        pathOnly.startsWith('/api/firewall/') ||
        pathOnly.startsWith('/api/antivirus/') ||
        pathOnly === '/api/monitoring/interfaces' ||
        pathOnly === '/api/distributed-rl/status' ||
        pathOnly === '/api/env/status' ||
        pathOnly === '/api/settings');
    const contentLen = Number(req.headers['content-length'] || 256);
    simService.observeLiveHttpRequest(
      clientIp,
      req.method,
      url,
      Number.isFinite(contentLen) ? contentLen : 256,
      !isUiBackgroundPoll && !isSimulationOrManualControl
    );
  }

  const isHoneypot =
    lowerUrl.includes('/.env') ||
    lowerUrl.includes('/wp-login') ||
    lowerUrl.includes('/.git') ||
    lowerUrl.includes('/phpmyadmin') ||
    lowerUrl.includes('/actuator') ||
    lowerUrl.includes('/shell.php') ||
    lowerUrl.includes('/admin/config.json');

  if (isHoneypot) {
    const event = avEngine.inspectHttpRequest(url, req.method, req.body, req.headers, clientIp);
    if (simService && event) {
      db.insertAlert({
        id: `ALT-HCK-${Date.now().toString(36).toUpperCase()}`,
        timestamp: Date.now(),
        severity: 'CRITICAL',
        title: 'Honeypot Trap Triggered',
        message: `Source ${clientIp} probed decoy path ${url}.`,
        srcIp: clientIp,
        attackType: 'HONEYPOT_INTRUSION',
        recommendedAction: 'ESCALATE_FOR_APPROVAL',
        acknowledged: false,
      });

      simService.emitIdsEventToMap(
        {
          id: `IDS-HCK-${Date.now().toString(36).toUpperCase()}`,
          timestamp: Date.now(),
          category: 'PORT_SCAN',
          severity: 'CRITICAL',
          srcIp: clientIp,
          dstIp: 'Host-Port-3000',
          title: `Honeypot decoy path probed (${url})`,
          evidence: [url],
          confidence: 0.99,
          recommendedAction: 'ESCALATE_FOR_APPROVAL',
          preventionApplied: false,
          investigationStatus: 'OPEN',
        },
        'LIVE_DETECTION'
      );

      if (!simService.threatIntel.isProtectedIp(clientIp)) {
        simService
          .killIp(clientIp, `Honeypot Trap Triggered (${url})`, undefined, 'DIRECT', 99)
          .catch(() => { });
      }
    }

    return res.status(403).json({
      error: 'SECURITY_SENTINEL_HONEYPOT_BLOCKED',
      message: 'Access Denied: Intrusion decoy endpoint triggered and logged.',
      ip: clientIp,
      endpoint: url,
      timestamp: Date.now(),
    });
  }

  if (url.startsWith('/api') && !url.startsWith('/api/auth')) {
    // Incident notes are free text in which analysts quote attack payloads. They are stored through
    // bound SQL parameters and rendered as text, so only that one field skips signature matching.
    let inspectedBody = req.body || {};
    if (req.method === 'POST' && /^\/api\/incidents\/[^/]+\/(notes|status)\/?$/i.test(req.path) && authService.getSession(extractToken(req))) {
      const { note: _note, ...rest } = inspectedBody;
      inspectedBody = rest;
    }
    const event = avEngine.inspectHttpRequest(url, req.method, inspectedBody, req.headers, clientIp);
    if (event && (event.attackType === 'SQL_INJECTION' || event.attackType === 'COMMAND_INJECTION')) {
      if (simService) {
        simService.emitIdsEventToMap(
          {
            id: `IDS-WAF-${Date.now().toString(36).toUpperCase()}`,
            timestamp: Date.now(),
            category: 'WAF_INTRUSION',
            severity: 'CRITICAL',
            srcIp: clientIp,
            dstIp: 'Host-Port-3000',
            title: `WAF blocked ${event.attackType} attempt`,
            evidence: [event.attackType],
            confidence: 0.96,
            recommendedAction: 'TEMPORARY_BLOCK',
            preventionApplied: false,
            investigationStatus: 'OPEN',
          },
          'LIVE_DETECTION'
        );
      }
      if (simService && !simService.threatIntel.isProtectedIp(clientIp)) {
        simService
          .killIp(clientIp, `WAF Exploit Intercept: ${event.attackType}`, undefined, 'DIRECT', 96)
          .catch(() => { });
      }
      return res.status(400).json({
        error: 'WAF_MALICIOUS_PAYLOAD_REJECTED',
        threatType: event.attackType,
        message: 'Request rejected by WAF signature inspection.',
      });
    }
  }

  next();
});

function registerRoute(method: 'get' | 'post' | 'delete', route: string, ...handlers: any[]) {
  // All browser/API endpoints live under /api so they consistently pass through
  // the API security middleware above. Do not expose duplicate unprefixed aliases.
  const apiRoute = route.startsWith('/') ? `/api${route}` : `/api/${route}`;
  app[method](apiRoute, ...handlers);
}

// -------------------------------------------------------------
// 1. Health Endpoint
// -------------------------------------------------------------
registerRoute('get', '/health', (_req: Request, res: Response) => {
  res.json({
    status: 'OK',
    operatingMode: simService ? simService.state.operatingMode : 'MONITOR',
    firewallMode: simService ? simService.firewallService.executionMode : 'MONITOR',
    timestamp: Date.now(),
    uptime: process.uptime(),
    activeModel: simService ? simService.state.activeModelType : 'DQN_ADAPTIVE',
    activeDatasetId: simService ? simService.state.activeDatasetId : 'tsd-ddos-2026-detection-train',
  });
});

// -------------------------------------------------------------
// 2. Dashboard Stats & Telemetry
// -------------------------------------------------------------
registerRoute('get', '/dashboard/stats', (_req: Request, res: Response) => {
  try {
    const stats = db.getAggregatedStats();
    const telemetry = simService.rewardEngineAdaptive.getTelemetry();
    const rules = db.getFirewallRules();
    const fingerprints = IpForensicsEngine.getAllFingerprints();
    const alerts = db.getAlerts(25);
    const versions = db.getModelVersions();
    const activeVersion =
      versions.find((v) => v.modelType === simService.state.activeModelType && v.isActive) || versions[0] || null;
    const ifSummary = simService.getNetworkInterfacesSummary();

    res.json({
      ...stats,
      operatingMode: simService.state.operatingMode,
      firewallMode: simService.firewallService.executionMode,
      activeDatasetId: simService.state.activeDatasetId,
      activeModelVersion: activeVersion?.versionTag || 'Untrained',
      evaluatedTestAccuracy: activeVersion?.testMetrics?.accuracy ?? null,
      evaluatedTestF1: activeVersion?.testMetrics?.f1Score ?? null,
      cumulativeReward: simService.state.cumulativeReward,
      currentFnrPenalty: simService.rewardEngineAdaptive.activePenaltyFN,
      packetsDropped: simService.state.totalPacketsKilled,
      bandwidthSavedBytes: simService.state.totalBytesSaved,
      activeRulesCount: rules.filter((r) => r.status === 'ACTIVE').length,
      pendingApprovalsCount: rules.filter((r) => r.status === 'PENDING_APPROVAL').length,
      activeFingerprintsCount: fingerprints.length,
      unacknowledgedAlerts: alerts.filter((a) => !a.acknowledged).length,
      telemetry,
      liveHttpMetrics10s: ifSummary.liveHttpMetrics10s,
      distributedSummary: (() => {
        const drl = simService.getDistributedRLStatus();
        return {
          isTrained: drl.isTrained,
          versionTag: drl.versionTag,
          globalRequestsPerSec: drl.liveTelemetry.globalRequestsPerSec,
          uniqueSourceIps: drl.liveTelemetry.uniqueSourceIps,
          suspiciousSourceCount: drl.liveTelemetry.suspiciousSourceCount,
          newIpArrivalRate: drl.liveTelemetry.newIpArrivalRate,
          inferredPattern: drl.latestDecision?.telemetry?.inferredPattern || drl.liveTelemetry.inferredPattern,
          selectedAction: drl.latestDecision?.selectedAction || 'ALLOW_TRAFFIC',
          mitigationEffectiveness: drl.latestDecision?.mitigationEffectiveness ?? 1,
          legitimatePreserved: drl.latestDecision?.legitimateTrafficPreserved ?? 1,
          decisionsCount: drl.recentDecisions.length,
        };
      })(),
      simulationState: {
        isRunning: simService.state.isRunning,
        operatingMode: simService.state.operatingMode,
        speedMs: simService.state.speedMs,
        currentStage: simService.state.currentStage,
        activeModelType: simService.state.activeModelType,
        lastStatus: simService.state.lastStatus,
      },
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 3. Operating Mode & Live OS Interfaces
// -------------------------------------------------------------
registerRoute('post', '/mode', (req: Request, res: Response) => {
  try {
    const mode = req.body.operatingMode;
    if (mode !== 'MONITOR' && mode !== 'SIMULATION') {
      return res.status(400).json({ error: 'operatingMode must be MONITOR or SIMULATION.' });
    }
    simService.setOperatingMode(mode);
    res.json({
      operatingMode: simService.state.operatingMode,
      isRunning: simService.state.isRunning,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/monitoring/interfaces', (_req: Request, res: Response) => {
  try {
    res.json(simService.getNetworkInterfacesSummary());
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 4. Traffic Stream, Predictions & Custom Flow Analysis
// -------------------------------------------------------------
registerRoute('get', '/traffic', (req: Request, res: Response) => {
  try {
    const limit = parseInt(req.query.limit as string) || 100;
    const recents = db.getRecentPredictions(limit);
    res.json({
      total: recents.length,
      operatingMode: simService.state.operatingMode,
      records: recents,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/predict', (req: Request, res: Response) => {
  try {
    let sample = req.body.sample;
    if (!sample) {
      const pool = simService.testSet.length > 0 ? simService.testSet : simService.dataset;
      if (pool.length === 0) {
        return res.status(400).json({ error: 'No dataset records loaded.' });
      }
      sample = pool[Math.floor(Math.random() * pool.length)];
    }
    const modelType = req.body.modelType;
    const onlineLearn = req.body.onlineLearn !== false;
    const modeOverride = req.body.operatingMode || (req.body.sample ? 'MONITOR' : 'SIMULATION');

    const result = simService.processSingleSample(sample, modelType, onlineLearn, modeOverride);
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/detect/analyze', async (req: Request, res: Response) => {
  try {
    const sample = req.body.sample;
    if (!sample) {
      return res.status(400).json({ error: 'Flow telemetry payload `sample` is required.' });
    }
    const result = simService.processSingleSample(
      sample,
      req.body.modelType,
      false,
      simService.state.operatingMode
    );
    if (sample.srcIp && !simService.geoIpService.isPrivateOrReservedIp(sample.srcIp)) {
      result.geo = await simService.geoIpService.lookupIp(sample.srcIp);
    }
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/predict/batch', (req: Request, res: Response) => {
  try {
    const count = Math.min(100, parseInt(req.body.count as string) || 10);
    const pool = simService.testSet.length > 0 ? simService.testSet : simService.dataset;
    const results = [];
    for (let i = 0; i < count && pool.length > 0; i++) {
      const sample = pool[Math.floor(Math.random() * pool.length)];
      results.push(simService.processSingleSample(sample, req.body.modelType, req.body.onlineLearn !== false, 'SIMULATION'));
    }
    res.json({ count: results.length, results });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 5. Global Attack Map (Leaflet + OpenStreetMap + SSE Live Feed)
// -------------------------------------------------------------
registerRoute('get', '/map/attacks', async (req: Request, res: Response) => {
  try {
    const rawMinutes = req.query.minutesBack ? Number(req.query.minutesBack) : undefined;
    const rawHours = req.query.hoursBack ? Number(req.query.hoursBack) : undefined;
    const data = await simService.getAttackMapData({
      attackType: req.query.attackType as string,
      country: req.query.country as string,
      severity: req.query.severity as string,
      originCategory: req.query.originCategory as string,
      minutesBack: Number.isFinite(rawMinutes) && (rawMinutes as number) > 0 ? rawMinutes : undefined,
      hoursBack: Number.isFinite(rawHours) && (rawHours as number) > 0 ? rawHours : undefined,
    });
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/map/stream', async (req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  const attackTypeFilter = String(req.query.attackType || 'ALL').toUpperCase();
  const severityFilter = String(req.query.severity || 'ALL').toLowerCase();
  const countryFilter = String(req.query.country || 'ALL');
  const originFilter = String(req.query.originCategory || 'ALL').toUpperCase();
  const rawMinutes = req.query.minutesBack ? Number(req.query.minutesBack) : undefined;
  const rawHours = req.query.hoursBack ? Number(req.query.hoursBack) : undefined;

  let closed = false;
  simService.activeMapStreamClients += 1;

  const sendEvent = (eventName: string, payload: any) => {
    if (closed) return;
    try {
      res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
    } catch {
      closed = true;
    }
  };

  const markerMatchesFilters = (m: any): boolean => {
    if (!m) return false;
    if (attackTypeFilter !== 'ALL' && String(m.attackType || '').toUpperCase() !== attackTypeFilter) return false;
    if (severityFilter !== 'all' && String(m.severity || '').toLowerCase() !== severityFilter) return false;
    if (countryFilter !== 'ALL' && String(m.country || '') !== countryFilter) return false;
    if (originFilter !== 'ALL' && String(m.originCategory || '').toUpperCase() !== originFilter) return false;
    return true;
  };

  const onAttack = (payload: any) => {
    if (payload?.marker && markerMatchesFilters(payload.marker)) {
      sendEvent('attack', payload);
    } else if (payload?.liveStatus) {
      sendEvent('telemetry', { type: 'telemetry', liveStatus: payload.liveStatus });
    }
  };

  const onCluster = (payload: any) => {
    if (originFilter !== 'ALL' && String(payload?.cluster?.originCategory || '').toUpperCase() !== originFilter) {
      return;
    }
    sendEvent('cluster', payload);
  };

  const onTelemetry = (payload: any) => {
    sendEvent('telemetry', payload);
  };

  simService.mapEventBus.on('map:attack', onAttack);
  simService.mapEventBus.on('map:cluster', onCluster);
  simService.mapEventBus.on('map:telemetry', onTelemetry);

  try {
    const initialSnapshot = await simService.getAttackMapData({
      attackType: attackTypeFilter,
      severity: req.query.severity as string,
      country: countryFilter,
      originCategory: originFilter,
      minutesBack: Number.isFinite(rawMinutes) && (rawMinutes as number) > 0 ? rawMinutes : undefined,
      hoursBack: Number.isFinite(rawHours) && (rawHours as number) > 0 ? rawHours : undefined,
    });
    sendEvent('snapshot', initialSnapshot);
  } catch (err: any) {
    sendEvent('telemetry', {
      type: 'telemetry',
      liveStatus: simService.getLiveTelemetryStatus(),
      error: err?.message,
    });
  }

  const heartbeat = setInterval(() => {
    if (closed) return;
    sendEvent('heartbeat', {
      timestamp: Date.now(),
      liveStatus: simService.getLiveTelemetryStatus(),
    });
  }, 5000);

  req.on('close', () => {
    closed = true;
    clearInterval(heartbeat);
    simService.activeMapStreamClients = Math.max(0, simService.activeMapStreamClients - 1);
    simService.mapEventBus.off('map:attack', onAttack);
    simService.mapEventBus.off('map:cluster', onCluster);
    simService.mapEventBus.off('map:telemetry', onTelemetry);
  });
});

registerRoute('post', '/map/probe-ip', async (req: Request, res: Response) => {
  try {
    const rawIp = String(req.body?.ip || '').trim().replace(/^::ffff:/, '');
    if (!rawIp || net.isIP(rawIp) === 0) {
      return res.status(400).json({ error: 'Please enter a valid public IPv4 or IPv6 address.' });
    }

    const geo = await simService.geoIpService.lookupIp(rawIp);
    if (geo.status === 'PRIVATE_OR_RESERVED' || geo.isPrivateOrReserved) {
      return res.status(400).json({
        error: `IP ${rawIp} is a private, loopback, or reserved address and cannot be plotted on the public Global Attack Map.`,
        geo,
      });
    }

    let reputation = null;
    try {
      reputation = await simService.threatIntel.checkIpReputation(rawIp);
    } catch {
      // Non-fatal; GeoIP result still stands
    }

    const attackType = String(req.body?.attackType || 'SUSPICIOUS_ANOMALY').toUpperCase();
    const rawSeverity = String(req.body?.severity || 'High').toLowerCase();
    const severityLevel =
      rawSeverity === 'critical'
        ? 'Critical'
        : rawSeverity === 'high'
          ? 'High'
          : rawSeverity === 'moderate' || rawSeverity === 'medium'
            ? 'Moderate'
            : rawSeverity === 'low'
              ? 'Low'
              : 'High';

    const plotOnMap = req.body?.plotOnMap !== false;
    let marker: Record<string, any> | null = null;

    if (geo.status === 'RESOLVED' && geo.latitude !== null && geo.longitude !== null) {
      const now = Date.now();
      const trafficId = `GEO-PROBE-${now}-${crypto.randomUUID().slice(0, 8)}`;
      marker = {
        trafficId,
        srcIp: rawIp,
        country: geo.country,
        countryCode: geo.countryCode,
        city: geo.city,
        latitude: geo.latitude,
        longitude: geo.longitude,
        isp: geo.isp,
        asn: geo.asn,
        attackType,
        severity: severityLevel,
        timestamp: now,
        confidence: 0.92,
        operatingMode: 'MANUAL_PROBE',
        originCategory: 'MANUAL_PROBE',
        datasetSource: 'MANUAL_PROBE',
      };

      if (plotOnMap) {
        db.insertPrediction({
          trafficId,
          timestamp: now,
          modelType: simService.state.activeModelType,
          modelVersion: 'GEOIP-PROBE',
          prediction: 1,
          actualLabel: 1,
          confidence: 0.92,
          isCorrect: true,
          reward: 0,
          recommendedResponse: 'ALERT',
          attackType,
          severityLevel,
          stage: simService.state.currentStage || 1,
          datasetSource: 'MANUAL_PROBE',
          operatingMode: 'MONITOR',
          srcIp: rawIp,
          dstIp: '0.0.0.0',
          srcPort: 0,
          dstPort: 443,
          packetCount: 1,
          byteCount: 64,
          flowDuration: 0,
          packetRate: 1,
          protocolName: 'TCP',
          geo,
          mitigationStatus: 'MONITORED',
          reasons: [
            `Manual IP GeoIP probe plotted on Global Attack Map (${geo.city}, ${geo.country})`,
          ],
        });
        simService.emitManualProbeToMap(marker);
      }
    }

    res.json({
      geo,
      reputation,
      marker,
      plotted: Boolean(marker && plotOnMap),
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 6. Alerts, Metrics, Rewards, Learning, Comparison
// -------------------------------------------------------------
registerRoute('get', '/alerts', (req: Request, res: Response) => {
  try {
    const limit = parseInt(req.query.limit as string) || 150;
    const alerts = db.getAlerts(limit);
    res.json({ total: alerts.length, alerts });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/alerts/:id/ack', requireSession, (req: Request, res: Response) => {
  handleIncidentAction(req, res, 'INCIDENT_ACKNOWLEDGED', (actor) => incidents.acknowledge(req.params.id, actor));
});

// -------------------------------------------------------------
// Incident Management (administrators and employees; never touches the firewall)
// -------------------------------------------------------------
function handleIncidentAction(
  req: Request,
  res: Response,
  activity: string,
  action: (actor: AdminUser) => Incident
) {
  try {
    const actor: AdminUser = (req as any).userSession.user;
    const incident = action(actor);
    if (actor.role !== 'SUPER_ADMIN') {
      authService.recordEmployeeActivity(actor, activity, `Incident ${incident.id} is ${incident.status}.`, getClientIp(req));
    }
    res.json({ success: true, message: 'Incident updated', incident });
  } catch (err: any) {
    if (err instanceof IncidentError) return res.status(err.status).json({ error: err.message });
    console.error(err);
    res.status(500).json({ error: 'Could not update the incident.' });
  }
}

registerRoute('get', '/incidents', requireSession, (req: Request, res: Response) => {
  const limit = parseInt(req.query.limit as string) || 150;
  res.json({ incidents: incidents.list(req.query.status, limit) });
});

registerRoute('get', '/incidents/:id/history', requireSession, (req: Request, res: Response) => {
  try {
    res.json(incidents.history(req.params.id));
  } catch (err: any) {
    if (err instanceof IncidentError) return res.status(err.status).json({ error: err.message });
    res.status(500).json({ error: 'Could not load the incident.' });
  }
});

registerRoute('post', '/incidents/:id/status', requireSession, (req: Request, res: Response) => {
  handleIncidentAction(req, res, 'INCIDENT_STATUS_CHANGED', (actor) =>
    incidents.setStatus(req.params.id, req.body?.status, req.body?.note, actor)
  );
});

registerRoute('post', '/incidents/:id/notes', requireSession, (req: Request, res: Response) => {
  handleIncidentAction(req, res, 'INCIDENT_NOTE_ADDED', (actor) => incidents.addNote(req.params.id, req.body?.note, actor));
});

// -------------------------------------------------------------
// Employee Management (administrator only)
// -------------------------------------------------------------
const adminName = (req: Request): string => (req as any).adminSession.user.username;
const sendResult = (res: Response, result: { success: boolean; error?: string }) =>
  res.status(result.success ? 200 : result.error === 'Employee not found.' ? 404 : 400).json(result);

registerRoute('get', '/employees', requireAdmin, (_req: Request, res: Response) => {
  res.json({ employees: authService.listEmployees() });
});

registerRoute('get', '/employees/activity', requireAdmin, (req: Request, res: Response) => {
  const id = typeof req.query.id === 'string' && req.query.id ? req.query.id : undefined;
  res.json({ activity: authService.getEmployeeActivity(id, parseInt(req.query.limit as string) || 200) });
});

registerRoute('post', '/employees', requireAdmin, (req: Request, res: Response) => {
  sendResult(res, authService.createEmployee(req.body || {}, adminName(req), getClientIp(req)));
});

registerRoute('post', '/employees/:id/status', requireAdmin, (req: Request, res: Response) => {
  sendResult(res, authService.setEmployeeActive(req.params.id, req.body?.active, adminName(req), getClientIp(req)));
});

registerRoute('post', '/employees/:id/role', requireAdmin, (req: Request, res: Response) => {
  sendResult(res, authService.setEmployeeRole(req.params.id, req.body?.role, adminName(req), getClientIp(req)));
});

registerRoute('post', '/employees/:id/reset-password', requireAdmin, (req: Request, res: Response) => {
  sendResult(res, authService.resetEmployeePassword(req.params.id, adminName(req), getClientIp(req)));
});

registerRoute('get', '/metrics', (_req: Request, res: Response) => {
  try {
    res.json(db.getAggregatedStats());
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/rewards', (_req: Request, res: Response) => {
  try {
    const episodes = db.getTrainingEpisodes(150);
    const telemetry = simService.rewardEngineAdaptive.getTelemetry();
    res.json({
      cumulativeReward: simService.state.cumulativeReward,
      currentFnrPenalty: simService.rewardEngineAdaptive.activePenaltyFN,
      currentFprPenalty: simService.rewardEngineAdaptive.activePenaltyFP,
      episodes,
      telemetry,
      currentTP: telemetry.currentTP,
      currentTN: telemetry.currentTN,
      currentFP: telemetry.currentFP,
      currentFN: telemetry.currentFN,
      recentFNR: telemetry.recentFNR,
      recentFPR: telemetry.recentFPR,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/learning', (_req: Request, res: Response) => {
  try {
    const telemetry = simService.rewardEngineAdaptive.getTelemetry();
    const versions = db.getModelVersions();
    const activeDqn =
      versions.find((v) => v.modelType === simService.state.activeModelType && v.isActive) || versions[0] || null;
    res.json({
      mode: 'ADAPTIVE_REINFORCEMENT_LEARNING',
      currentModelVersion: activeDqn?.versionTag || 'v0.0.0',
      dqnAdaptive: {
        trained: simService.dqnAdaptive.isTrained,
        epsilon: simService.dqnAdaptive.config.epsilon,
        stepCount: simService.dqnAdaptive.getStepCount(),
        replayBufferSize: simService.dqnAdaptive.getReplayBufferSize(),
      },
      dqnStandard: {
        trained: simService.dqnStandard.isTrained,
        epsilon: simService.dqnStandard.config.epsilon,
        stepCount: simService.dqnStandard.getStepCount(),
        replayBufferSize: simService.dqnStandard.getReplayBufferSize(),
      },
      rewardConfig: simService.rewardEngineAdaptive.config,
      telemetry,
      adjustmentLog: telemetry.adjustmentLog,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/model-comparison', (_req: Request, res: Response) => {
  try {
    const results = simService.runModelComparison();
    res.json({
      timestamp: Date.now(),
      totalTestSamples: simService.testSet.length,
      datasetId: simService.state.activeDatasetId,
      stages: [0, 1, 2, 3, 4],
      results,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/experiments/comparison', (_req: Request, res: Response) => {
  try {
    const results = simService.runModelComparison();
    res.json({
      timestamp: Date.now(),
      totalTestSamples: simService.testSet.length,
      datasetId: simService.state.activeDatasetId,
      stages: [0, 1, 2, 3, 4],
      results,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 7. IP Intelligence, Whitelist / Blacklist / Trusted Lists & Forensics
// -------------------------------------------------------------
registerRoute('get', '/forensics', (_req: Request, res: Response) => {
  try {
    res.json({
      fingerprints: IpForensicsEngine.getAllFingerprints(),
      blacklistedSources: simService.getBlacklistedIps(),
      disclaimer:
        'IP forensics analyzes observable metadata and traffic fingerprints only. Encrypted HTTPS payloads are never decrypted, and private/reserved IPs are never geo-mapped.',
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/intel/lookup/:ip', async (req: Request, res: Response) => {
  try {
    const rep = await simService.threatIntel.checkIpReputation(req.params.ip);
    res.json(rep);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/intel/lists', (_req: Request, res: Response) => {
  try {
    res.json({
      lists: db.getIpLists(),
      protectedSystemIps: simService.threatIntel.getProtectedIps(),
      abuseIpDbConfigured: simService.threatIntel.isAbuseIpDbConfigured(),
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/intel/lists', requireAdmin, (req: Request, res: Response) => {
  try {
    const { ip, listType, reason } = req.body;
    if (!ip || !['WHITELIST', 'BLACKLIST', 'TRUSTED'].includes(listType)) {
      return res.status(400).json({ error: 'Valid IP and listType (WHITELIST, BLACKLIST, TRUSTED) required.' });
    }
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    db.setIpListEntry(ip.trim(), listType, reason || `Added to ${listType} by ${adminUser}`, adminUser);
    authService.recordSystemAudit('SYSTEM_ACTION', adminUser, getClientIp(req), 'SUCCESS', `IP ${ip} set to ${listType}`);
    res.json({ success: true, lists: db.getIpLists() });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('delete', '/intel/lists/:ip', requireAdmin, (req: Request, res: Response) => {
  try {
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    db.removeIpListEntry(req.params.ip);
    authService.recordSystemAudit('SYSTEM_ACTION', adminUser, getClientIp(req), 'SUCCESS', `Removed ${req.params.ip} from IP lists`);
    res.json({ success: true, lists: db.getIpLists() });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 8. Firewall & Automated Prevention (Admin-Gated & Safe MONITOR Default)
// -------------------------------------------------------------
registerRoute('get', '/firewall/status', (_req: Request, res: Response) => {
  try {
    res.json({
      ...simService.firewallService.getModeSummary(),
      rulesCount: db.getFirewallRules().length,
      blacklistedCount: db.getBlacklistedIps().length,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/firewall/mode', requireAdmin, (req: Request, res: Response) => {
  try {
    const { mode, adminApproved } = req.body;
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    simService.firewallService.setMode(mode, true, Boolean(adminApproved));
    simService.state.firewallMode = simService.firewallService.executionMode;
    authService.recordSystemAudit(
      'SYSTEM_ACTION',
      adminUser,
      getClientIp(req),
      'WARNING',
      `Changed firewall execution mode to ${mode}`
    );
    res.json(simService.firewallService.getModeSummary());
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/firewall/approve-rule', requireAdmin, async (req: Request, res: Response) => {
  try {
    const { ip, action, durationMinutes, reason, confidence, ruleId } = req.body;
    if (!ip) return res.status(400).json({ error: 'IP is required.' });
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    const result = await simService.firewallService.applyPreventionAction({
      ip,
      action: action || 'TEMPORARY_BLOCK',
      durationMinutes: durationMinutes ?? 15,
      reason: reason || `Approved by ${adminUser}`,
      confidence: confidence ?? 0.9,
      isManualAdminRequest: true,
    });
    if (ruleId) db.updateFirewallRuleStatus(ruleId, result.error ? 'FAILED' : 'RELEASED', result.error);
    authService.recordSystemAudit('SYSTEM_ACTION', adminUser, getClientIp(req), result.error ? 'WARNING' : 'SUCCESS', `Approved rule for ${ip} (${action || 'TEMPORARY_BLOCK'})`);
    res.json(result);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/mitigation/simulate', requireAdmin, async (req: Request, res: Response) => {
  try {
    const { ip, action, reason, confidence, durationMinutes, rateLimitPps } = req.body;
    if (!ip) return res.status(400).json({ error: 'IP address required' });
    const out = await simService.firewallService.applyPreventionAction({
      ip,
      action: action === 'KILL' ? 'DROP' : action || 'TEMPORARY_BLOCK',
      reason: reason || 'Operator mitigation command',
      confidence: confidence ?? 0.9,
      durationMinutes: durationMinutes ?? 15,
      rateLimitPps: rateLimitPps ?? 500,
      isManualAdminRequest: true,
    });
    res.json({
      message: out.error ? `Prevention failed: ${out.error}` : `Firewall action processed for ${ip}`,
      executionMode: simService.firewallService.executionMode,
      ...out,
    });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/firewall/simulate-block', requireAdmin, async (req: Request, res: Response) => {
  try {
    const { ip, reason, confidence, durationMinutes } = req.body;
    if (!ip) return res.status(400).json({ error: 'IP address is required' });
    const out = await simService.firewallService.applyPreventionAction({
      ip,
      action: 'TEMPORARY_BLOCK',
      reason: reason || 'Operator temporary block action',
      confidence: confidence || 0.92,
      durationMinutes: durationMinutes || 15,
      isManualAdminRequest: true,
    });
    res.json(out);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/firewall/simulate-rate-limit', requireAdmin, async (req: Request, res: Response) => {
  try {
    const { ip, reason, confidence, rateLimitPps } = req.body;
    if (!ip) return res.status(400).json({ error: 'IP address is required' });
    const out = await simService.firewallService.applyPreventionAction({
      ip,
      action: 'RATE_LIMIT',
      reason: reason || 'Operator rate limit action',
      confidence: confidence || 0.78,
      rateLimitPps: rateLimitPps || 500,
      isManualAdminRequest: true,
    });
    res.json(out);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/firewall/release', requireAdmin, async (req: Request, res: Response) => {
  try {
    const { ip, ruleId } = req.body;
    const result = await simService.releaseIp(ip, ruleId);
    res.json({
      message: result.error ? `Partial/failed release: ${result.error}` : `Released ${ip || ruleId}`,
      ...result,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/firewall/emergency-unblock', requireAdmin, async (req: Request, res: Response) => {
  try {
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    const out = await simService.firewallService.emergencyUnblockAll(adminUser);
    simService.state.firewallMode = simService.firewallService.executionMode;
    simService.state.activeKilledIpsCount = simService.db.getBlacklistedIps().length;
    authService.recordSystemAudit(
      'SYSTEM_ACTION',
      adminUser,
      getClientIp(req),
      out.errors.length > 0 ? 'WARNING' : 'SUCCESS',
      `Emergency unblock all executed (${out.releasedCount} rule(s) released; mode reverted to MONITOR).`
    );
    res.json({
      message: `Emergency unblock completed: ${out.releasedCount} rule(s) released and firewall reverted to safe MONITOR mode.`,
      ...out,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/firewall/rules', (_req: Request, res: Response) => {
  try {
    const rules = db.getFirewallRules();
    res.json({
      total: rules.length,
      executionMode: simService.firewallService.executionMode,
      rules,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/firewall/logs', (req: Request, res: Response) => {
  try {
    const limit = parseInt(req.query.limit as string) || 200;
    const logs = db.getFirewallLogs(limit);
    res.json({ total: logs.length, logs });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 9. Simulation Replay Controls
// -------------------------------------------------------------
registerRoute('post', '/simulation/start', (req: Request, res: Response) => {
  const speed = parseInt(req.body.speedMs) || 500;
  if (req.body.modelType) simService.setModelType(req.body.modelType);
  simService.startSimulation(speed);
  res.json({ message: 'Dataset replay simulation started (tagged SIMULATION).', state: simService.state });
});

registerRoute('post', '/simulation/stop', (_req: Request, res: Response) => {
  simService.stopSimulation();
  res.json({ message: 'Simulation stopped.', state: simService.state });
});

registerRoute('get', '/simulation/status', (_req: Request, res: Response) => {
  const telemetry = simService.rewardEngineAdaptive.getTelemetry();
  res.json({
    ...simService.state,
    firewallMode: simService.firewallService.executionMode,
    adaptiveTelemetry: telemetry,
    rfTrained: simService.baselineRF.isTrained,
    dqnStandardTrained: simService.dqnStandard.isTrained,
    dqnAdaptiveTrained: simService.dqnAdaptive.isTrained,
    dqnEpsilon: simService.dqnAdaptive.config.epsilon,
  });
});

// -------------------------------------------------------------
// 10. Datasets: TSD-DDoS 2026 & Orion 2026 ONLY
// -------------------------------------------------------------
registerRoute('get', '/datasets', (_req: Request, res: Response) => {
  try {
    res.json({
      activeDatasetId: simService.state.activeDatasetId,
      datasets: simService.datasetManager.listDatasets(),
      canonicalFeatures21: FEATURE_NAMES_21,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/datasets/import-orion-local', async (req: Request, res: Response) => {
  try {
    const allowedRoot = process.env.ORION_DATASET_DIR || 'E:/oniondataset';
    const inputDir = String(req.body?.inputDir || allowedRoot);
    if (!isInsideDirectory(allowedRoot, inputDir)) {
      return res.status(403).json({ error: 'Folder must be inside ORION_DATASET_DIR (set it in your .env file).' });
    }
    const perClassCap = Math.max(100, Math.min(20_000, Number(req.body?.perClassCap) || 2_000));
    const result = await simService.datasetManager.importOrionZstDirectory(inputDir, perClassCap);
    simService.selectActiveDataset(result.descriptor.id);
    res.json({
      message: 'Dataset Orion 2026 Days 1–5 streamed, sampled, validated and activated.',
      descriptor: result.descriptor,
      importSummary: result.importSummary,
      activeDatasetId: simService.state.activeDatasetId,
      trainCount: simService.trainSet.length,
      valCount: simService.valSet.length,
      testCount: simService.testSet.length,
    });
  } catch (err: any) {
    res.status(400).json({ error: err.message || 'Local ORION dataset import failed.' });
  }
});

registerRoute('get', '/datasets/:id/inspect', (req: Request, res: Response) => {
  try {
    const entry = simService.datasetManager.getDataset(req.params.id);
    if (!entry) return res.status(404).json({ error: 'Dataset not found' });
    res.json({
      descriptor: entry.descriptor,
      sampleRecords: entry.records.slice(0, 20),
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/datasets/select', (req: Request, res: Response) => {
  try {
    const { datasetId } = req.body;
    if (!datasetId) return res.status(400).json({ error: 'datasetId is required.' });
    simService.selectActiveDataset(datasetId);
    res.json({
      activeDatasetId: simService.state.activeDatasetId,
      trainCount: simService.trainSet.length,
      valCount: simService.valSet.length,
      testCount: simService.testSet.length,
    });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

const handleDatasetUpload = async (req: Request, res: Response) => {
  const tempPath = req.file?.path;
  try {
    const declaredSource = req.body?.datasetSource === 'TSD-DDoS-2026' ? 'TSD-DDoS-2026' : 'ORION-2026';

    if (req.file) {
      const descriptors = await simService.datasetManager.ingestUploadedFile(
        req.file.path,
        req.file.originalname,
        declaredSource
      );
      const readyOne = descriptors.find((d) => d.status === 'READY' && d.recordCount > 0);
      if (readyOne) {
        simService.selectActiveDataset(readyOne.id);
      }
      return res.json({
        message: `Uploaded and validated ${descriptors.length} CSV dataset file(s).`,
        descriptors,
        activeDatasetId: simService.state.activeDatasetId,
      });
    }

    if (req.body?.csv) {
      const fileName = req.body.fileName || `${declaredSource.toLowerCase()}-upload.csv`;
      const parsed = simService.preprocessor.parseDatasetCSV(req.body.csv, fileName, declaredSource);
      if (parsed.records.length === 0) {
        return res.status(400).json({ error: 'Failed to parse valid records from CSV.' });
      }
      simService.setUploadedDataset(parsed.records);
      return res.json({
        message: 'CSV dataset validated and loaded.',
        recordsParsed: parsed.records.length,
        validation: parsed.validation,
      });
    }

    return res.status(400).json({ error: 'Please upload a .csv or .zip dataset archive.' });
  } catch (err: any) {
    res.status(400).json({ error: err.message || 'Dataset upload failed validation.' });
  } finally {
    if (tempPath && fs.existsSync(tempPath)) {
      fs.unlink(tempPath, () => { });
    }
  }
};

app.post('/api/datasets/upload', datasetUpload.single('dataset'), handleDatasetUpload);
app.post('/api/upload-dataset', datasetUpload.single('dataset'), handleDatasetUpload);

registerRoute('get', '/dataset/info', (_req: Request, res: Response) => {
  const ds = simService.dataset;
  const normal = ds.filter((r) => r.actualLabel === 0);
  const ddos = ds.filter((r) => r.actualLabel === 1);
  const activeEntry = simService.datasetManager.getDataset(simService.state.activeDatasetId);

  const stageBreakdown: Record<number, { normal: number; ddos: number; total: number }> = {};
  for (const r of ds) {
    const stg = r.stage !== undefined ? r.stage : 1;
    if (!stageBreakdown[stg]) stageBreakdown[stg] = { normal: 0, ddos: 0, total: 0 };
    stageBreakdown[stg].total++;
    if (r.actualLabel === 0) stageBreakdown[stg].normal++;
    else stageBreakdown[stg].ddos++;
  }

  res.json({
    activeDatasetId: simService.state.activeDatasetId,
    activeDescriptor: activeEntry?.descriptor || null,
    datasets: simService.datasetManager.listDatasets(),
    total: ds.length,
    trainCount: simService.trainSet.length,
    valCount: simService.valSet.length,
    testCount: simService.testSet.length,
    normalCount: normal.length,
    ddosCount: ddos.length,
    features: FEATURE_NAMES_21,
    stageBreakdown,
    sampleRecords: ds.slice(0, 10),
  });
});

// -------------------------------------------------------------
// 11. Model Training, Background Jobs, Versions & Rollback
// -------------------------------------------------------------
registerRoute('post', '/train/job', (req: Request, res: Response) => {
  try {
    const modelType = req.body.modelType || 'ALL';
    const datasetId = req.body.datasetId || simService.state.activeDatasetId;
    const episodes = Math.max(5, Math.min(200, parseInt(req.body.episodes) || 25));
    const stepsPerEpisode = Math.max(20, Math.min(300, parseInt(req.body.stepsPerEpisode) || 80));
    const job = simService.startTrainingJob(modelType, datasetId, episodes, stepsPerEpisode);
    res.status(202).json(job);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/train/jobs/:jobId', (req: Request, res: Response) => {
  const job = simService.getTrainingJob(req.params.jobId);
  if (!job) return res.status(404).json({ error: 'Training job not found' });
  res.json(job);
});

registerRoute('post', '/train/baseline', (req: Request, res: Response) => {
  try {
    const results = simService.trainBaseline(req.body.datasetId);
    res.json({ message: 'Random Forest classifier trained and verified.', ...results });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/train/rl', (req: Request, res: Response) => {
  try {
    const episodes = parseInt(req.body.episodes) || 25;
    const steps = parseInt(req.body.stepsPerEpisode) || 80;
    const modelType = req.body.modelType || 'DQN_ADAPTIVE';
    const results = simService.trainRLAgent(modelType, episodes, steps, req.body.datasetId);
    res.json({ message: `Trained ${modelType} for ${episodes} episodes.`, ...results });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/models/versions', (_req: Request, res: Response) => {
  try {
    res.json({
      versions: db.getModelVersions(),
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/models/rollback', requireAdmin, (req: Request, res: Response) => {
  try {
    const { versionId } = req.body;
    if (!versionId) return res.status(400).json({ error: 'versionId is required' });
    const activated = simService.rollbackToModelVersion(versionId);
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    authService.recordSystemAudit(
      'SYSTEM_ACTION',
      adminUser,
      getClientIp(req),
      'WARNING',
      `Rolled back ${activated.modelType} to ${activated.versionTag}`
    );
    res.json({ message: `Rolled back to ${activated.modelType} ${activated.versionTag}`, version: activated });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/model/reset', requireAdmin, (req: Request, res: Response) => {
  try {
    const clearDb = req.body.clearDb === true;
    simService.resetSimulation(true);
    if (clearDb) db.clearAll();
    else db.clearDetections();
    res.json({ message: 'Model state and detection logs reset.' });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/model/status', (_req: Request, res: Response) => {
  const versions = db.getModelVersions();
  res.json({
    activeModel: simService.state.activeModelType,
    versions,
    randomForest: {
      trained: simService.baselineRF.isTrained,
      numTrees: simService.baselineRF.numTrees,
      maxDepth: simService.baselineRF.maxDepth,
    },
    dqnStandard: {
      trained: simService.dqnStandard.isTrained,
      epsilon: simService.dqnStandard.config.epsilon,
      stepCount: simService.dqnStandard.getStepCount(),
      replayBufferSize: simService.dqnStandard.getReplayBufferSize(),
    },
    dqnAdaptive: {
      trained: simService.dqnAdaptive.isTrained,
      epsilon: simService.dqnAdaptive.config.epsilon,
      stepCount: simService.dqnAdaptive.getStepCount(),
      replayBufferSize: simService.dqnAdaptive.getReplayBufferSize(),
    },
  });
});

// -------------------------------------------------------------
// 12. IP Blacklist, Kill, Release & Unmask
// -------------------------------------------------------------
registerRoute('get', '/ips/blacklist', (_req: Request, res: Response) => {
  try {
    const records = simService.getBlacklistedIps();
    res.json({
      totalKilled: records.length,
      autoMitigate: simService.state.autoMitigate,
      totalPacketsKilled: simService.state.totalPacketsKilled,
      records,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/ips/kill', requireAdmin, async (req: Request, res: Response) => {
  try {
    const { ip, reason, unmaskedRealIp, maskingType, threatScore, durationMinutes } = req.body;
    if (!ip) return res.status(400).json({ error: 'IP address is required.' });
    const record = await simService.killIp(
      ip,
      reason || 'Manual administrator block',
      unmaskedRealIp,
      maskingType || 'MANUAL_DEFENSE_RULE',
      threatScore || 95,
      durationMinutes ?? 15
    );
    res.json({ message: `Firewall rule processed for IP ${ip}.`, record, firewallCommand: record.firewallRule });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/ips/release', requireAdmin, async (req: Request, res: Response) => {
  try {
    const { ip, ruleId } = req.body;
    if (!ip && !ruleId) return res.status(400).json({ error: 'IP or ruleId required' });
    const out = await simService.releaseIp(ip, ruleId);
    res.json({ message: `IP ${ip || ruleId} released.`, ...out });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/ips/unmask', (req: Request, res: Response) => {
  try {
    const { record, ip } = req.body;
    let flowRecord = record;
    if (!flowRecord && ip) {
      flowRecord = {
        id: `probe_${Date.now()}`,
        timestamp: Date.now(),
        flowDuration: 1_200_000,
        totalFwdPackets: 1500,
        totalBwdPackets: 4,
        totalFwdBytes: 96000,
        totalBwdBytes: 240,
        packetsPerSec: 1250,
        bytesPerSec: 80000,
        avgPacketSize: 64,
        protocol: 6,
        tcpFlags: { syn: 1, ack: 0, fin: 0, rst: 0, psh: 0, urg: 0 },
        actualLabel: 1,
        srcIp: ip,
        dstIp: 'Host',
      };
    }
    res.json(IpForensicsEngine.analyzeFlow(flowRecord));
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/ips/auto-mitigate/toggle', requireAdmin, (_req: Request, res: Response) => {
  const current = simService.toggleAutoMitigate();
  res.json({ autoMitigate: current });
});

// -------------------------------------------------------------
// 13. Settings, Reports, Audit Logs, DB Backup & Project ZIP Export
// -------------------------------------------------------------
registerRoute('get', '/settings', (_req: Request, res: Response) => {
  res.json({
    rewardConfig: simService.rewardEngineAdaptive.config,
    dqnConfig: simService.dqnAdaptive.config,
    confidenceThresholds: simService.confidenceThresholds,
    simulationSpeedMs: simService.state.speedMs,
    activeModelType: simService.state.activeModelType,
    operatingMode: simService.state.operatingMode,
    firewallStatus: simService.firewallService.getModeSummary(),
    abuseIpDbConfigured: simService.threatIntel.isAbuseIpDbConfigured(),
  });
});

registerRoute('post', '/settings', requireAdmin, (req: Request, res: Response) => {
  try {
    if (req.body.rewardConfig) {
      simService.rewardEngineAdaptive.reset(req.body.rewardConfig);
      simService.rewardEngineStandard.reset({ ...req.body.rewardConfig, adaptiveEnabled: false });
    }
    if (req.body.dqnConfig) {
      simService.dqnAdaptive.config = { ...simService.dqnAdaptive.config, ...req.body.dqnConfig };
      simService.dqnStandard.config = { ...simService.dqnStandard.config, ...req.body.dqnConfig };
    }
    if (req.body.confidenceThresholds) {
      simService.confidenceThresholds = { ...simService.confidenceThresholds, ...req.body.confidenceThresholds };
    }
    if (req.body.simulationSpeedMs) {
      simService.state.speedMs = parseInt(req.body.simulationSpeedMs);
    }
    if (req.body.activeModelType) {
      simService.setModelType(req.body.activeModelType);
    }
    res.json({ message: 'Settings updated successfully.' });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/reports/data', (req: Request, res: Response) => {
  try {
    const data = simService.getReportData({
      startDate: req.query.startDate ? Number(req.query.startDate) : undefined,
      endDate: req.query.endDate ? Number(req.query.endDate) : undefined,
      attackType: req.query.attackType as string,
      severity: req.query.severity as string,
      country: req.query.country as string,
    });
    const startDate = Number(req.query.startDate) || 0;
    const endDate = Number(req.query.endDate) || Number.MAX_SAFE_INTEGER;
    const incidentRows = incidents.list(undefined, 500).filter((i) => i.timestamp >= startDate && i.timestamp <= endDate);
    const report = { ...data, incidents: incidentRows, incidentUpdates: db.getIncidentUpdates(undefined, 500) };
    const session = authService.getSession(extractToken(req));
    // Dataset provenance and model checkpoints belong to administrator reports only.
    res.json(session?.user.role === 'SUPER_ADMIN' ? report : { ...report, datasets: [], modelVersions: [] });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/reports/download-log', requireSession, (req: Request, res: Response) => {
  const format = req.body?.format;
  if (format !== 'CSV' && format !== 'PDF') return res.status(400).json({ error: 'format must be CSV or PDF.' });
  const user: AdminUser = (req as any).userSession.user;
  if (user.role !== 'SUPER_ADMIN') {
    authService.recordEmployeeActivity(user, 'REPORT_DOWNLOADED', `Downloaded ${format} security report.`, getClientIp(req));
  }
  res.json({ success: true });
});

registerRoute('get', '/audit-logs', (req: Request, res: Response) => {
  try {
    const limit = parseInt(req.query.limit as string) || 100;
    res.json({
      authLogs: authService.getAuditLogs(limit),
      firewallLogs: db.getFirewallLogs(limit),
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/system/migrations', (_req: Request, res: Response) => {
  try {
    res.json({ migrations: db.getMigrations() });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/system/backup', requireAdmin, (_req: Request, res: Response) => {
  try {
    const buf = db.exportBackupBuffer();
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="ddos-sentinel-backup-${Date.now()}.sqlite"`);
    res.send(buf);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/system/export-zip', (_req: Request, res: Response) => {
  try {
    const zip = new AdmZip();
    const rootDir = process.cwd();
    const excludeTop = new Set(['node_modules', 'dist', '.git', 'data', '.env', '.env.local', '.env.production']);

    const addDirRecursive = (dirPath: string, zipBase: string) => {
      const entries = fs.readdirSync(dirPath, { withFileTypes: true });
      for (const ent of entries) {
        if (excludeTop.has(ent.name)) continue;
        if (ent.name.startsWith('.env') && ent.name !== '.env.example') continue;
        if (ent.name.endsWith('.sqlite') || ent.name.endsWith('.zip')) continue;
        const full = path.join(dirPath, ent.name);
        const rel = zipBase ? `${zipBase}/${ent.name}` : ent.name;
        if (ent.isDirectory()) {
          addDirRecursive(full, rel);
        } else if (ent.isFile()) {
          zip.addLocalFile(full, zipBase || undefined);
        }
      }
    };

    addDirRecursive(rootDir, '');
    const buf = zip.toBuffer();
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="AI-DDoS-Detection-DQN-Project.zip"');
    res.send(buf);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 14. Admin Authentication & First-Run Setup
// -------------------------------------------------------------
registerRoute('post', '/auth/setup', (req: Request, res: Response) => {
  try {
    if (!isLocalSetupRequest(req)) {
      return res.status(403).json({
        error: 'First-run setup is only allowed from http://localhost on the server machine. For remote hosts set ADMIN_PASSCODE in .env.',
      });
    }
    const { username, password } = req.body || {};
    const result = authService.setupInitialAdmin(username, password, getClientIp(req), req.headers['user-agent']);
    if (!result.success || !result.session) {
      return res.status(400).json({ error: result.error });
    }
    setSessionCookie(req, res, result.session.token);
    res.json({
      success: true,
      message: 'Initial administrator account configured and signed in.',
      session: { user: result.session.user, expiresAt: result.session.expiresAt, issuedAt: result.session.issuedAt },
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/auth/login', (req: Request, res: Response) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }
    const clientIp = getClientIp(req);
    const result = authService.login(username, password, clientIp, req.headers['user-agent']);
    if (simService) {
      simService.threatAnalysis.recordAuthAttempt({
        srcIp: clientIp,
        username,
        success: Boolean(result.success),
      });
    }
    if (!result.success || !result.session) {
      return res.status(401).json({ error: result.error });
    }
    setSessionCookie(req, res, result.session.token);
    res.json({
      success: true,
      message: 'Administrator successfully authenticated.',
      session: { user: result.session.user, expiresAt: result.session.expiresAt, issuedAt: result.session.issuedAt },
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/auth/employee/login', (req: Request, res: Response) => {
  try {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }
    const clientIp = getClientIp(req);
    const result = authService.employeeLogin(username, password, clientIp, req.headers['user-agent']);
    simService?.threatAnalysis.recordAuthAttempt({ srcIp: clientIp, username, success: Boolean(result.success) });
    if (!result.success || !result.session) {
      return res.status(401).json({ error: result.error });
    }
    setSessionCookie(req, res, result.session.token);
    const { user, expiresAt, issuedAt, mustChangePassword } = result.session;
    res.json({ success: true, session: { user, expiresAt, issuedAt, mustChangePassword } });
  } catch (err: any) {
    console.error(err);
    res.status(500).json({ error: 'Sign-in failed.' });
  }
});

registerRoute('get', '/auth/my-activity', requireSession, (req: Request, res: Response) => {
  const user: AdminUser = (req as any).userSession.user;
  res.json({ activity: user.role === 'SUPER_ADMIN' ? [] : authService.getEmployeeActivity(user.id, 100) });
});

registerRoute('post', '/auth/logout', (req: Request, res: Response) => {
  try {
    const token = extractToken(req);
    authService.logout(token, getClientIp(req));
    clearSessionCookie(req, res);
    res.json({ success: true, message: 'Logged out successfully.' });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/auth/status', (req: Request, res: Response) => {
  try {
    const token = extractToken(req);
    res.json(authService.getStatus(token, getClientIp(req)));
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/auth/change-password', requireSession, (req: Request, res: Response) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    // Always act on the signed-in account, never on a username supplied by the client.
    const user: AdminUser = (req as any).userSession.user;
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current password and new password are required' });
    }
    const result =
      user.role === 'SUPER_ADMIN'
        ? authService.changePassword(user.username, currentPassword, newPassword, getClientIp(req))
        : authService.changeEmployeePassword(user.id, currentPassword, newPassword, getClientIp(req));
    if (!result.success) return res.status(400).json({ error: result.error });
    clearSessionCookie(req, res);
    res.json({ success: true, message: 'Password updated. Please sign in again.' });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/auth/audit-logs', (req: Request, res: Response) => {
  try {
    const limit = parseInt(req.query.limit as string) || 50;
    res.json(authService.getAuditLogs(limit));
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// -------------------------------------------------------------
// 15. Anti-Virus & Hacker Shield Endpoints (Preserved & Hardened)
// -------------------------------------------------------------
registerRoute('get', '/antivirus/status', (_req: Request, res: Response) => {
  try {
    res.json(avEngine.getStats());
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/antivirus/scan-system', (req: Request, res: Response) => {
  try {
    res.json(avEngine.runSystemScan(req.body.type || 'QUICK'));
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

const handleAvScanFile = (req: Request, res: Response) => {
  try {
    let buffer: Buffer;
    let fileName = 'scanned_payload.bin';
    let mimeType = 'application/octet-stream';

    if (req.file) {
      buffer = req.file.buffer;
      fileName = req.file.originalname;
      mimeType = req.file.mimetype;
    } else if (req.body.content) {
      buffer = Buffer.from(req.body.content, 'utf-8');
      fileName = req.body.fileName || 'custom_payload.txt';
    } else {
      return res.status(400).json({ error: 'File or content payload is required for scanning' });
    }

    const clientIp = getClientIp(req);
    const threat = avEngine.scanBuffer(buffer, fileName, mimeType, clientIp);
    const entropy = avEngine.calculateEntropy(buffer);
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    const md5 = crypto.createHash('md5').update(buffer).digest('hex');

    if (threat) {
      db.insertAlert({
        id: `ALT-AV-${Date.now().toString(36).toUpperCase()}`,
        timestamp: Date.now(),
        severity: threat.severity,
        title: `Anti-Virus: Threat Detected in ${fileName}`,
        message: `Identified ${threat.threatName} (${threat.threatCategory}). Quarantined.`,
        srcIp: clientIp,
        attackType: 'MALWARE_PAYLOAD',
        acknowledged: false,
      });

      return res.json({
        isClean: false,
        threat,
        hashSha256: sha256,
        hashMd5: md5,
        entropy,
        fileSize: buffer.length,
        status: threat.status,
      });
    }

    res.json({
      isClean: true,
      message: 'Zero malware signatures or malicious heuristics detected.',
      hashSha256: sha256,
      hashMd5: md5,
      entropy,
      fileSize: buffer.length,
      status: 'VERIFIED_CLEAN',
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
};

app.post('/api/antivirus/scan-file', avMemoryUpload.single('file'), handleAvScanFile);

registerRoute('get', '/antivirus/threats', (_req: Request, res: Response) => {
  res.json(avEngine.getThreats());
});

registerRoute('get', '/antivirus/quarantine', (_req: Request, res: Response) => {
  res.json(avEngine.getQuarantineVault());
});

registerRoute('post', '/antivirus/quarantine/shred', requireAdmin, (req: Request, res: Response) => {
  const { id } = req.body;
  if (!id) return res.status(400).json({ error: 'Quarantine item ID is required' });
  const success = avEngine.shredQuarantineItem(id);
  if (!success) return res.status(404).json({ error: 'Quarantine item not found' });
  res.json({ success: true, message: `Threat ${id} shredded.` });
});

registerRoute('post', '/antivirus/quarantine/restore', requireAdmin, (req: Request, res: Response) => {
  const { id } = req.body;
  if (!id) return res.status(400).json({ error: 'Quarantine item ID is required' });
  const success = avEngine.restoreQuarantineItem(id);
  if (!success) return res.status(404).json({ error: 'Quarantine item not found' });
  res.json({ success: true, message: `Threat ${id} restored.` });
});

registerRoute('get', '/antivirus/hacker-events', (_req: Request, res: Response) => {
  res.json(avEngine.getHackerEvents(50));
});

registerRoute('post', '/antivirus/simulate-attack', (req: Request, res: Response) => {
  try {
    const { type, sourceIp } = req.body;
    const simResult = avEngine.simulateHackerAttack(type || 'RANSOMWARE', sourceIp);
    res.json({
      success: true,
      message: `Simulated attack '${type || 'RANSOMWARE'}' neutralized by Anti-Virus & WAF.`,
      result: simResult,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/antivirus/hardening-audit', (_req: Request, res: Response) => {
  res.json(avEngine.getSecurityHardeningAudit());
});

registerRoute('post', '/antivirus/shield/toggle', requireAdmin, (_req: Request, res: Response) => {
  res.json({ realtimeShieldActive: avEngine.toggleRealtimeShield() });
});

registerRoute('post', '/antivirus/waf/toggle', requireAdmin, (_req: Request, res: Response) => {
  res.json({ wafActive: avEngine.toggleWaf() });
});

registerRoute('post', '/antivirus/honeypot/toggle', requireAdmin, (_req: Request, res: Response) => {
  res.json({ honeypotActive: avEngine.toggleHoneypot() });
});

// -------------------------------------------------------------
// 16. Advanced Cybersecurity Protection Modules (Prompt 2)
// -------------------------------------------------------------
registerRoute('get', '/env/status', (_req: Request, res: Response) => {
  try {
    res.json(getEnvironmentValidationReport());
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('get', '/security/overview', (_req: Request, res: Response) => {
  try {
    const snap = simService.threatAnalysis.getModuleSnapshots();
    const rules = db.getFirewallRules();
    res.json({
      idsTotal: snap.idsEvents.length,
      openIdsEvents: snap.idsEvents.filter((e) => e.investigationStatus === 'OPEN').length,
      phishingCount: snap.phishingHistory.length,
      phishingHighRisk: snap.phishingHistory.filter((p) => p.verdict === 'HIGH_RISK_PHISHING').length,
      portScansCount: snap.portScanEvents.length,
      bruteForceCount: snap.bruteForceEvents.length,
      activeCooldownsCount: snap.activeCooldowns.length,
      spoofingEventsCount: snap.spoofingEvents.filter((s) => s.verdict !== 'CLEAN').length,
      botnetEventsCount: snap.botnetEvents.filter((b) => b.patternType !== 'NORMAL_TRAFFIC').length,
      malwareCommsCount: snap.malwareCommEvents.filter((m) => m.verdict !== 'CLEAN').length,
      activeIocsCount: snap.iocs.filter((i) => i.active).length,
      activeFirewallRules: rules.filter((r) => r.status === 'ACTIVE').length,
      investigationsCount: snap.investigations.length,
      envStatus: getEnvironmentValidationReport(),
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// IP Masking & Authorized Admin Reveal
registerRoute('get', '/security/ip-masking', (req: Request, res: Response) => {
  try {
    const token = extractToken(req);
    const isAdmin = authService.getSession(token)?.user.role === 'SUPER_ADMIN';
    const recents = db.getRecentPredictions(200);
    const ids = db.getIdsEvents(200);
    const rawIps = Array.from(
      new Set(
        [...recents.map((r) => r.srcIp), ...ids.map((e) => e.srcIp), ...db.getIpLists().map((l) => l.ip)]
          .filter((ip): ip is string => Boolean(ip && !ip.startsWith('Unavailable')))
      )
    );
    const maskedRecords = rawIps.map((ip) => {
      const pub = simService.ipMasking.getPublicMaskedRecord(ip);
      return {
        ...pub,
        // Never leak raw original IP in masked listing; reveal requires audited POST /reveal
        hasOriginalIp: true,
        isAdminViewer: isAdmin,
      };
    });
    res.json({
      totalTrackedIps: maskedRecords.length,
      records: maskedRecords,
      accessLogs: db.getIpMaskAccessLogs(100),
      policyNote: 'Actual packet source headers are never altered. Pseudonyms use consistent server-side HMAC-SHA256.',
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/security/ip-masking/reveal', requireAdmin, (req: Request, res: Response) => {
  try {
    const { pseudonymousId, targetIp, reason } = req.body;
    if (!pseudonymousId && !targetIp) {
      return res.status(400).json({ error: 'pseudonymousId or targetIp is required.' });
    }
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    const knownIps = Array.from(
      new Set([
        ...db.getRecentPredictions(500).map((r) => r.srcIp || ''),
        ...db.getIdsEvents(300).map((e) => e.srcIp || ''),
        ...db.getIpLists().map((l) => l.ip),
        ...db.getBlacklistedIps().map((b) => b.ip),
      ])
    ).filter(Boolean);

    const out = simService.ipMasking.revealOriginalIp({
      pseudonymousId,
      targetIp,
      knownIps,
      adminUsername: adminUser,
      requesterIp: getClientIp(req),
      reason: reason || 'Authorized SOC forensic investigation',
    });

    authService.recordSystemAudit(
      'SYSTEM_ACTION',
      adminUser,
      getClientIp(req),
      out.found ? 'WARNING' : 'SUCCESS',
      `IP Unmask lookup for ${out.pseudonymousId} (${out.logEntry.status})`
    );
    res.json(out);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// IP Spoofing Detection
registerRoute('post', '/security/spoofing/analyze', (req: Request, res: Response) => {
  try {
    const { srcIp, packetTtl, expectedTtl, interfaceContext, forwardedChain, tcpSynCount, tcpAckCount } = req.body;
    if (!srcIp) return res.status(400).json({ error: 'srcIp is required.' });
    const result = simService.threatAnalysis.analyzeIpSpoofing({
      srcIp,
      packetTtl: packetTtl !== undefined && packetTtl !== '' ? Number(packetTtl) : undefined,
      expectedTtl: expectedTtl !== undefined && expectedTtl !== '' ? Number(expectedTtl) : undefined,
      interfaceContext,
      forwardedChain: Array.isArray(forwardedChain) ? forwardedChain : undefined,
      tcpSynCount: tcpSynCount !== undefined ? Number(tcpSynCount) : undefined,
      tcpAckCount: tcpAckCount !== undefined ? Number(tcpAckCount) : undefined,
    });
    res.json(result);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/security/spoofing/events', (_req: Request, res: Response) => {
  const snap = simService.threatAnalysis.getModuleSnapshots();
  res.json({ events: snap.spoofingEvents });
});

// Phishing URL & Domain Analysis
registerRoute('post', '/security/phishing/analyze', (req: Request, res: Response) => {
  try {
    const { url } = req.body;
    if (!url) return res.status(400).json({ error: 'URL or domain input is required.' });
    const record = simService.threatAnalysis.analyzePhishingUrl(url);
    res.json(record);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/security/phishing/history', (_req: Request, res: Response) => {
  res.json({ history: db.getPhishingAnalyses(100) });
});

// Port Scanning Detection
registerRoute('post', '/security/port-scan/analyze', (req: Request, res: Response) => {
  try {
    const { connections } = req.body;
    if (!Array.isArray(connections) || connections.length === 0) {
      return res.status(400).json({ error: 'connections array is required.' });
    }
    const events = simService.threatAnalysis.analyzePortScanBatch(connections);
    for (const ev of events) {
      simService.emitIdsEventToMap(
        {
          id: ev.id,
          timestamp: ev.timestamp,
          category: 'PORT_SCAN',
          srcIp: ev.srcIp,
          severity: ev.severity,
          confidence: 0.9,
          title: `${ev.scanType} detected (${ev.distinctPortsCount} ports)`,
          evidence: [ev.evidence],
          recommendedAction: ev.recommendedAction,
          preventionApplied: false,
          investigationStatus: 'OPEN',
        },
        'LIVE_DETECTION'
      );
    }
    res.json({ detectedCount: events.length, events });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/security/port-scan/events', (_req: Request, res: Response) => {
  const snap = simService.threatAnalysis.getModuleSnapshots();
  res.json({ events: snap.portScanEvents });
});

// Brute-Force Detection
registerRoute('post', '/security/bruteforce/analyze', (req: Request, res: Response) => {
  try {
    const { attempts } = req.body;
    if (!Array.isArray(attempts) || attempts.length === 0) {
      return res.status(400).json({ error: 'attempts array is required.' });
    }
    const events = simService.threatAnalysis.analyzeAuthBatch(attempts);
    for (const ev of events) {
      simService.emitIdsEventToMap(
        {
          id: ev.id,
          timestamp: ev.timestamp,
          category: 'BRUTE_FORCE',
          srcIp: ev.srcIp,
          severity: ev.severity,
          confidence: 0.92,
          title: `${ev.patternType} against ${ev.targetUsername}`,
          evidence: [ev.evidence],
          recommendedAction: 'RATE_LIMIT',
          preventionApplied: false,
          investigationStatus: 'OPEN',
        },
        'LIVE_DETECTION'
      );
    }
    res.json({ detectedCount: events.length, events });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/security/bruteforce/status', (_req: Request, res: Response) => {
  const snap = simService.threatAnalysis.getModuleSnapshots();
  res.json({
    config: snap.bruteForceConfig,
    activeCooldowns: snap.activeCooldowns,
    events: snap.bruteForceEvents,
  });
});

registerRoute('post', '/security/bruteforce/config', requireAdmin, (req: Request, res: Response) => {
  const { maxFailedAttempts, windowSeconds, cooldownMinutes, protectLegitimateUsers } = req.body;
  simService.threatAnalysis.bruteForceConfig = {
    maxFailedAttempts: Math.max(3, Math.min(50, Number(maxFailedAttempts) || 5)),
    windowSeconds: Math.max(30, Math.min(3600, Number(windowSeconds) || 300)),
    cooldownMinutes: Math.max(1, Math.min(180, Number(cooldownMinutes) || 15)),
    protectLegitimateUsers: protectLegitimateUsers !== false,
  };
  res.json({ config: simService.threatAnalysis.bruteForceConfig });
});

// Botnet Detection
registerRoute('post', '/security/botnet/analyze', (req: Request, res: Response) => {
  try {
    const { srcIp, dstIp, dstPort, timestampsSec, peerHostsCount } = req.body;
    if (!srcIp || !dstIp || !Array.isArray(timestampsSec)) {
      return res.status(400).json({ error: 'srcIp, dstIp, and timestampsSec[] are required.' });
    }
    const result = simService.threatAnalysis.analyzeBotnetSequence({
      srcIp,
      dstIp,
      dstPort: Number(dstPort || 443),
      timestampsSec: timestampsSec.map(Number).filter((n) => Number.isFinite(n)),
      peerHostsCount: peerHostsCount ? Number(peerHostsCount) : undefined,
    });
    if (result.patternType !== 'NORMAL_TRAFFIC' && result.patternType !== 'INSUFFICIENT_DATA') {
      simService.emitIdsEventToMap(
        {
          id: result.id || `IDS-BOT-${Date.now().toString(36).toUpperCase()}`,
          timestamp: result.timestamp || Date.now(),
          category: 'BOTNET_BEACON',
          severity: result.severity || 'HIGH',
          srcIp,
          dstIp,
          title: `Botnet ${result.patternType} detected`,
          evidence: result.evidence || [],
          confidence: result.confidence || 0.85,
          recommendedAction: 'RATE_LIMIT',
          preventionApplied: false,
          investigationStatus: 'OPEN',
        },
        'LIVE_DETECTION'
      );
    }
    res.json(result);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/security/botnet/events', (_req: Request, res: Response) => {
  const snap = simService.threatAnalysis.getModuleSnapshots();
  res.json({ events: snap.botnetEvents });
});

// Malware Communication & IOCs
registerRoute('post', '/security/malware-comms/analyze', async (req: Request, res: Response) => {
  try {
    const { srcIp, destination, dstPort } = req.body;
    if (!destination) return res.status(400).json({ error: 'destination IP or domain is required.' });
    const result = await simService.threatAnalysis.analyzeMalwareCommunication({
      srcIp: srcIp || '10.0.0.15',
      destination,
      dstPort: dstPort ? Number(dstPort) : undefined,
    });
    if (result.verdict !== 'CLEAN' || (result.matchedIocs && result.matchedIocs.length > 0)) {
      simService.emitIdsEventToMap(
        {
          id: result.id || `IDS-MAL-${Date.now().toString(36).toUpperCase()}`,
          timestamp: result.timestamp || Date.now(),
          category: 'MALWARE_C2',
          severity: result.verdict === 'KNOWN_MALICIOUS_C2' ? 'CRITICAL' : 'HIGH',
          srcIp: srcIp || '10.0.0.15',
          dstIp: destination,
          title: `Matched malicious C2/IOC (${destination})`,
          evidence: result.evidence || [],
          confidence: 0.94,
          recommendedAction: 'TEMPORARY_BLOCK',
          preventionApplied: false,
          investigationStatus: 'OPEN',
        },
        'LIVE_DETECTION'
      );
    }
    res.json(result);
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/security/malware-comms/iocs', (_req: Request, res: Response) => {
  const snap = simService.threatAnalysis.getModuleSnapshots();
  res.json({
    iocs: snap.iocs,
    events: snap.malwareCommEvents,
  });
});

registerRoute('post', '/security/malware-comms/iocs', requireAdmin, (req: Request, res: Response) => {
  try {
    const { indicator, indicatorType, category, severity, description } = req.body;
    if (!indicator) return res.status(400).json({ error: 'indicator is required.' });
    const rec = simService.threatAnalysis.addIoc({
      indicator,
      indicatorType: indicatorType === 'DOMAIN' ? 'DOMAIN' : 'IP',
      category: category || 'C2_SERVER',
      severity: severity || 'HIGH',
      description: description || 'Administrator added IOC',
    });
    res.json({ success: true, ioc: rec });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

// Unified IDS & Investigation History
registerRoute('get', '/security/ids/events', (req: Request, res: Response) => {
  const category = req.query.category as string | undefined;
  const limit = parseInt(req.query.limit as string) || 200;
  res.json({
    events: db.getIdsEvents(limit, category),
    separationNotice: 'IDS operates strictly in detection mode; automated or manual blocking is gated independently by FirewallService.',
  });
});

registerRoute('post', '/security/ids/investigate', requireAdmin, (req: Request, res: Response) => {
  try {
    const { eventId, eventCategory, status, notes, actionTaken } = req.body;
    if (!eventId || !status) {
      return res.status(400).json({ error: 'eventId and status are required.' });
    }
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    const rec = simService.threatAnalysis.recordInvestigation({
      eventId,
      eventCategory: eventCategory || 'IDS_EVENT',
      analystUsername: adminUser,
      status,
      notes: notes || 'Reviewed by SOC administrator.',
      actionTaken,
    });
    res.json({ success: true, record: rec });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/security/investigations', (_req: Request, res: Response) => {
  res.json({ investigations: db.getInvestigationHistory(150) });
});

// -------------------------------------------------------------
// 13. Distributed Multi-IP Behavioral Correlation & Double-DQN
// -------------------------------------------------------------
const ALLOWED_DISTRIBUTED_SCENARIOS = new Set([
  'ALL_ADAPTIVE_SEQUENCE',
  'SCENARIO_A_SINGLE_IP_FLOOD',
  'SCENARIO_B_MULTI_IP_FLOOD',
  'SCENARIO_C_IP_ROTATION',
  'SCENARIO_D_LOW_RATE_1000_IPS',
  'SCENARIO_E_LEGITIMATE_SPIKE',
  'SCENARIO_F_MIXED_TRAFFIC',
]);

const ALLOWED_DISTRIBUTED_ACTIONS = new Set([
  'ALLOW_TRAFFIC',
  'INCREASE_MONITORING',
  'PER_IP_RATE_LIMIT',
  'SUBNET_RATE_LIMIT',
  'GLOBAL_RATE_LIMIT',
  'TEMP_BLOCK_VERIFIED_SOURCE',
  'CHALLENGE_VERIFICATION',
  'ESCALATE_UPSTREAM',
]);

registerRoute('get', '/distributed-rl/status', (_req: Request, res: Response) => {
  try {
    res.json(simService.getDistributedRLStatus());
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

registerRoute('post', '/distributed-rl/train', (req: Request, res: Response) => {
  try {
    const episodes = Math.max(1, Math.min(150, Number(req.body?.episodes) || 18));
    const stepsPerEpisode = Math.max(4, Math.min(60, Number(req.body?.stepsPerEpisode) || 12));
    const result = simService.trainDistributedDoubleDQN(episodes, stepsPerEpisode);
    res.json({
      success: true,
      message: `Distributed Double-DQN (${result.versionTag}) trained over ${result.episodesTrained} episodes in safe simulation mode.`,
      ...result,
    });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/distributed-rl/simulate-scenario', async (req: Request, res: Response) => {
  try {
    const scenarioChoice = String(req.body?.scenarioId || 'ALL_ADAPTIVE_SEQUENCE');
    if (!ALLOWED_DISTRIBUTED_SCENARIOS.has(scenarioChoice)) {
      return res.status(400).json({ error: 'Invalid distributed scenario identifier.' });
    }
    const steps = Math.max(1, Math.min(18, Number(req.body?.steps) || 6));
    const requestedStaging = req.body?.stageMitigationRule !== false;
    // Never trigger OS_ENFORCED rules from an unauthenticated scenario replay
    const canStage =
      requestedStaging && simService.firewallService.executionMode !== 'OS_ENFORCED';
    const result = await simService.runDistributedScenarioSimulation(
      scenarioChoice as any,
      steps,
      canStage
    );
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('get', '/distributed-rl/benchmark', (req: Request, res: Response) => {
  try {
    const windowsPerScenario = Math.max(3, Math.min(15, Number(req.query.windowsPerScenario) || 6));
    const results = simService.runDistributedFourWayBenchmark(windowsPerScenario);
    res.json({ timestamp: Date.now(), windowsPerScenario, results });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/distributed-rl/benchmark', (req: Request, res: Response) => {
  try {
    const windowsPerScenario = Math.max(3, Math.min(15, Number(req.body?.windowsPerScenario) || 6));
    const results = simService.runDistributedFourWayBenchmark(windowsPerScenario);
    res.json({ timestamp: Date.now(), windowsPerScenario, results });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/distributed-rl/reward-config', requireAdmin, (req: Request, res: Response) => {
  try {
    const b = req.body || {};
    const clampWeight = (val: unknown, fallback: number) => {
      const n = Number(val);
      return Number.isFinite(n) ? Math.max(0, Math.min(50, n)) : fallback;
    };
    const updated = simService.updateDistributedRewardWeights({
      attackDetectionWeight: clampWeight(b.attackDetectionWeight, 8),
      mitigationEffectivenessWeight: clampWeight(b.mitigationEffectivenessWeight, 10),
      legitimatePreservationWeight: clampWeight(b.legitimatePreservationWeight, 9),
      fpPenaltyWeight: clampWeight(b.fpPenaltyWeight, 14),
      fnPenaltyWeight: clampWeight(b.fnPenaltyWeight, 18),
      overMitigationPenaltyWeight: clampWeight(b.overMitigationPenaltyWeight, 10),
      ineffectiveRepeatPenaltyWeight: clampWeight(b.ineffectiveRepeatPenaltyWeight, 8),
      rewardNormalizationEnabled: b.rewardNormalizationEnabled !== false,
    });
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    authService.recordSystemAudit('SYSTEM_ACTION', adminUser, getClientIp(req), 'SUCCESS', 'Updated Distributed Double-DQN reward weights');
    res.json({ success: true, rewardWeights: updated });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/distributed-rl/mitigate', requireAdmin, async (req: Request, res: Response) => {
  try {
    const action = String(req.body?.action || '');
    if (!ALLOWED_DISTRIBUTED_ACTIONS.has(action)) {
      return res.status(400).json({ error: 'Invalid distributed mitigation action.' });
    }
    const status = simService.getDistributedRLStatus();
    const telemetry = status.latestDecision?.telemetry || status.liveTelemetry;
    const confidence = Math.max(0, Math.min(1, Number(req.body?.confidence) || 0.9));
    const result = await simService.applyDistributedProgressiveAction(action as any, telemetry, confidence);
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    authService.recordSystemAudit('SYSTEM_ACTION', adminUser, getClientIp(req), 'SUCCESS', `Executed distributed RL mitigation: ${action}`);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

registerRoute('post', '/distributed-rl/reset', requireAdmin, (req: Request, res: Response) => {
  try {
    simService.distributedAgent.reset();
    simService.distributedCorrelator.reset();
    const adminUser = (req as any).adminSession?.user?.username || 'admin';
    authService.recordSystemAudit('SYSTEM_ACTION', adminUser, getClientIp(req), 'WARNING', 'Reset Distributed Double-DQN agent weights and correlator window');
    res.json({ success: true, message: 'Distributed Double-DQN policy and behavioral correlator reset.' });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// Global API/server error handler (always mounted for both standalone and Vercel serverless)
app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
  console.error(err);
  const status = Number(err?.status) || (err?.name === 'MulterError' ? 413 : 500);
  res.status(status).json({ error: status < 500 ? 'Request could not be processed.' : 'Internal server error.' });
});

// -------------------------------------------------------------
// Vite Middleware / Static Serving (Local & Standalone Server)
// -------------------------------------------------------------
async function startServer() {
  await ensureBackendInitialized();

  if (process.env.NODE_ENV === 'production') {
    app.use(express.static(path.resolve(__dirname, 'dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(__dirname, 'dist', 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    // The dev server must never hand out credentials, the database or server-side source.
    app.use((req, res, next) => {
      let p = req.path;
      try { p = decodeURIComponent(p); } catch { return res.status(400).end(); }
      if (/^\/+(data|tests|scripts|src\/backend|server\.ts|@fs|\.)/i.test(p)) return res.status(404).end();
      next();
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, HOST, () => {
    console.log(`AI-Enabled DDoS Detection & Prevention System running at http://localhost:${PORT} (bound to ${HOST})`);
  });
}

if (!isVercelServerless()) {
  startServer();
}

export default app;
