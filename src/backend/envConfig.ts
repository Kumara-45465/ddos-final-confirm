import fs from 'fs';
import os from 'os';
import path from 'path';
import dotenv from 'dotenv';

dotenv.config({ quiet: true });
try {
  const envPath = path.resolve(process.cwd(), '.env');
  if (fs.existsSync(envPath)) {
    const parsed = dotenv.parse(fs.readFileSync(envPath, 'utf8'));
    for (const [k, v] of Object.entries(parsed)) {
      if (v && v.trim().length > 0) {
        process.env[k] = v.trim();
      }
    }
  }
} catch {
  // Non-fatal: rely on runtime environment variables
}

export interface EnvValidationResult {
  port: number;
  adminPasscodeConfigured: boolean;
  abuseIpDbConfigured: boolean;
  threatIntelKeyConfigured: boolean;
  geoIpProviderUrl: string;
  geoIpProviderValid: boolean;
  geoIpTokenConfigured: boolean;
  osFirewallControlEnabled: boolean;
  trustProxyConfigured: string;
  warnings: string[];
  capabilities: {
    feature: string;
    status: 'FULLY_IMPLEMENTED' | 'PARTIALLY_IMPLEMENTED' | 'EXTERNAL_OR_PRIVILEGED';
    dependency: string;
    notes: string;
  }[];
}

export function isVercelServerless(): boolean {
  return Boolean(process.env.VERCEL || process.env.VERCEL_ENV);
}

export function resolveRuntimeDataDir(): string {
  return isVercelServerless()
    ? path.join(os.tmpdir(), 'ddos-sentinel-data')
    : path.resolve(process.cwd(), 'data');
}

export function resolveTrustProxySetting(rawValue?: string): boolean | number | string {
  const trimmed = (rawValue || '').trim();
  if (!trimmed) {
    // Cloud Run / Vercel reverse-proxy environments trust 1 proxy hop; otherwise loopback only
    return process.env.K_SERVICE || isVercelServerless() ? 1 : 'loopback';
  }
  const lower = trimmed.toLowerCase();
  if (lower === 'false' || lower === '0') return false;
  if (lower === 'true') return 1; // Never blindly trust unlimited hops; clamp 'true' safely to 1 hop
  if (/^\d+$/.test(trimmed)) {
    return Math.max(0, Math.min(5, Number(trimmed)));
  }
  const allowedNamed = new Set(['loopback', 'linklocal', 'uniquelocal']);
  const tokens = trimmed.split(',').map((t) => t.trim()).filter(Boolean);
  const ipOrCidrRegex = /^(?:\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?|[0-9a-fA-F:]+(?:\/\d{1,3})?)$/;
  if (tokens.length > 0 && tokens.every((t) => allowedNamed.has(t.toLowerCase()) || ipOrCidrRegex.test(t))) {
    return tokens.map((t) => (allowedNamed.has(t.toLowerCase()) ? t.toLowerCase() : t)).join(', ');
  }
  return 'loopback';
}

const DEFAULT_GEOIP_URL = 'http://ip-api.com/json';

/**
 * Validates that GEOIP_PROVIDER_URL is a genuine http/https endpoint URL
 * and not a mistakenly supplied provider token, hex key, or plain identifier.
 * Never returns or logs raw secret values.
 */
export function validateGeoIpProviderUrl(rawValue?: string): {
  valid: boolean;
  resolvedUrl: string;
  warning?: string;
} {
  const trimmed = (rawValue || '').trim();
  if (!trimmed) {
    return {
      valid: true,
      resolvedUrl: DEFAULT_GEOIP_URL,
    };
  }

  // Reject tokens/identifiers lacking URL scheme or containing spaces
  if (!/^https?:\/\//i.test(trimmed) || /\s/.test(trimmed)) {
    return {
      valid: false,
      resolvedUrl: DEFAULT_GEOIP_URL,
      warning:
        'GEOIP_PROVIDER_URL must start with http:// or https:// and point to a real endpoint URL (looks like a token or identifier instead of a URL). Falling back to default GeoIP provider.',
    };
  }

  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();

    // Reject single-word tokens disguised with scheme or hex strings without domain structure
    const isValidDomainOrLocalhost =
      host === 'localhost' || host.includes('.') || /^\[?[0-9a-f:]+\]?$/i.test(host);

    if (!isValidDomainOrLocalhost || host.length < 4) {
      return {
        valid: false,
        resolvedUrl: DEFAULT_GEOIP_URL,
        warning:
          'GEOIP_PROVIDER_URL does not contain a valid hostname. Verify you did not paste a GeoIP API token into GEOIP_PROVIDER_URL; place tokens in GEOIP_API_TOKEN instead.',
      };
    }

    return {
      valid: true,
      resolvedUrl: trimmed.replace(/\/$/, ''),
    };
  } catch {
    return {
      valid: false,
      resolvedUrl: DEFAULT_GEOIP_URL,
      warning:
        'GEOIP_PROVIDER_URL could not be parsed as a valid URL. Falling back to default GeoIP endpoint.',
    };
  }
}

export function getEnvironmentValidationReport(): EnvValidationResult {
  const warnings: string[] = [];

  const geoCheck = validateGeoIpProviderUrl(process.env.GEOIP_PROVIDER_URL);
  if (!geoCheck.valid && geoCheck.warning) {
    warnings.push(geoCheck.warning);
  }

  const abuseKey = (process.env.ABUSEIPDB_API_KEY || '').trim();
  const abuseConfigured = abuseKey.length >= 16;
  if (abuseKey.length > 0 && abuseKey.length < 16) {
    warnings.push('ABUSEIPDB_API_KEY appears unusually short; verify your local .env credential.');
  }

  const geoToken = (process.env.GEOIP_API_TOKEN || '').trim();
  const threatIntelKey = (process.env.THREAT_INTEL_API_KEY || '').trim();
  const adminPass = (process.env.ADMIN_PASSCODE || '').trim();
  const osFwEnabled = process.env.ENABLE_OS_FIREWALL_CONTROL === 'true';

  if (!abuseConfigured) {
    warnings.push('ABUSEIPDB_API_KEY not configured in .env; external AbuseIPDB lookups will fall back cleanly to local intelligence.');
  }
  if (!adminPass) {
    warnings.push(
      isVercelServerless()
        ? 'ADMIN_PASSCODE not set in Vercel Environment Variables; configure ADMIN_PASSCODE (8+ chars) to enable administrator sign-in.'
        : 'ADMIN_PASSCODE not set in .env; first-run Admin Setup UI is active until claimed.'
    );
  }

  let safeGeoDisplay = DEFAULT_GEOIP_URL;
  try {
    const u = new URL(geoCheck.resolvedUrl);
    safeGeoDisplay = `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    safeGeoDisplay = DEFAULT_GEOIP_URL;
  }

  const trustProxyResolved = resolveTrustProxySetting(process.env.TRUST_PROXY);

  return {
    port: Number(process.env.PORT || 3000),
    adminPasscodeConfigured: adminPass.length >= 8,
    abuseIpDbConfigured: abuseConfigured,
    threatIntelKeyConfigured: threatIntelKey.length >= 12,
    geoIpProviderUrl: safeGeoDisplay,
    geoIpProviderValid: geoCheck.valid,
    geoIpTokenConfigured: geoToken.length > 0,
    osFirewallControlEnabled: osFwEnabled,
    trustProxyConfigured: String(trustProxyResolved),
    warnings,
    capabilities: [
      {
        feature: 'TSD-DDoS 2026 & Orion 2026 21-Feature RF / Double-DQN',
        status: 'FULLY_IMPLEMENTED',
        dependency: 'Local CSV/ZIP datasets',
        notes: 'Chronological train/val/test splitting, model versioning, and regression rollback run fully locally.',
      },
      {
        feature: 'Malicious IP Detection & Reputation',
        status: abuseConfigured ? 'FULLY_IMPLEMENTED' : 'PARTIALLY_IMPLEMENTED',
        dependency: 'External Threat Intelligence (ABUSEIPDB_API_KEY)',
        notes: abuseConfigured
          ? 'Live AbuseIPDB checks combined with local SQLite attack telemetry.'
          : 'Local behavioral & blacklist scoring active; set ABUSEIPDB_API_KEY in .env for external reputation.',
      },
      {
        feature: 'Global Attack Map & GeoIP',
        status: 'FULLY_IMPLEMENTED',
        dependency: 'External GeoIP Provider (GEOIP_PROVIDER_URL / GEOIP_API_TOKEN)',
        notes: 'Validates URLs safely, excludes private/reserved IPs, caches results in SQLite, never invents coordinates.',
      },
      {
        feature: 'IP Masking & Authorized Reveal',
        status: 'FULLY_IMPLEMENTED',
        dependency: 'Administrator Session',
        notes: 'Consistent HMAC pseudonyms across UI/logs/reports; admin reveal is audited in SQLite without altering packet headers.',
      },
      {
        feature: 'IP Spoofing Detection',
        status: 'PARTIALLY_IMPLEMENTED',
        dependency: 'Packet Capture / TTL Headers',
        notes: 'Detects invalid/bogon/private-on-WAN IPs and TTL deviations when packet headers are supplied; full wire spoof proof requires raw packet capture.',
      },
      {
        feature: 'Phishing URL & Domain Analysis',
        status: 'FULLY_IMPLEMENTED',
        dependency: 'Static Lexical Engine + Optional DNS/Threat Intel',
        notes: 'Static homoglyph, typosquatting, TLD & URL pattern analysis without ever auto-visiting dangerous URLs.',
      },
      {
        feature: 'Port Scanning, Botnet & Malware Comms',
        status: 'PARTIALLY_IMPLEMENTED',
        dependency: 'Network Flow / DNS Logs',
        notes: 'Detects multi-port/multi-host probes, periodic C2 beaconing CV, DGA domains, and IOC matches on live API/submitted flow logs.',
      },
      {
        feature: 'Brute-Force Protection',
        status: 'FULLY_IMPLEMENTED',
        dependency: 'Authentication Logs',
        notes: 'Integrated directly with Express auth routes and supports external auth log batch analysis with cooldowns.',
      },
      {
        feature: 'Host OS Firewall Blocking (netsh / iptables)',
        status: osFwEnabled ? 'EXTERNAL_OR_PRIVILEGED' : 'PARTIALLY_IMPLEMENTED',
        dependency: 'Administrator / Root Privileges + ENABLE_OS_FIREWALL_CONTROL=true',
        notes: 'Defaults to safe MONITOR & dry-run SIMULATION modes. Real OS enforcement requires admin OS elevation.',
      },
    ],
  };
}
