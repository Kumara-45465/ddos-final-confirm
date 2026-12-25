import crypto from 'crypto';
import net from 'net';
import { SQLiteService } from './db.ts';
import { IpMaskEntry, IpMaskAccessLog } from '../ml/types.ts';

export class IpMaskingService {
  // Ephemeral in-memory fallback when IP_MASK_SECRET is omitted (never hardcoded)
  private readonly hmacSecret: string;

  constructor(private db: SQLiteService) {
    this.hmacSecret = process.env.IP_MASK_SECRET?.trim() || crypto.randomBytes(32).toString('hex');
  }

  /**
   * Generates a consistent pseudonymous token (HMAC-SHA256) and redacted subnet mask
   * for display/logging without ever mutating actual packet headers.
   */
  public generatePseudonym(rawIp: string): IpMaskEntry {
    const ip = (rawIp || '').trim().replace(/^::ffff:/, '');
    if (!ip || net.isIP(ip) === 0) {
      return {
        originalIp: ip || 'Unavailable',
        pseudonymousId: 'PSEUDO-UNAVAILABLE',
        maskedDisplay: 'Unavailable',
        ipVersion: 'INVALID',
      };
    }

    const digest = crypto.createHmac('sha256', this.hmacSecret).update(ip).digest('hex').slice(0, 10).toUpperCase();
    const pseudonymousId = `PSEUDO-${digest}`;

    if (net.isIPv4(ip)) {
      const parts = ip.split('.');
      return {
        originalIp: ip,
        pseudonymousId,
        maskedDisplay: `${parts[0]}.${parts[1]}.xxx.xxx`,
        ipVersion: 'IPv4',
      };
    }

    const segments = ip.split(':');
    const prefix = segments.slice(0, 2).join(':') || '::';
    return {
      originalIp: ip,
      pseudonymousId,
      maskedDisplay: `${prefix}:xxxx:xxxx`,
      ipVersion: 'IPv6',
    };
  }

  /**
   * Returns a safe masked representation (never leaks originalIp to unauthenticated callers).
   */
  public getPublicMaskedRecord(rawIp: string): {
    pseudonymousId: string;
    maskedDisplay: string;
    ipVersion: 'IPv4' | 'IPv6' | 'INVALID';
  } {
    const entry = this.generatePseudonym(rawIp);
    return {
      pseudonymousId: entry.pseudonymousId,
      maskedDisplay: entry.maskedDisplay,
      ipVersion: entry.ipVersion,
    };
  }

  /**
   * Authorized administrator reveal of an original IP with mandatory SQLite access audit logging.
   */
  public revealOriginalIp(params: {
    pseudonymousId?: string;
    targetIp?: string;
    knownIps: string[];
    adminUsername: string;
    requesterIp: string;
    reason: string;
  }): {
    found: boolean;
    pseudonymousId: string;
    maskedDisplay: string;
    originalIp: string | null;
    logEntry: IpMaskAccessLog;
  } {
    const cleanReason = (params.reason || '').trim() || 'Authorized SOC incident investigation';
    let matched: IpMaskEntry | null = null;

    if (params.targetIp && net.isIP(params.targetIp.trim()) !== 0) {
      matched = this.generatePseudonym(params.targetIp.trim());
    } else if (params.pseudonymousId) {
      const needle = params.pseudonymousId.trim().toUpperCase();
      for (const candidate of params.knownIps) {
        const entry = this.generatePseudonym(candidate);
        if (entry.pseudonymousId === needle) {
          matched = entry;
          break;
        }
      }
    }

    const logEntry: IpMaskAccessLog = {
      id: `MASKLOG-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: Date.now(),
      adminUsername: params.adminUsername,
      requesterIp: params.requesterIp,
      pseudonymousId: matched?.pseudonymousId || params.pseudonymousId || 'UNKNOWN',
      maskedDisplay: matched?.maskedDisplay || 'Unknown',
      revealedIp: matched ? matched.originalIp : null,
      reason: cleanReason,
      status: matched ? 'REVEALED' : 'NOT_FOUND',
    };

    this.db.insertIpMaskAccessLog(logEntry);

    return {
      found: Boolean(matched),
      pseudonymousId: logEntry.pseudonymousId,
      maskedDisplay: logEntry.maskedDisplay,
      originalIp: matched ? matched.originalIp : null,
      logEntry,
    };
  }
}
