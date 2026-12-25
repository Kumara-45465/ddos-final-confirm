import { execFile } from 'child_process';
import { promisify } from 'util';
import net from 'net';
import { BlacklistedIpRecord, FirewallRule, FirewallLogEntry } from '../ml/types.ts';
import { SQLiteService } from './db.ts';
import { ThreatIntelService } from './threatIntelService.ts';

const execFileAsync = promisify(execFile);

export type PreventionExecutionMode = 'MONITOR' | 'SIMULATION' | 'OS_ENFORCED';

export class FirewallService {
  // Defaults strictly to MONITOR mode on startup (never alters host firewall without approval)
  public executionMode: PreventionExecutionMode = 'MONITOR';
  public adminApprovedForOsBlocking = false;
  public defaultBlockDurationMinutes = 15;
  private expiryTimer: NodeJS.Timeout | null = null;

  constructor(
    private db: SQLiteService,
    private intel: ThreatIntelService
  ) {
    // Periodically expire temporary blocks cleanly
    this.expiryTimer = setInterval(() => this.expireStaleRules(), 15_000);
    if (typeof this.expiryTimer.unref === 'function') {
      this.expiryTimer.unref();
    }
  }

  public getModeSummary() {
    return {
      executionMode: this.executionMode,
      adminApprovedForOsBlocking: this.adminApprovedForOsBlocking,
      osControlEnvEnabled: process.env.ENABLE_OS_FIREWALL_CONTROL === 'true',
      hostPlatform: process.platform,
      defaultBlockDurationMinutes: this.defaultBlockDurationMinutes,
      protectedIps: this.intel.getProtectedIps(),
    };
  }

  public setMode(mode: PreventionExecutionMode, isAdmin: boolean, adminApproved?: boolean): void {
    if (mode === 'OS_ENFORCED') {
      if (!isAdmin) {
        throw new Error('Administrator sign-in is required to authorize OS firewall enforcement.');
      }
      if (!adminApproved) {
        throw new Error('Explicit administrator approval confirmation is required for OS firewall mode.');
      }
      if (process.env.ENABLE_OS_FIREWALL_CONTROL !== 'true') {
        throw new Error(
          'Host OS firewall control is disabled by server policy (set ENABLE_OS_FIREWALL_CONTROL=true in .env to enable).'
        );
      }
      this.adminApprovedForOsBlocking = true;
    } else if (mode === 'MONITOR') {
      this.adminApprovedForOsBlocking = false;
    }
    this.executionMode = mode;
  }

  /**
   * Validates target IP or narrow /24 subnet safety:
   * - Single-IP blocking strictly rejects any CIDR ranges, localhost, gateway, and whitelisted/trusted IPs.
   * - SUBNET_RATE_LIMIT allows strictly /24 IPv4 (or /48 IPv6) rate limits, never complete blocks or broad ranges (/8, /16).
   * - GLOBAL_RATE_LIMIT / CHALLENGE_VERIFICATION / ESCALATE_UPSTREAM may target 'GLOBAL_INGRESS'.
   */
  public validateTargetIpForPrevention(
    rawIp: string,
    action?: FirewallRule['action']
  ): string {
    const clean = (rawIp || '').trim().replace(/^::ffff:/, '');
    if (
      clean === 'GLOBAL_INGRESS' &&
      (action === 'GLOBAL_RATE_LIMIT' || action === 'CHALLENGE_VERIFICATION' || action === 'ESCALATE_UPSTREAM')
    ) {
      return 'GLOBAL_INGRESS';
    }

    if (clean.includes('/')) {
      if (action === 'SUBNET_RATE_LIMIT') {
        const [netAddr, prefixStr] = clean.split('/');
        const prefix = Number(prefixStr);
        const ver = net.isIP(netAddr);
        if ((ver === 4 && prefix >= 24 && prefix <= 32) || (ver === 6 && prefix >= 48 && prefix <= 128)) {
          if (this.intel.isProtectedIp(netAddr)) {
            throw new Error(`Protected network guard triggered: ${clean} overlaps localhost, gateway, or trusted host.`);
          }
          return clean;
        }
      }
      throw new Error('Automatic range/CIDR blocking is prohibited. Specify a single host IPv4/IPv6 address.');
    }
    if (net.isIP(clean) === 0) {
      throw new Error(`Invalid target IP address: ${rawIp}`);
    }
    if (this.intel.isProtectedIp(clean)) {
      throw new Error(`Protected IP guard triggered: ${clean} is localhost, gateway, whitelisted, or trusted and cannot be blocked.`);
    }
    return clean;
  }

  private buildOsCommand(
    ip: string,
    action: FirewallRule['action'],
    ruleId: string,
    ratePps = 500
  ) {
    const isWin = process.platform === 'win32';
    const safeBurst = Math.max(20, Math.round(ratePps * 0.25));
    const throttleBitsPerSec = Math.max(100_000, ratePps * 1024);

    if (action === 'CHALLENGE_VERIFICATION') {
      return {
        firewallType: (isWin ? 'windows_powershell' : 'iptables') as FirewallRule['firewallType'],
        command: `sentinel-challenge --scope "${ip}" --rule "${ruleId}" --mode cookie-js-proof`,
      };
    }

    if (action === 'ESCALATE_UPSTREAM') {
      return {
        firewallType: (isWin ? 'windows_powershell' : 'iptables') as FirewallRule['firewallType'],
        command: `bgp-flowspec-advisory --target "${ip}" --rule "${ruleId}" --action traffic-rate-25Mbps`,
      };
    }

    if (isWin) {
      if (action === 'RATE_LIMIT' || action === 'PER_IP_RATE_LIMIT' || action === 'SUBNET_RATE_LIMIT' || action === 'GLOBAL_RATE_LIMIT') {
        const targetFlag = ip === 'GLOBAL_INGRESS' ? '' : `-IPDstPortMatchCondition 80 -RemoteAddress '${ip}' `;
        return {
          firewallType: 'windows_powershell' as const,
          command: `powershell -NoProfile -Command "New-NetQosPolicy -Name 'SentinelRateLimit-${ruleId}' ${targetFlag}-ThrottleRateActionBitsPerSecond ${throttleBitsPerSec}"`,
        };
      }
      return {
        firewallType: 'windows_netsh' as const,
        command: `netsh advfirewall firewall add rule name="AdaptiveDDoSSentinel-${ruleId}" dir=in action=block remoteip=${ip}`,
      };
    }

    if (action === 'RATE_LIMIT' || action === 'PER_IP_RATE_LIMIT') {
      return {
        firewallType: 'iptables' as const,
        command: `iptables -A INPUT -s ${ip} -m limit --limit ${ratePps}/s --limit-burst ${safeBurst} -m comment --comment "Sentinel-${ruleId}" -j ACCEPT`,
      };
    }
    if (action === 'SUBNET_RATE_LIMIT') {
      return {
        firewallType: 'iptables' as const,
        command: `iptables -A INPUT -s ${ip} -m limit --limit ${ratePps}/s --limit-burst ${safeBurst} -m comment --comment "Sentinel-SubnetRL-${ruleId}" -j ACCEPT`,
      };
    }
    if (action === 'GLOBAL_RATE_LIMIT') {
      return {
        firewallType: 'iptables' as const,
        command: `iptables -A INPUT -m limit --limit ${ratePps}/s --limit-burst ${safeBurst} -m comment --comment "Sentinel-GlobalRL-${ruleId}" -j ACCEPT`,
      };
    }
    return {
      firewallType: 'iptables' as const,
      command: `iptables -A INPUT -s ${ip} -m comment --comment "Sentinel-${ruleId}" -j DROP`,
    };
  }

  public async applyPreventionAction(params: {
    ip: string;
    action: FirewallRule['action'];
    reason: string;
    evidence?: string[];
    confidence: number;
    durationMinutes?: number;
    rateLimitPps?: number;
    attackType?: string;
    isManualAdminRequest?: boolean;
  }): Promise<{ rule: FirewallRule; error?: string }> {
    const cleanIp = this.validateTargetIpForPrevention(params.ip, params.action);
    const durationMinutes = params.durationMinutes ?? this.defaultBlockDurationMinutes;
    if (!Number.isFinite(durationMinutes) || durationMinutes < 1 || durationMinutes > 1440) {
      throw new Error('Duration must be between 1 and 1440 minutes.');
    }
    if (params.action.includes('RATE_LIMIT')) {
      const pps = params.rateLimitPps ?? 500;
      if (!Number.isFinite(pps) || pps < 10 || pps > 100000) {
        throw new Error('Rate limit must be between 10 and 100000 packets per second.');
      }
    }
    const evidenceList = params.evidence && params.evidence.length > 0 ? params.evidence : [params.reason];

    // Evidence & safety gate for controlled automatic blocking
    if (
      !params.isManualAdminRequest &&
      (params.action === 'DROP' || params.action === 'TEMPORARY_BLOCK') &&
      cleanIp !== 'GLOBAL_INGRESS'
    ) {
      const eligibility = this.intel.evaluateAutoBlockEligibility(cleanIp, params.confidence, evidenceList);
      if (!eligibility.allowed) {
        params.action = 'ESCALATE_FOR_APPROVAL';
        params.reason = `[Escalated by Safety Gate: ${eligibility.reason}] ${params.reason}`;
      }
    }

    const ruleId = `RULE-${Date.now().toString(36).toUpperCase()}-${Math.floor(Math.random() * 900 + 100)}`;
    const osCmd = this.buildOsCommand(cleanIp, params.action, ruleId, params.rateLimitPps || 500);

    // Enforce MONITOR safety gate for automatic detections: unattended alerts require admin approval,
    // whereas explicit signed-in administrator actions (isManualAdminRequest) execute in controlled software mode.
    if (this.executionMode === 'MONITOR' && params.action !== 'ALLOW' && !params.isManualAdminRequest) {
      const rule: FirewallRule = {
        ruleId,
        ip: cleanIp,
        firewallType: osCmd.firewallType,
        action: params.action === 'DROP' || params.action === 'TEMPORARY_BLOCK' ? 'ESCALATE_FOR_APPROVAL' : params.action,
        executionMode: 'MONITOR',
        status: 'PENDING_APPROVAL',
        createdAt: Date.now(),
        durationMinutes,
        reason: `[Monitor Mode — No Block Applied] ${params.reason}`,
        evidence: evidenceList,
        confidence: params.confidence,
        command: osCmd.command,
        packetsDropped: 0,
        bytesDropped: 0,
        rateLimitLimit:
          params.action.includes('RATE_LIMIT') ? `${params.rateLimitPps || 500} pps` : undefined,
        verifiedOnOs: false,
      };
      this.db.insertFirewallRule(rule);
      this.db.insertFirewallLog({
        id: `FLOG-${Date.now()}-${Math.floor(Math.random() * 999)}`,
        timestamp: Date.now(),
        srcIp: cleanIp,
        dstIp: 'Host',
        protocol: 'TCP',
        port: 80,
        attackType: params.attackType || 'DDoS Anomaly',
        confidence: params.confidence,
        firewallType: osCmd.firewallType,
        action: rule.action,
        ruleId,
        packetsDropped: 0,
        bytesDropped: 0,
        duration: `${durationMinutes}m`,
        status: 'MONITOR_LOGGED',
      });
      return { rule };
    }

    // Attempt real OS enforcement ONLY when explicitly enabled & admin-approved
    if (this.executionMode === 'OS_ENFORCED' && this.adminApprovedForOsBlocking && process.env.ENABLE_OS_FIREWALL_CONTROL === 'true') {
      const isBlockOp = params.action === 'DROP' || params.action === 'TEMPORARY_BLOCK';
      const osExec =
        isBlockOp && cleanIp !== 'GLOBAL_INGRESS'
          ? await this.executeOsBlock(cleanIp, ruleId)
          : { success: false, verified: false, error: 'Non-block progressive mitigation stays in controlled software/QoS ledger unless executed directly by network appliance.' };
      const rule: FirewallRule = {
        ruleId,
        ip: cleanIp,
        firewallType: osCmd.firewallType,
        action: params.action,
        executionMode: 'OS_ENFORCED',
        status: osExec.success ? 'ACTIVE' : 'FAILED',
        createdAt: Date.now(),
        expiresAt: durationMinutes > 0 ? Date.now() + durationMinutes * 60_000 : undefined,
        durationMinutes,
        reason: params.reason,
        evidence: evidenceList,
        confidence: params.confidence,
        command: osCmd.command,
        packetsDropped: 0,
        bytesDropped: 0,
        verifiedOnOs: osExec.verified,
        osError: osExec.error,
      };
      this.db.insertFirewallRule(rule);

      if (osExec.success) {
        this.recordBlacklistEntry(cleanIp, params.reason, params.confidence, osCmd.command, durationMinutes, 'ACTIVE_BLOCK');
      }

      this.db.insertFirewallLog({
        id: `FLOG-${Date.now()}-${Math.floor(Math.random() * 999)}`,
        timestamp: Date.now(),
        srcIp: cleanIp,
        dstIp: 'Host',
        protocol: 'TCP',
        port: 80,
        attackType: params.attackType || 'DDoS Mitigation',
        confidence: params.confidence,
        firewallType: osCmd.firewallType,
        action: params.action,
        ruleId,
        packetsDropped: 0,
        bytesDropped: 0,
        duration: durationMinutes > 0 ? `${durationMinutes}m` : 'INDEFINITE',
        status: osExec.success ? 'OS_APPLIED' : 'FAILED',
        errorMessage: osExec.error,
      });

      return { rule, error: osExec.error };
    }

    // SIMULATION / DRY-RUN mode (explicitly labeled SIMULATED, never claims real OS modification)
    const rule: FirewallRule = {
      ruleId,
      ip: cleanIp,
      firewallType: osCmd.firewallType,
      action: params.action,
      executionMode: 'SIMULATION',
      status: 'ACTIVE',
      createdAt: Date.now(),
      expiresAt: durationMinutes > 0 ? Date.now() + durationMinutes * 60_000 : undefined,
      durationMinutes,
      reason: `[Dry-Run] ${params.reason}`,
      evidence: evidenceList,
      confidence: params.confidence,
      command: osCmd.command,
      packetsDropped: 0,
      bytesDropped: 0,
      rateLimitLimit: params.action.includes('RATE_LIMIT') ? `${params.rateLimitPps || 500} pps` : undefined,
      verifiedOnOs: false,
    };
    this.db.insertFirewallRule(rule);

    if (params.action === 'DROP' || params.action === 'TEMPORARY_BLOCK') {
      this.recordBlacklistEntry(cleanIp, params.reason, params.confidence, osCmd.command, durationMinutes, 'SIMULATED_BLOCK');
    }

    this.db.insertFirewallLog({
      id: `FLOG-${Date.now()}-${Math.floor(Math.random() * 999)}`,
      timestamp: Date.now(),
      srcIp: cleanIp,
      dstIp: 'Host',
      protocol: 'TCP',
      port: 80,
      attackType: params.attackType || 'Simulated Mitigation',
      confidence: params.confidence,
      firewallType: osCmd.firewallType,
      action: params.action,
      ruleId,
      packetsDropped: 0,
      bytesDropped: 0,
      duration: durationMinutes > 0 ? `${durationMinutes}m` : 'INDEFINITE',
      status: 'SIMULATED',
    });

    return { rule };
  }

  private recordBlacklistEntry(
    ip: string,
    reason: string,
    confidence: number,
    command: string,
    durationMinutes: number,
    status: BlacklistedIpRecord['status']
  ): void {
    this.db.insertOrUpdateBlacklist({
      ip,
      unmaskedRealIp: ip,
      maskingType: 'DIRECT',
      reason,
      threatScore: Math.round(confidence * 100),
      packetsDropped: 0,
      bytesDropped: 0,
      addedAt: Date.now(),
      expiresAt: durationMinutes > 0 ? Date.now() + durationMinutes * 60_000 : undefined,
      status,
      firewallRule: command,
      lastSeenAttack: new Date().toISOString(),
    });
  }

  private async executeOsBlock(ip: string, ruleId: string): Promise<{ success: boolean; verified: boolean; error?: string }> {
    try {
      if (process.platform === 'win32') {
        const ruleName = `AdaptiveDDoSSentinel-${ruleId}`;
        await execFileAsync('netsh', [
          'advfirewall',
          'firewall',
          'add',
          'rule',
          `name=${ruleName}`,
          'dir=in',
          'action=block',
          `remoteip=${ip}`,
        ]);
        // Verify rule presence
        const verify = await execFileAsync('netsh', ['advfirewall', 'firewall', 'show', 'rule', `name=${ruleName}`]);
        const verified = verify.stdout.toLowerCase().includes(ruleName.toLowerCase());
        return verified
          ? { success: true, verified: true }
          : { success: false, verified: false, error: 'Windows Firewall did not confirm that the blocking rule was installed.' };
      }

      if (process.platform === 'linux') {
        await execFileAsync('iptables', ['-A', 'INPUT', '-s', ip, '-m', 'comment', '--comment', `Sentinel-${ruleId}`, '-j', 'DROP']);
        const verify = await execFileAsync('iptables', ['-C', 'INPUT', '-s', ip, '-m', 'comment', '--comment', `Sentinel-${ruleId}`, '-j', 'DROP']);
        return { success: true, verified: verify.stderr === '' };
      }

      return { success: false, verified: false, error: `Unsupported OS firewall platform: ${process.platform}` };
    } catch (err: any) {
      return {
        success: false,
        verified: false,
        error: err?.stderr || err?.message || 'OS firewall command failed (elevated administrator/root privileges required).',
      };
    }
  }

  public async releaseOrRollbackRule(ip?: string, ruleId?: string): Promise<{ released: boolean; error?: string }> {
    const rules = this.db.getFirewallRules();
    const targetRules = rules.filter((r) => (ruleId && r.ruleId === ruleId) || (ip && r.ip === ip && r.status === 'ACTIVE'));

    let osError: string | undefined;
    for (const r of targetRules) {
      let ruleError: string | undefined;
      if (r.executionMode === 'OS_ENFORCED' && r.status === 'ACTIVE') {
        try {
          if (process.platform === 'win32') {
            await execFileAsync('netsh', [
              'advfirewall',
              'firewall',
              'delete',
              'rule',
              `name=AdaptiveDDoSSentinel-${r.ruleId}`,
            ]);
          } else if (process.platform === 'linux') {
            await execFileAsync('iptables', ['-D', 'INPUT', '-s', r.ip, '-m', 'comment', '--comment', `Sentinel-${r.ruleId}`, '-j', 'DROP']);
          }
        } catch (err: any) {
          ruleError = err?.stderr || err?.message || 'Failed to remove the host firewall rule.';
          osError = osError || ruleError;
        }
      }
      this.db.updateFirewallRuleStatus(r.ruleId, ruleError ? 'FAILED' : 'RELEASED', ruleError);
      this.db.insertFirewallLog({
        id: `FLOG-REL-${Date.now()}-${Math.floor(Math.random() * 999)}`,
        timestamp: Date.now(),
        srcIp: r.ip,
        dstIp: 'Host',
        protocol: 'TCP',
        port: 80,
        attackType: 'Rule Release / Rollback',
        confidence: r.confidence,
        firewallType: r.firewallType,
        action: 'RELEASE',
        ruleId: r.ruleId,
        packetsDropped: r.packetsDropped,
        bytesDropped: r.bytesDropped,
        duration: '0m',
        status: ruleError ? 'FAILED' : 'ROLLED_BACK',
        errorMessage: ruleError,
      });
    }

    if (ip) {
      this.db.removeBlacklist(ip);
    }

    return { released: !osError, error: osError };
  }

  public async expireStaleRules(): Promise<number> {
    const now = Date.now();
    const rules = this.db.getFirewallRules();
    let expiredCount = 0;
    for (const r of rules) {
      if (r.status === 'ACTIVE' && r.expiresAt && r.expiresAt <= now) {
        await this.releaseOrRollbackRule(r.ip, r.ruleId);
        this.db.updateFirewallRuleStatus(r.ruleId, 'EXPIRED');
        expiredCount++;
      }
    }
    return expiredCount;
  }

  /**
   * Emergency unblock: immediately releases all ACTIVE rules and active blacklist blocks,
   * safely reverting to MONITOR mode if OS enforcement was active.
   */
  public async emergencyUnblockAll(adminUsername: string): Promise<{
    releasedCount: number;
    errors: string[];
  }> {
    const rules = this.db.getFirewallRules().filter((r) => r.status === 'ACTIVE' || r.status === 'PENDING_APPROVAL');
    let releasedCount = 0;
    const errors: string[] = [];

    for (const r of rules) {
      const res = await this.releaseOrRollbackRule(r.ip, r.ruleId);
      releasedCount++;
      if (res.error) errors.push(`${r.ip}: ${res.error}`);
    }

    const activeBlacklist = this.db.getBlacklistedIps();
    for (const bl of activeBlacklist) {
      this.db.removeBlacklist(bl.ip);
    }

    this.executionMode = 'MONITOR';
    this.adminApprovedForOsBlocking = false;

    this.db.insertFirewallLog({
      id: `FLOG-EMERG-${Date.now().toString(36).toUpperCase()}`,
      timestamp: Date.now(),
      srcIp: 'ALL_RULES',
      dstIp: 'Host',
      protocol: 'ANY',
      port: 0,
      attackType: `Emergency Unblock All (${adminUsername})`,
      confidence: 1.0,
      firewallType: process.platform === 'win32' ? 'windows_powershell' : 'iptables',
      action: 'EMERGENCY_UNBLOCK',
      ruleId: 'EMERGENCY-RESET',
      packetsDropped: 0,
      bytesDropped: 0,
      duration: '0m',
      status: errors.length > 0 ? 'FAILED' : 'ROLLED_BACK',
      errorMessage: errors.length > 0 ? errors.join('; ') : undefined,
    });

    return { releasedCount, errors };
  }
}
