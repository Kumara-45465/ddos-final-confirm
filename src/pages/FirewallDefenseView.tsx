import React, { useEffect, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Terminal,
  RefreshCw,
  Copy,
  Check,
  AlertTriangle,
  Lock,
  Sliders,
  CheckCircle2,
} from 'lucide-react';
import { FirewallRule, BlacklistedIpRecord } from '../ml/types.ts';

interface FirewallDefenseViewProps {
  onRequireAdmin?: () => void;
}

export const FirewallDefenseView: React.FC<FirewallDefenseViewProps> = ({ onRequireAdmin }) => {
  const [rules, setRules] = useState<FirewallRule[]>([]);
  const [blacklistedIps, setBlacklistedIps] = useState<BlacklistedIpRecord[]>([]);
  const [fwStatus, setFwStatus] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [copiedRule, setCopiedRule] = useState<string | null>(null);

  const [targetIp, setTargetIp] = useState('198.51.100.77');
  const [actionChoice, setActionChoice] = useState<FirewallRule['action']>('TEMPORARY_BLOCK');
  const [durationMinutes, setDurationMinutes] = useState(15);
  const [rateLimitPps, setRateLimitPps] = useState(500);
  const [reason, setReason] = useState('Manual administrator defensive rule');
  const [adminApprovedOs, setAdminApprovedOs] = useState(false);

  const [bannerMsg, setBannerMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const fetchFirewallData = async () => {
    try {
      const [statusRes, rRes, blRes] = await Promise.all([
        fetch('/api/firewall/status').then((r) => r.json()).catch(() => null),
        fetch('/api/firewall/rules').then((r) => r.json()).catch(() => ({ rules: [] })),
        fetch('/api/ips/blacklist').then((r) => r.json()).catch(() => ({ records: [] })),
      ]);
      if (statusRes) setFwStatus(statusRes);
      setRules(rRes.rules || []);
      setBlacklistedIps(blRes.records || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchFirewallData();
    const id = setInterval(fetchFirewallData, 3500);
    return () => clearInterval(id);
  }, []);

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedRule(text);
    setTimeout(() => setCopiedRule(null), 2000);
  };

  const handleModeSwitch = async (mode: 'MONITOR' | 'SIMULATION' | 'OS_ENFORCED') => {
    setBannerMsg(null);
    if (mode === 'OS_ENFORCED' && !adminApprovedOs) {
      setBannerMsg({
        type: 'error',
        text: 'Check the administrator confirmation box before enabling OS_ENFORCED host firewall changes.',
      });
      return;
    }
    try {
      const res = await fetch('/api/firewall/mode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ mode, adminApproved: mode === 'OS_ENFORCED' ? adminApprovedOs : true }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBannerMsg({ type: 'error', text: data.error || 'Administrator login required.' });
        return;
      }
      if (!res.ok) {
        setBannerMsg({ type: 'error', text: data.error || 'Failed to switch firewall mode.' });
        return;
      }
      setBannerMsg({ type: 'success', text: `Firewall execution mode set to ${data.executionMode}.` });
      await fetchFirewallData();
    } catch (err: any) {
      setBannerMsg({ type: 'error', text: err?.message || 'Error changing firewall mode.' });
    }
  };

  const handleApplyAction = async (e: React.FormEvent) => {
    e.preventDefault();
    setBannerMsg(null);
    try {
      const res = await fetch('/api/mitigation/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          ip: targetIp.trim(),
          action: actionChoice,
          durationMinutes,
          rateLimitPps,
          reason,
          confidence: 0.94,
        }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBannerMsg({ type: 'error', text: data.error || 'Administrator login required for firewall rules.' });
        return;
      }
      if (!res.ok || data.error) {
        setBannerMsg({ type: 'error', text: data.error || data.message || 'Firewall rule rejected.' });
        await fetchFirewallData();
        return;
      }
      setBannerMsg({ type: 'success', text: data.message });
      await fetchFirewallData();
    } catch (err: any) {
      setBannerMsg({ type: 'error', text: err?.message || 'Firewall request failed.' });
    }
  };

  const handleApprovePending = async (rule: FirewallRule) => {
    setBannerMsg(null);
    try {
      const res = await fetch('/api/firewall/approve-rule', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          ruleId: rule.ruleId,
          ip: rule.ip,
          action: 'TEMPORARY_BLOCK',
          durationMinutes: rule.durationMinutes || 15,
          reason: `Approved: ${rule.reason}`,
          confidence: rule.confidence,
        }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBannerMsg({ type: 'error', text: data.error || 'Administrator login required.' });
        return;
      }
      if (!res.ok || data.error) {
        setBannerMsg({ type: 'error', text: data.error || 'Rule approval failed.' });
      } else {
        setBannerMsg({ type: 'success', text: `Approved preventive rule for ${rule.ip}.` });
      }
      await fetchFirewallData();
    } catch (err: any) {
      setBannerMsg({ type: 'error', text: err?.message || 'Approval error.' });
    }
  };

  const handleRelease = async (ip: string, ruleId?: string) => {
    setBannerMsg(null);
    try {
      const res = await fetch('/api/firewall/release', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ ip, ruleId }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBannerMsg({ type: 'error', text: data.error || 'Administrator login required.' });
        return;
      }
      if (!res.ok || data.error) {
        setBannerMsg({ type: 'error', text: data.error || data.message || 'Release failed.' });
      } else {
        setBannerMsg({ type: 'success', text: data.message });
      }
      await fetchFirewallData();
    } catch (err: any) {
      setBannerMsg({ type: 'error', text: err?.message || 'Error releasing IP.' });
    }
  };

  const handleEmergencyUnblock = async () => {
    setBannerMsg(null);
    try {
      const res = await fetch('/api/firewall/emergency-unblock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBannerMsg({ type: 'error', text: data.error || 'Administrator login required for emergency unblock.' });
        return;
      }
      if (!res.ok || data.error) {
        setBannerMsg({ type: 'error', text: data.error || 'Emergency unblock failed.' });
      } else {
        setBannerMsg({ type: 'success', text: data.message });
      }
      await fetchFirewallData();
    } catch (err: any) {
      setBannerMsg({ type: 'error', text: err?.message || 'Emergency unblock request failed.' });
    }
  };

  const pendingApprovals = rules.filter((r) => r.status === 'PENDING_APPROVAL');
  const activeOrOtherRules = rules.filter((r) => r.status !== 'PENDING_APPROVAL');

  return (
    <div className="space-y-6">
      {/* Header & Execution Mode Switch */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-rose-400" />
            <span>Automated &amp; Admin-Gated Firewall Management</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Platform: <span className="font-mono text-cyan-300">{fwStatus?.hostPlatform || 'win32/linux'}</span> ·
            Default Expiry: <span className="font-mono text-cyan-300">{fwStatus?.defaultBlockDurationMinutes || 15}m</span> ·
            OS Control Flag: <span className="font-mono text-amber-300">{fwStatus?.osControlEnvEnabled ? 'ENABLED' : 'DISABLED (SAFE DEFAULT)'}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleEmergencyUnblock}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 text-xs font-semibold rounded-lg border border-rose-500/40"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            Emergency Unblock All
          </button>
          <button
            onClick={fetchFirewallData}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs rounded-lg border border-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* Safe Mode Controls */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Lock className="w-4 h-4 text-amber-400" />
              <span>Firewall Execution Mode (Default: MONITOR)</span>
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              MONITOR records recommendations safely. SIMULATION runs in Dry-Run mode (tracked in SQLite without altering host OS firewall). OS_ENFORCED executes real netsh/PowerShell/iptables commands only when explicitly enabled in .env and approved by an Administrator.
            </p>
          </div>

          <div className="flex flex-wrap gap-2 text-xs">
            {(['MONITOR', 'SIMULATION', 'OS_ENFORCED'] as const).map((m) => (
              <button
                key={m}
                onClick={() => handleModeSwitch(m)}
                className={`px-3 py-1.5 rounded-md font-mono font-semibold border ${
                  fwStatus?.executionMode === m
                    ? m === 'OS_ENFORCED'
                      ? 'bg-rose-500/20 text-rose-300 border-rose-500/50'
                      : m === 'SIMULATION'
                      ? 'bg-amber-500/20 text-amber-300 border-amber-500/50'
                      : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50'
                    : 'bg-slate-950 text-slate-400 border-slate-800'
                }`}
              >
                {m === 'SIMULATION' ? 'DRY_RUN (SIMULATION)' : m}
              </button>
            ))}
          </div>
        </div>

        <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={adminApprovedOs}
            onChange={(e) => setAdminApprovedOs(e.target.checked)}
            className="accent-rose-500"
          />
          <span>
            Administrator confirmation: I verify `ENABLE_OS_FIREWALL_CONTROL=true` is intentionally set and single-IP rules will never disable the OS firewall or block protected local/gateway IPs.
          </span>
        </label>
      </div>

      {bannerMsg && (
        <div
          className={`p-3 rounded-lg border text-xs flex items-center gap-2 ${
            bannerMsg.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
          }`}
        >
          {bannerMsg.type === 'success' ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertTriangle className="w-4 h-4 shrink-0" />}
          <span>{bannerMsg.text}</span>
        </div>
      )}

      {/* Manual Rule Creation + Protected IPs */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <form onSubmit={handleApplyAction} className="lg:col-span-2 bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Sliders className="w-4 h-4 text-cyan-400" />
            <span>Single-IP Manual Prevention Control</span>
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-xs font-mono">
            <div>
              <label className="text-slate-400 block mb-1">Target Public IP</label>
              <input
                type="text"
                value={targetIp}
                onChange={(e) => setTargetIp(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-cyan-300"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Action</label>
              <select
                value={actionChoice}
                onChange={(e) => {
                  const val = e.target.value as FirewallRule['action'];
                  setActionChoice(val);
                  if (val === 'SUBNET_RATE_LIMIT' && !targetIp.includes('/')) {
                    setTargetIp('198.51.100.0/24');
                  } else if (
                    val === 'GLOBAL_RATE_LIMIT' ||
                    val === 'CHALLENGE_VERIFICATION' ||
                    val === 'ESCALATE_UPSTREAM'
                  ) {
                    setTargetIp('GLOBAL_INGRESS');
                  } else if (targetIp === 'GLOBAL_INGRESS' || targetIp.includes('/')) {
                    setTargetIp('198.51.100.77');
                  }
                }}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              >
                <option value="TEMPORARY_BLOCK">TEMPORARY_BLOCK</option>
                <option value="RATE_LIMIT">RATE_LIMIT</option>
                <option value="PER_IP_RATE_LIMIT">PER_IP_RATE_LIMIT</option>
                <option value="SUBNET_RATE_LIMIT">SUBNET_RATE_LIMIT (CIDR)</option>
                <option value="GLOBAL_RATE_LIMIT">GLOBAL_RATE_LIMIT</option>
                <option value="CHALLENGE_VERIFICATION">CHALLENGE_VERIFICATION</option>
                <option value="ESCALATE_UPSTREAM">ESCALATE_UPSTREAM</option>
                <option value="DROP">DROP (Block)</option>
              </select>
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Duration (min)</label>
              <input
                type="number"
                min={1}
                max={1440}
                value={durationMinutes}
                onChange={(e) => setDurationMinutes(Number(e.target.value) || 15)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Rate Limit (pps)</label>
              <input
                type="number"
                min={10}
                max={100000}
                value={rateLimitPps}
                onChange={(e) => setRateLimitPps(Number(e.target.value) || 500)}
                disabled={!String(actionChoice).includes('RATE_LIMIT')}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200 disabled:opacity-40"
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Justification..."
              className="flex-1 min-w-[200px] px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
            />
            <button
              type="submit"
              className="px-4 py-2 bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold rounded-lg"
            >
              Apply Rule ({fwStatus?.executionMode || 'MONITOR'})
            </button>
          </div>
        </form>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>Protected IPs (Never Blocked)</span>
          </h2>
          <p className="text-[11px] text-slate-400">
            Localhost, host NICs, gateways, whitelisted, and trusted IPs are guarded at the service layer.
          </p>
          <div className="max-h-32 overflow-y-auto flex flex-wrap gap-1.5 font-mono text-[11px] pt-1">
            {(fwStatus?.protectedIps || []).map((ip: string) => (
              <span key={ip} className="px-2 py-0.5 rounded bg-emerald-950/60 text-emerald-300 border border-emerald-500/30">
                {ip}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* Pending Approval Escalations */}
      {pendingApprovals.length > 0 && (
        <div className="bg-slate-900/80 border border-amber-500/40 rounded-lg overflow-hidden">
          <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-amber-300">
            Pending Administrator Escalation Queue ({pendingApprovals.length})
          </div>
          <div className="divide-y divide-slate-800/60 text-xs font-mono">
            {pendingApprovals.map((r) => (
              <div key={r.ruleId} className="p-3.5 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <span className="text-cyan-300 font-bold">{r.ip}</span>
                  <span className="text-slate-400 ml-3 font-sans">{r.reason}</span>
                  <span className="text-amber-300 ml-3">Conf: {(r.confidence * 100).toFixed(0)}%</span>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => handleApprovePending(r)}
                    className="px-3 py-1 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold rounded"
                  >
                    Approve 15m Block
                  </button>
                  <button
                    onClick={() => handleRelease(r.ip, r.ruleId)}
                    className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded"
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Firewall Rules Ledger */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <span>Active &amp; Historical Firewall Rules ({activeOrOtherRules.length})</span>
          </h2>
          <span className="text-[11px] font-mono text-slate-500">Blacklisted Active: {blacklistedIps.length}</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-2.5">Rule ID</th>
                <th className="px-4 py-2.5">IP</th>
                <th className="px-4 py-2.5">Mode / Status</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Generated OS Command</th>
                <th className="px-4 py-2.5">Verified</th>
                <th className="px-4 py-2.5 text-right">Operation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {loading ? (
                <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-500 font-sans">Loading rules...</td></tr>
              ) : activeOrOtherRules.length === 0 ? (
                <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-500 font-sans">No firewall rules recorded yet.</td></tr>
              ) : (
                activeOrOtherRules.map((rule) => (
                  <tr key={rule.ruleId} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 text-slate-400">{rule.ruleId}</td>
                    <td className="px-4 py-2.5 text-cyan-300 font-bold">{rule.ip}</td>
                    <td className="px-4 py-2.5">
                      <span className="text-slate-300">
                        {rule.executionMode === 'SIMULATION' ? 'DRY_RUN (SIMULATION)' : rule.executionMode}
                      </span>{' '}
                      ·{' '}
                      <span className={rule.status === 'FAILED' ? 'text-rose-400' : rule.status === 'ACTIVE' ? 'text-amber-300' : 'text-slate-400'}>
                        {rule.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-200">{rule.action}</td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-1.5">
                        <code className="bg-slate-950 px-2 py-0.5 rounded text-[11px] text-cyan-300 border border-slate-800 max-w-xs truncate" title={rule.command}>
                          {rule.command}
                        </code>
                        <button onClick={() => handleCopy(rule.command)} className="p-1 text-slate-400 hover:text-white">
                          {copiedRule === rule.command ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                      <div className="text-[10px] text-slate-400 font-sans mt-0.5">{rule.reason}</div>
                      {rule.evidence && rule.evidence.length > 0 && (
                        <div className="text-[10px] text-cyan-400/90 font-sans mt-0.5 truncate max-w-xs" title={rule.evidence.join(' | ')}>
                          Evidence: {rule.evidence.join(' · ')}
                        </div>
                      )}
                      {rule.osError && <div className="text-[10px] text-rose-400 mt-0.5">{rule.osError}</div>}
                    </td>
                    <td className="px-4 py-2.5">
                      {rule.verifiedOnOs ? (
                        <span className="text-emerald-400">Verified on OS</span>
                      ) : rule.executionMode === 'SIMULATION' ? (
                        <span className="text-amber-300">Dry-Run Only</span>
                      ) : (
                        <span className="text-slate-500">Monitor Only</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {rule.status === 'ACTIVE' && (
                        <button
                          onClick={() => handleRelease(rule.ip, rule.ruleId)}
                          className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-[11px]"
                        >
                          Rollback / Release
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
