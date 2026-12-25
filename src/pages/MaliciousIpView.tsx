import React, { useEffect, useState } from 'react';
import { ShieldAlert, Search, Ban, Unlock, ShieldCheck, Clock, Info } from 'lucide-react';
import { IpReputationRecord, BlacklistedIpRecord } from '../ml/types.ts';

interface MaliciousIpViewProps {
  onRequireAdmin?: () => void;
}

export const MaliciousIpView: React.FC<MaliciousIpViewProps> = ({ onRequireAdmin }) => {
  const [ipInput, setIpInput] = useState('198.51.100.250');
  const [rep, setRep] = useState<IpReputationRecord | null>(null);
  const [blacklist, setBlacklist] = useState<BlacklistedIpRecord[]>([]);
  const [durationMinutes, setDurationMinutes] = useState(15);
  const [blockReason, setBlockReason] = useState('Verified malicious traffic & reputation evidence');
  const [loading, setLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [banner, setBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadBlacklist = async () => {
    try {
      const res = await fetch('/api/ips/blacklist');
      if (res.ok) {
        const d = await res.json();
        setBlacklist(d.records || []);
      }
    } catch {}
  };

  useEffect(() => {
    loadBlacklist();
    const id = setInterval(loadBlacklist, 4000);
    return () => clearInterval(id);
  }, []);

  const handleAssessIp = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!ipInput.trim()) return;
    setLoading(true);
    setBanner(null);
    try {
      const res = await fetch(`/api/intel/lookup/${encodeURIComponent(ipInput.trim())}`);
      const data = await res.json();
      if (!res.ok) {
        setBanner({ type: 'error', text: data.error || 'Reputation check failed.' });
        return;
      }
      setRep(data);
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Network error during IP check.' });
    } finally {
      setLoading(false);
    }
  };

  const handleBlockIp = async (targetIp: string, confidenceScore: number) => {
    setBanner(null);
    setActionLoading(true);
    try {
      const res = await fetch('/api/firewall/simulate-block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          ip: targetIp,
          durationMinutes,
          reason: blockReason,
          confidence: Math.max(0.5, confidenceScore / 100),
        }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator login required to block IPs.' });
        return;
      }
      if (!res.ok || data.error) {
        setBanner({ type: 'error', text: data.error || 'Block rejected by safety guard.' });
        return;
      }
      const rule = data.rule;
      if (!rule) {
        setBanner({ type: 'error', text: 'The server returned no firewall rule. No block was confirmed.' });
        return;
      }
      if (rule.status === 'FAILED' || data.error) {
        setBanner({ type: 'error', text: data.error || rule.osError || 'The firewall rejected the rule. No block was confirmed.' });
        return;
      }
      const isRealVerifiedBlock = rule.executionMode === 'OS_ENFORCED' && rule.status === 'ACTIVE' && rule.verifiedOnOs === true;
      setBanner({
        type: isRealVerifiedBlock ? 'success' : 'error',
        text: isRealVerifiedBlock
          ? `Windows/Linux firewall confirmed a temporary block for ${targetIp}.`
          : `Rule saved as ${rule.executionMode || 'MONITOR'} (${rule.status}). This is NOT an operating-system block. Enable OS_ENFORCED with administrator approval for real host blocking.`,
      });
      await loadBlacklist();
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Block request failed.' });
    } finally {
      setActionLoading(false);
    }
  };

  const handleUnblockIp = async (targetIp: string) => {
    setBanner(null);
    try {
      const res = await fetch('/api/firewall/release', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ ip: targetIp }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator login required.' });
        return;
      }
      setBanner({
        type: data.error ? 'error' : 'success',
        text: data.error ? data.error : `Released block for ${targetIp}.`,
      });
      await loadBlacklist();
    } catch {}
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-rose-400" />
            <span>Malicious IP Detection &amp; Evidence-Gated Blocking</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Combine AbuseIPDB reputation checks, local IOC matches, and DDoS/IDS history with temporary expiry and whitelist protection.
          </p>
        </div>
      </div>

      {banner && (
        <div
          className={`p-3 rounded-lg border text-xs ${
            banner.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
          }`}
        >
          {banner.text}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Reputation &amp; Threat Behavior Inspector
          </h2>
          <form onSubmit={handleAssessIp} className="flex gap-2">
            <input
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="Enter IPv4/IPv6 (e.g. 198.51.100.250)"
              className="flex-1 px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs font-mono text-cyan-300"
            />
            <button
              type="submit"
              disabled={loading}
              className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs rounded-lg flex items-center gap-1.5 whitespace-nowrap"
            >
              <Search className="w-3.5 h-3.5" />
              {loading ? 'Assessing...' : 'Inspect IP'}
            </button>
          </form>

          {rep ? (
            <div className="space-y-3 text-xs font-mono">
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                <div className="p-3 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500">Reputation Score</div>
                  <div
                    className={`text-lg font-bold tabular-nums ${
                      rep.reputationScore >= 70
                        ? 'text-rose-400'
                        : rep.reputationScore >= 35
                        ? 'text-amber-300'
                        : 'text-emerald-400'
                    }`}
                  >
                    {rep.reputationScore} / 100
                  </div>
                </div>
                <div className="p-3 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500">AbuseIPDB Confidence</div>
                  <div className="text-sm font-bold text-slate-200 tabular-nums">
                    {rep.abuseConfidenceScore !== null ? `${rep.abuseConfidenceScore}% (${rep.abuseTotalReports} rpts)` : 'Unavailable'}
                  </div>
                </div>
                <div className="p-3 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500">Local Incidents</div>
                  <div className="text-lg font-bold text-rose-300 tabular-nums">{rep.historicalAttackCount}</div>
                </div>
              </div>

              <div className="p-3 bg-slate-950 rounded border border-slate-800 font-sans text-xs text-slate-300 flex items-start gap-2">
                <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <span>{rep.notes}</span>
              </div>

              {rep.protectedSystemIp || rep.listStatus === 'WHITELIST' || rep.listStatus === 'TRUSTED' ? (
                <div className="p-3 bg-emerald-950/40 border border-emerald-500/30 rounded text-emerald-300 font-sans flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  <span>Protected / Whitelisted IP ({rep.ip}) — automatic and manual blocking are safely prohibited.</span>
                </div>
              ) : (
                <div className="pt-2 border-t border-slate-800 space-y-2.5 font-sans">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <div>
                      <label className="text-[11px] text-slate-400 block mb-1">Block Duration (min)</label>
                      <input
                        type="number"
                        min={1}
                        max={1440}
                        value={durationMinutes}
                        onChange={(e) => setDurationMinutes(Number(e.target.value) || 15)}
                        className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-xs font-mono text-slate-200"
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <label className="text-[11px] text-slate-400 block mb-1">Evidence Justification</label>
                      <input
                        type="text"
                        value={blockReason}
                        onChange={(e) => setBlockReason(e.target.value)}
                        className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-xs text-slate-200"
                      />
                    </div>
                  </div>
                  <button
                    onClick={() => handleBlockIp(rep.ip, rep.reputationScore)}
                    disabled={actionLoading}
                    className="px-4 py-2 bg-rose-500 hover:bg-rose-400 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-lg flex items-center gap-1.5"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    {actionLoading ? 'Applying rule...' : 'Apply Temporary Block / Escalate'}
                  </button>
                </div>
              )}
            </div>
          ) : (
            <div className="py-10 text-center text-xs text-slate-500">
              Submit a public or RFC5737 test IP above to evaluate AbuseIPDB score, IOC matches, and local attack counts.
            </div>
          )}
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Active Blocked &amp; Quarantined IPs ({blacklist.length})
            </h2>
            <span className="text-[11px] font-mono text-slate-500">Auto-expires stale blocks</span>
          </div>
          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
                <tr>
                  <th className="px-4 py-2.5">IP</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Score</th>
                  <th className="px-4 py-2.5">Expires</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {blacklist.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-500 font-sans">
                      No active IP blocks. Default MONITOR mode logs alerts without blocking hosts.
                    </td>
                  </tr>
                ) : (
                  blacklist.map((b) => (
                    <tr key={b.ip} className="hover:bg-slate-800/30">
                      <td className="px-4 py-2.5 text-cyan-300 font-bold">{b.ip}</td>
                      <td className="px-4 py-2.5 text-amber-300">{b.status}</td>
                      <td className="px-4 py-2.5 tabular-nums text-rose-400">{b.threatScore}</td>
                      <td className="px-4 py-2.5 text-slate-400">
                        {b.expiresAt ? (
                          <span className="flex items-center gap-1">
                            <Clock className="w-3 h-3" />
                            {new Date(b.expiresAt).toLocaleTimeString()}
                          </span>
                        ) : (
                          'Manual'
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          onClick={() => handleUnblockIp(b.ip)}
                          className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-emerald-300 rounded text-[11px] inline-flex items-center gap-1"
                        >
                          <Unlock className="w-3 h-3" /> Unblock
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
