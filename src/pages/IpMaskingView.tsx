import React, { useEffect, useState } from 'react';
import { EyeOff, Eye, KeyRound, ShieldCheck, RefreshCw } from 'lucide-react';
import { IpMaskAccessLog } from '../ml/types.ts';

interface IpMaskingViewProps {
  onRequireAdmin?: () => void;
}

export const IpMaskingView: React.FC<IpMaskingViewProps> = ({ onRequireAdmin }) => {
  const [records, setRecords] = useState<{ pseudonymousId: string; maskedDisplay: string; ipVersion: string }[]>([]);
  const [accessLogs, setAccessLogs] = useState<IpMaskAccessLog[]>([]);
  const [policyNote, setPolicyNote] = useState('');
  const [selectedPseudo, setSelectedPseudo] = useState('');
  const [reason, setReason] = useState('SOC incident attribution verification');
  const [revealedResult, setRevealedResult] = useState<{
    pseudonymousId: string;
    originalIp: string | null;
    status: string;
  } | null>(null);
  const [banner, setBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadMasking = async () => {
    try {
      const res = await fetch('/api/security/ip-masking', { credentials: 'include' });
      if (res.ok) {
        const d = await res.json();
        setRecords(d.records || []);
        setAccessLogs(d.accessLogs || []);
        setPolicyNote(d.policyNote || '');
      }
    } catch {}
  };

  useEffect(() => {
    loadMasking();
  }, []);

  const handleReveal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedPseudo.trim()) return;
    setBanner(null);
    setRevealedResult(null);
    try {
      const res = await fetch('/api/security/ip-masking/reveal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          pseudonymousId: selectedPseudo.trim().startsWith('PSEUDO-') ? selectedPseudo.trim() : undefined,
          targetIp: !selectedPseudo.trim().startsWith('PSEUDO-') ? selectedPseudo.trim() : undefined,
          reason,
        }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator authentication required to unmask IP addresses.' });
        return;
      }
      if (!res.ok) {
        setBanner({ type: 'error', text: data.error || 'Reveal request failed.' });
        return;
      }
      setRevealedResult({
        pseudonymousId: data.pseudonymousId,
        originalIp: data.originalIp,
        status: data.logEntry?.status || 'REVEALED',
      });
      setBanner({
        type: data.found ? 'success' : 'error',
        text: data.found
          ? `Original IP revealed and recorded in audit log (${data.pseudonymousId}).`
          : 'No matching IP found for that pseudonymous token in observed telemetry.',
      });
      await loadMasking();
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Error revealing IP.' });
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <EyeOff className="w-5 h-5 text-cyan-400" />
            <span>IP Address Masking &amp; Audited Administrator Reveal</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            {policyNote || 'Consistent HMAC-SHA256 pseudonymous IDs protect PII in logs and reports without altering packet source headers.'}
          </p>
        </div>

        <button
          onClick={loadMasking}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs rounded-lg border border-slate-700"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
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
        {/* Authorized Reveal Form */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-amber-400" />
            <span>Authorized Administrator Unmask (Audited)</span>
          </h2>
          <form onSubmit={handleReveal} className="space-y-3 text-xs">
            <div>
              <label className="text-slate-400 block mb-1">Pseudonymous ID (e.g. PSEUDO-...) or IP to Mask/Verify</label>
              <input
                type="text"
                value={selectedPseudo}
                onChange={(e) => setSelectedPseudo(e.target.value)}
                placeholder="Click a row below or enter PSEUDO-XXXXXXXXXX"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded font-mono text-cyan-300"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Audit Justification Reason</label>
              <input
                type="text"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold rounded-lg inline-flex items-center gap-1.5"
            >
              <Eye className="w-3.5 h-3.5" /> Reveal Original IP (Admin Only)
            </button>
          </form>

          {revealedResult && (
            <div className="p-3 bg-slate-950 border border-amber-500/40 rounded font-mono text-xs space-y-1">
              <div className="text-slate-400">Pseudonym: <span className="text-cyan-300">{revealedResult.pseudonymousId}</span></div>
              <div className="text-slate-400">
                Original IP: <span className="text-amber-300 font-bold">{revealedResult.originalIp || 'Not Found'}</span>
              </div>
              <div className="text-[11px] text-emerald-400 font-sans flex items-center gap-1 pt-1">
                <ShieldCheck className="w-3.5 h-3.5" /> Recorded permanently in IP Mask Access Audit Log.
              </div>
            </div>
          )}

          <div className="border-t border-slate-800 pt-3">
            <h3 className="text-xs font-semibold text-slate-300 mb-2">
              Observed Pseudonymous IP Directory ({records.length})
            </h3>
            <div className="max-h-56 overflow-y-auto divide-y divide-slate-800/60 border border-slate-800 rounded bg-slate-950">
              {records.length === 0 ? (
                <div className="p-4 text-xs text-slate-500 text-center">No observed source IPs recorded yet.</div>
              ) : (
                records.map((r) => (
                  <button
                    key={r.pseudonymousId + r.maskedDisplay}
                    onClick={() => setSelectedPseudo(r.pseudonymousId)}
                    className="w-full px-3 py-2 flex items-center justify-between text-xs font-mono hover:bg-slate-900 text-left"
                  >
                    <span className="text-cyan-300 font-semibold">{r.pseudonymousId}</span>
                    <span className="text-slate-400">{r.maskedDisplay}</span>
                    <span className="text-slate-500">{r.ipVersion}</span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Access Audit Log */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
          <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
            IP Reveal Access Audit Log ({accessLogs.length})
          </div>
          <div className="overflow-x-auto max-h-[460px]">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
                <tr>
                  <th className="px-3 py-2">Time</th>
                  <th className="px-3 py-2">Admin</th>
                  <th className="px-3 py-2">Pseudonym</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {accessLogs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-500 font-sans">
                      No IP reveal actions logged yet.
                    </td>
                  </tr>
                ) : (
                  accessLogs.map((l) => (
                    <tr key={l.id} className="hover:bg-slate-800/30">
                      <td className="px-3 py-2 text-slate-400 tabular-nums">{new Date(l.timestamp).toLocaleTimeString()}</td>
                      <td className="px-3 py-2 text-cyan-300">{l.adminUsername}</td>
                      <td className="px-3 py-2 text-slate-200">{l.pseudonymousId}</td>
                      <td className="px-3 py-2 text-amber-300">{l.status}</td>
                      <td className="px-3 py-2 font-sans text-slate-400">{l.reason}</td>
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
