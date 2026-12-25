import React, { useEffect, useState } from 'react';
import { ClipboardList, RefreshCw, Shield, Lock } from 'lucide-react';
import { AuthAuditLog, FirewallLogEntry } from '../ml/types.ts';

export const AuditLogsView: React.FC = () => {
  const [authLogs, setAuthLogs] = useState<AuthAuditLog[]>([]);
  const [firewallLogs, setFirewallLogs] = useState<FirewallLogEntry[]>([]);
  const [activeTab, setActiveTab] = useState<'auth' | 'firewall'>('auth');
  const [loading, setLoading] = useState(true);

  const loadAudit = async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/audit-logs?limit=150');
      if (res.ok) {
        const d = await res.json();
        setAuthLogs(d.authLogs || []);
        setFirewallLogs(d.firewallLogs || []);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAudit();
  }, []);

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <ClipboardList className="w-5 h-5 text-cyan-400" />
            <span>Security &amp; Administrative Audit Logs</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Immutable operational ledger recording authentication events, failed logins, firewall mode switches, model rollbacks, and rule executions.
          </p>
        </div>

        <button
          onClick={loadAudit}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs rounded-lg border border-slate-700"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      <div className="flex gap-2">
        <button
          onClick={() => setActiveTab('auth')}
          className={`flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold border ${
            activeTab === 'auth'
              ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
              : 'bg-slate-900 text-slate-400 border-slate-800'
          }`}
        >
          <Lock className="w-3.5 h-3.5" /> Auth &amp; Admin Actions ({authLogs.length})
        </button>
        <button
          onClick={() => setActiveTab('firewall')}
          className={`flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold border ${
            activeTab === 'firewall'
              ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
              : 'bg-slate-900 text-slate-400 border-slate-800'
          }`}
        >
          <Shield className="w-3.5 h-3.5" /> Firewall Prevention Audit ({firewallLogs.length})
        </button>
      </div>

      {activeTab === 'auth' ? (
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-4">Timestamp</th>
                  <th className="py-2.5 px-4">Event</th>
                  <th className="py-2.5 px-4">User</th>
                  <th className="py-2.5 px-4">Source IP</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {authLogs.length === 0 ? (
                  <tr><td colSpan={6} className="py-8 text-center text-slate-500 font-sans">No authentication audit events recorded yet.</td></tr>
                ) : (
                  authLogs.map((l) => (
                    <tr key={l.id} className="hover:bg-slate-800/30">
                      <td className="py-2 px-4 text-slate-400 whitespace-nowrap">{new Date(l.timestamp).toLocaleString()}</td>
                      <td className="py-2 px-4 text-cyan-300 font-semibold">{l.event}</td>
                      <td className="py-2 px-4 text-slate-200">{l.username}</td>
                      <td className="py-2 px-4 text-slate-400">{l.ipAddress}</td>
                      <td className="py-2 px-4">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                            l.status === 'SUCCESS'
                              ? 'bg-emerald-950 text-emerald-300 border-emerald-500/40'
                              : l.status === 'WARNING'
                              ? 'bg-amber-950 text-amber-300 border-amber-500/40'
                              : 'bg-rose-950 text-rose-300 border-rose-500/40'
                          }`}
                        >
                          {l.status}
                        </span>
                      </td>
                      <td className="py-2 px-4 font-sans text-slate-300">{l.details}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-4">Timestamp</th>
                  <th className="py-2.5 px-4">Target IP</th>
                  <th className="py-2.5 px-4">Action</th>
                  <th className="py-2.5 px-4">Rule ID</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {firewallLogs.length === 0 ? (
                  <tr><td colSpan={6} className="py-8 text-center text-slate-500 font-sans">No firewall audit entries recorded yet.</td></tr>
                ) : (
                  firewallLogs.map((f) => (
                    <tr key={f.id} className="hover:bg-slate-800/30">
                      <td className="py-2 px-4 text-slate-400 whitespace-nowrap">{new Date(f.timestamp).toLocaleString()}</td>
                      <td className="py-2 px-4 text-cyan-300">{f.srcIp}</td>
                      <td className="py-2 px-4 text-slate-200">{f.action}</td>
                      <td className="py-2 px-4 text-slate-400">{f.ruleId}</td>
                      <td className="py-2 px-4 text-amber-300">{f.status}</td>
                      <td className="py-2 px-4 font-sans text-slate-300">{f.errorMessage || f.attackType}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
