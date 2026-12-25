import React, { useState, useEffect } from 'react';
import {
  Bell,
  AlertTriangle,
  AlertCircle,
  Info,
  ShieldAlert,
  CheckCircle,
  Filter,
  RefreshCw,
  Search,
  ClipboardCheck,
} from 'lucide-react';
import { SystemAlert, InvestigationRecord } from '../ml/types.ts';

interface AlertsViewProps {
  onRequireAdmin?: () => void;
  /** Employee console: incidents are handled on the Incident Management page. */
  employeeMode?: boolean;
  onInvestigate?: (alertId: string) => void;
}

export const AlertsView: React.FC<AlertsViewProps> = ({ onRequireAdmin, employeeMode = false, onInvestigate }) => {
  const [alerts, setAlerts] = useState<SystemAlert[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationRecord[]>([]);
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [caseEventId, setCaseEventId] = useState('');
  const [caseStatus, setCaseStatus] = useState<InvestigationRecord['status']>('INVESTIGATING');
  const [caseNotes, setCaseNotes] = useState('');
  const [caseBanner, setCaseBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const fetchAlerts = async () => {
    try {
      const [alertRes, invRes] = await Promise.all([
        fetch('/api/alerts?limit=150'),
        employeeMode ? Promise.resolve(null) : fetch('/api/security/investigations'),
      ]);
      if (alertRes.ok) {
        const data = await alertRes.json();
        setAlerts(data.alerts || []);
      }
      if (invRes?.ok) {
        const invData = await invRes.json();
        setInvestigations(invData.investigations || []);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 3500);
    return () => clearInterval(interval);
  }, []);

  const handleAcknowledge = async (id: string) => {
    try {
      const res = await fetch(`/api/alerts/${encodeURIComponent(id)}/ack`, { method: 'POST' });
      if (!res.ok) return;
      setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, acknowledged: true } : a)));
    } catch {}
  };

  const handleRecordInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    setCaseBanner(null);
    if (!caseEventId.trim() || !caseNotes.trim()) {
      setCaseBanner({ type: 'error', text: 'Event / Alert ID and analyst notes are required.' });
      return;
    }
    try {
      const res = await fetch('/api/security/ids/investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          eventId: caseEventId.trim(),
          eventCategory: 'SECURITY_ALERT',
          status: caseStatus,
          notes: caseNotes.trim(),
        }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setCaseBanner({ type: 'error', text: data.error || 'Administrator login required to log investigations.' });
        return;
      }
      if (!res.ok || data.error) {
        setCaseBanner({ type: 'error', text: data.error || 'Failed to save investigation record.' });
        return;
      }
      setCaseBanner({ type: 'success', text: `Investigation note saved for ${caseEventId.trim()}.` });
      setCaseEventId('');
      setCaseNotes('');
      await fetchAlerts();
    } catch (err: any) {
      setCaseBanner({ type: 'error', text: err?.message || 'Investigation logging error.' });
    }
  };

  const filteredAlerts = alerts.filter((a) => {
    if (filterSeverity !== 'ALL' && a.severity !== filterSeverity) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        a.title.toLowerCase().includes(q) ||
        a.message.toLowerCase().includes(q) ||
        (a.srcIp && a.srcIp.toLowerCase().includes(q)) ||
        (a.attackType && a.attackType.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const getSeverityBadge = (severity: SystemAlert['severity']) => {
    const cls =
      severity === 'CRITICAL'
        ? 'bg-rose-500/20 text-rose-400 border-rose-500/40'
        : severity === 'HIGH'
        ? 'bg-orange-500/20 text-orange-400 border-orange-500/40'
        : severity === 'MEDIUM'
        ? 'bg-amber-500/20 text-amber-400 border-amber-500/40'
        : severity === 'LOW'
        ? 'bg-cyan-500/20 text-cyan-400 border-cyan-500/40'
        : 'bg-slate-500/20 text-slate-400 border-slate-500/40';
    return (
      <span className={`px-2 py-0.5 rounded text-[11px] font-bold font-mono border ${cls}`}>
        {severity}
      </span>
    );
  };

  const getSeverityIcon = (severity: SystemAlert['severity']) => {
    if (severity === 'CRITICAL') return <ShieldAlert className="w-5 h-5 text-rose-400" />;
    if (severity === 'HIGH') return <AlertTriangle className="w-5 h-5 text-orange-400" />;
    if (severity === 'MEDIUM') return <AlertCircle className="w-5 h-5 text-amber-400" />;
    return <Info className="w-5 h-5 text-cyan-400" />;
  };

  const criticalCount = alerts.filter((a) => a.severity === 'CRITICAL' && !a.acknowledged).length;
  const highCount = alerts.filter((a) => a.severity === 'HIGH' && !a.acknowledged).length;
  const mediumCount = alerts.filter((a) => a.severity === 'MEDIUM' && !a.acknowledged).length;
  const unackCount = alerts.filter((a) => !a.acknowledged).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 bg-slate-900/90 p-5 rounded-lg border border-slate-800">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <Bell className="w-5 h-5 text-rose-400" />
            <span>Alerts &amp; Security Notifications</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Severity-tiered alert dispatch with RL-recommended response actions and operator acknowledgment tracking.
          </p>
        </div>

        <button
          onClick={fetchAlerts}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-lg border border-slate-700"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-slate-900/80 p-4 rounded-lg border border-slate-800">
          <div className="text-xs text-slate-400">Critical Unacknowledged</div>
          <div className="text-2xl font-bold font-mono text-rose-400 mt-1">{criticalCount}</div>
        </div>
        <div className="bg-slate-900/80 p-4 rounded-lg border border-slate-800">
          <div className="text-xs text-slate-400">High Severity</div>
          <div className="text-2xl font-bold font-mono text-orange-400 mt-1">{highCount}</div>
        </div>
        <div className="bg-slate-900/80 p-4 rounded-lg border border-slate-800">
          <div className="text-xs text-slate-400">Medium Suspicion</div>
          <div className="text-2xl font-bold font-mono text-amber-400 mt-1">{mediumCount}</div>
        </div>
        <div className="bg-slate-900/80 p-4 rounded-lg border border-slate-800">
          <div className="text-xs text-slate-400">Total Unacknowledged</div>
          <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">{unackCount}</div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-900/60 p-3 rounded-lg border border-slate-800">
        <div className="relative w-full sm:w-64">
          <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search IP, attack, or keyword..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-slate-500 flex items-center gap-1 mr-1">
            <Filter className="w-3.5 h-3.5" /> Severity:
          </span>
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const).map((sev) => (
            <button
              key={sev}
              onClick={() => setFilterSeverity(sev)}
              className={`px-2.5 py-1 text-xs rounded font-mono ${
                filterSeverity === sev ? 'bg-cyan-500 text-slate-950 font-bold' : 'bg-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-3">
        {loading ? (
          <div className="p-10 text-center text-slate-500 text-xs">Loading alerts...</div>
        ) : filteredAlerts.length === 0 ? (
          <div className="p-10 text-center bg-slate-900/40 rounded-lg border border-slate-800">
            <CheckCircle className="w-8 h-8 text-emerald-400/60 mx-auto mb-2" />
            <div className="text-sm font-semibold text-slate-300">No Matching Alerts</div>
          </div>
        ) : (
          filteredAlerts.map((alert) => (
            <div
              key={alert.id}
              className={`p-4 rounded-lg border ${
                alert.acknowledged ? 'bg-slate-900/40 border-slate-800/70 opacity-75' : 'bg-slate-900/80 border-slate-800'
              }`}
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-start gap-3">
                  <div className="mt-0.5">{getSeverityIcon(alert.severity)}</div>
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      {getSeverityBadge(alert.severity)}
                      <h4 className="text-sm font-semibold text-slate-200">{alert.title}</h4>
                      {alert.srcIp && (
                        <span className="text-xs font-mono text-cyan-400 bg-cyan-950/40 px-2 py-0.5 rounded border border-cyan-900">
                          {alert.srcIp}
                        </span>
                      )}
                      {alert.recommendedAction && (
                        <span className="text-[10px] font-mono text-amber-300 bg-amber-950/40 px-2 py-0.5 rounded border border-amber-800/50">
                          Action: {alert.recommendedAction}
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 mt-1">{alert.message}</p>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0 self-end sm:self-center">
                  <span className="text-[11px] font-mono text-slate-500">{new Date(alert.timestamp).toLocaleTimeString()}</span>
                  <button
                    onClick={() => (onInvestigate ? onInvestigate(alert.id) : setCaseEventId(alert.id))}
                    className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded text-xs"
                  >
                    Investigate
                  </button>
                  {!alert.acknowledged ? (
                    <button
                      onClick={() => handleAcknowledge(alert.id)}
                      className="px-3 py-1 bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 rounded text-xs font-medium"
                    >
                      Acknowledge
                    </button>
                  ) : (
                    <span className="text-xs font-medium text-emerald-400 flex items-center gap-1">
                      <CheckCircle className="w-3.5 h-3.5" /> Acked
                    </span>
                  )}
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Investigation History & Analyst Case Notes */}
      {!employeeMode && <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <ClipboardCheck className="w-4 h-4 text-cyan-400" />
            <span>SOC Investigation History ({investigations.length})</span>
          </h2>
        </div>

        <form onSubmit={handleRecordInvestigation} className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-xs">
          <input
            type="text"
            value={caseEventId}
            onChange={(e) => setCaseEventId(e.target.value)}
            placeholder="Alert / IDS Event ID"
            className="px-3 py-2 bg-slate-950 border border-slate-700 rounded text-cyan-300 font-mono"
          />
          <select
            value={caseStatus}
            onChange={(e) => setCaseStatus(e.target.value as InvestigationRecord['status'])}
            className="px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono"
          >
            <option value="INVESTIGATING">INVESTIGATING</option>
            <option value="RESOLVED">RESOLVED</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
          </select>
          <input
            type="text"
            value={caseNotes}
            onChange={(e) => setCaseNotes(e.target.value)}
            placeholder="Investigation findings and triage notes..."
            className="px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
          />
          <button
            type="submit"
            className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold rounded"
          >
            Log Investigation
          </button>
        </form>

        {caseBanner && (
          <div
            className={`p-2.5 rounded border text-xs ${
              caseBanner.type === 'success'
                ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
                : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
            }`}
          >
            {caseBanner.text}
          </div>
        )}

        <div className="overflow-x-auto border border-slate-800 rounded">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-3 py-2">Timestamp</th>
                <th className="px-3 py-2">Event ID</th>
                <th className="px-3 py-2">Analyst</th>
                <th className="px-3 py-2">Status</th>
                <th className="px-3 py-2">Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {investigations.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-6 text-center text-slate-500 font-sans">
                    No investigations logged yet. Click Investigate on any alert above to populate Event ID.
                  </td>
                </tr>
              ) : (
                investigations.map((inv) => (
                  <tr key={inv.id} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2 text-slate-400 tabular-nums">{new Date(inv.timestamp).toLocaleString()}</td>
                    <td className="px-3 py-2 text-cyan-300">{inv.eventId}</td>
                    <td className="px-3 py-2 text-slate-300">{inv.analystUsername}</td>
                    <td className="px-3 py-2 text-emerald-300">{inv.status}</td>
                    <td className="px-3 py-2 text-slate-300 font-sans">{inv.notes}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>}
    </div>
  );
};
