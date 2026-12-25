import React, { useState, useEffect } from 'react';
import { FileText, Filter, RefreshCw, Search, Download } from 'lucide-react';
import { FirewallLogEntry } from '../ml/types.ts';

export const LogsView: React.FC = () => {
  const [logs, setLogs] = useState<FirewallLogEntry[]>([]);
  const [filterAction, setFilterAction] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);

  const fetchLogs = async () => {
    try {
      const res = await fetch('/api/firewall/logs?limit=200');
      if (res.ok) {
        const data = await res.json();
        setLogs(data.logs || []);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
    const interval = setInterval(fetchLogs, 4000);
    return () => clearInterval(interval);
  }, []);

  const filteredLogs = logs.filter((log) => {
    if (filterAction !== 'ALL' && log.action !== filterAction) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        log.srcIp.toLowerCase().includes(q) ||
        log.dstIp.toLowerCase().includes(q) ||
        log.attackType.toLowerCase().includes(q) ||
        log.ruleId.toLowerCase().includes(q) ||
        log.status.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const exportCSV = () => {
    if (filteredLogs.length === 0) return;
    const headers = [
      'Timestamp', 'Source IP', 'Destination IP', 'Protocol', 'Port',
      'Attack Type', 'Confidence', 'Firewall Type', 'Action', 'Rule ID',
      'Packets Dropped', 'Bytes Dropped', 'Duration', 'Status', 'Error',
    ];
    const rows = filteredLogs.map((l) => [
      new Date(l.timestamp).toISOString(),
      l.srcIp,
      l.dstIp,
      l.protocol,
      l.port,
      `"${l.attackType}"`,
      l.confidence.toFixed(2),
      l.firewallType,
      l.action,
      l.ruleId,
      l.packetsDropped,
      l.bytesDropped,
      l.duration,
      l.status,
      `"${(l.errorMessage || '').replace(/"/g, '""')}"`,
    ]);
    const csv = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `prevention_history_${Date.now()}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const getStatusClass = (status: FirewallLogEntry['status']) => {
    switch (status) {
      case 'OS_APPLIED':
        return 'bg-rose-950 text-rose-300 border-rose-500/40';
      case 'SIMULATED':
        return 'bg-amber-950 text-amber-300 border-amber-500/40';
      case 'FAILED':
        return 'bg-rose-950 text-rose-400 border-rose-500/60';
      case 'ROLLED_BACK':
        return 'bg-emerald-950 text-emerald-300 border-emerald-500/40';
      default:
        return 'bg-cyan-950 text-cyan-300 border-cyan-500/40';
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 bg-slate-900/90 p-5 rounded-lg border border-slate-800">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <FileText className="w-5 h-5 text-cyan-400" />
            <span>Prevention History &amp; Execution Ledger</span>
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Distinguishes MONITOR_LOGGED, SIMULATED, OS_APPLIED, ROLLED_BACK, and FAILED prevention actions with full error details.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button onClick={exportCSV} className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs rounded-lg border border-slate-700">
            <Download className="w-3.5 h-3.5" /> Export CSV
          </button>
          <button onClick={fetchLogs} className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-lg border border-slate-700">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-900/60 p-3 rounded-lg border border-slate-800">
        <div className="relative w-full sm:w-72">
          <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search IP, rule ID, status..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-slate-500 flex items-center gap-1 mr-1">
            <Filter className="w-3.5 h-3.5" /> Action:
          </span>
          {(['ALL', 'DROP', 'TEMPORARY_BLOCK', 'RATE_LIMIT', 'ESCALATE_FOR_APPROVAL', 'ALLOW'] as const).map((act) => (
            <button
              key={act}
              onClick={() => setFilterAction(act)}
              className={`px-2.5 py-1 text-xs rounded font-mono ${
                filterAction === act ? 'bg-cyan-500 text-slate-950 font-bold' : 'bg-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {act}
            </button>
          ))}
        </div>
      </div>

      <div className="bg-slate-900/80 rounded-lg border border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Source IP</th>
                <th className="px-4 py-2.5">Backend</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Rule ID</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Notes / OS Error</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {loading ? (
                <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-500 font-sans">Loading history...</td></tr>
              ) : filteredLogs.length === 0 ? (
                <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-500 font-sans">No prevention events recorded.</td></tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">{new Date(log.timestamp).toLocaleString()}</td>
                    <td className="px-4 py-2.5 text-cyan-300 font-semibold">{log.srcIp}</td>
                    <td className="px-4 py-2.5 text-slate-300">{log.firewallType}</td>
                    <td className="px-4 py-2.5 text-slate-200">{log.action}</td>
                    <td className="px-4 py-2.5 text-slate-400">{log.ruleId}</td>
                    <td className="px-4 py-2.5">
                      <span className={`px-2 py-0.5 text-[10px] font-bold rounded border ${getStatusClass(log.status)}`}>
                        {log.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-sans text-[11px] text-rose-300">
                      {log.errorMessage || log.attackType}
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
