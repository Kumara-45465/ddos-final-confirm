/** Read-only threat pages for employees. All rows come from the existing database APIs. */
import React, { useEffect, useState } from 'react';
import { Ban, History, ShieldAlert } from 'lucide-react';
import { api } from '../api.ts';
import { DetectionTable } from '../components/DetectionTable.tsx';
import { PageTitle } from '../components/PageTitle.tsx';
import { errorBox, formatTime, panel, tableHead } from '../components/ui.ts';
import { BlacklistedIpRecord, PredictionResult } from '../ml/types.ts';

function usePolled<T>(url: string, intervalMs = 4000) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let live = true;
    const load = () =>
      api<T>(url)
        .then((d) => { if (live) { setData(d); setError(''); } })
        .catch((err) => { if (live) setError(err.message); });
    load();
    const id = setInterval(load, intervalMs);
    return () => { live = false; clearInterval(id); };
  }, [url, intervalMs]);
  return { data, error };
}

const Table: React.FC<{ headings: string[]; empty: string; rows: React.ReactNode[][] }> = ({ headings, empty, rows }) => (
  <div className={`${panel} overflow-x-auto`}>
    <table className="w-full text-left text-xs font-mono tabular-nums">
      <thead className={tableHead}>
        <tr>{headings.map((h) => <th key={h} className="py-2.5 px-3">{h}</th>)}</tr>
      </thead>
      <tbody className="divide-y divide-slate-800/60">
        {rows.length === 0 ? (
          <tr><td colSpan={headings.length} className="py-8 text-center text-slate-500 font-sans">{empty}</td></tr>
        ) : (
          rows.map((cells, i) => (
            <tr key={i} className="hover:bg-slate-800/30">
              {cells.map((c, j) => <td key={j} className="py-2 px-3 text-slate-300">{c}</td>)}
            </tr>
          ))
        )}
      </tbody>
    </table>
  </div>
);

const isCurrent = (r: BlacklistedIpRecord) => !r.expiresAt || r.expiresAt > Date.now();

export const MaliciousSourcesView: React.FC = () => {
  const report = usePolled<{ events: PredictionResult[] }>('/api/reports/data');
  const blocks = usePolled<{ records: BlacklistedIpRecord[] }>('/api/ips/blacklist');
  const ids = usePolled<{ events: any[] }>('/api/security/ids/events?limit=50');
  const blocked = new Set((blocks.data?.records || []).filter(isCurrent).map((r) => r.ip));

  const sources = new Map<string, { count: number; last: number; peak: number; types: Set<string>; modes: Set<string> }>();
  for (const e of report.data?.events || []) {
    if (e.prediction !== 1 || !e.srcIp) continue;
    const s = sources.get(e.srcIp) || { count: 0, last: 0, peak: 0, types: new Set<string>(), modes: new Set<string>() };
    s.count++;
    s.last = Math.max(s.last, e.timestamp);
    s.peak = Math.max(s.peak, e.confidence);
    s.types.add(String(e.attackType || 'UNKNOWN'));
    s.modes.add(e.operatingMode || 'MONITOR');
    sources.set(e.srcIp, s);
  }

  return (
    <div className="space-y-6">
      <PageTitle
        icon={<Ban className="w-5 h-5 text-rose-400" />}
        title="Detected Malicious IP Addresses"
        description="Sources classified as attacks in recent stored detections, plus intrusion-detection events. Read only."
      />
      {report.error && <div className={errorBox}>{report.error}</div>}
      <Table
        headings={['Source IP', 'Detections', 'Peak confidence', 'Attack types', 'Mode', 'Last seen', 'Blocked now']}
        empty="No malicious sources detected yet."
        rows={[...sources.entries()]
          .sort((a, b) => b[1].count - a[1].count)
          .map(([ip, s]) => [
            <span className="text-cyan-300">{ip}</span>,
            s.count,
            `${(s.peak * 100).toFixed(1)}%`,
            [...s.types].join(', '),
            [...s.modes].join(', '),
            formatTime(s.last),
            blocked.has(ip) ? <span className="text-rose-300">Yes</span> : 'No',
          ])}
      />
      <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Intrusion detection events</h2>
      <Table
        headings={['Time', 'Source IP', 'Category', 'Severity', 'Detail']}
        empty="No intrusion events recorded."
        rows={(ids.data?.events || []).map((e) => [formatTime(e.timestamp), e.srcIp, e.category, e.severity, e.title])}
      />
    </div>
  );
};

export const BlockedIpsView: React.FC = () => {
  const { data, error } = usePolled<{ records: BlacklistedIpRecord[] }>('/api/ips/blacklist');
  const active = (data?.records || []).filter(isCurrent);
  return (
    <div className="space-y-6">
      <PageTitle
        icon={<ShieldAlert className="w-5 h-5 text-amber-400" />}
        title="Currently Blocked IP Addresses"
        description="Unexpired entries in the block list. Simulated entries are not enforced by the operating system. Only administrators can block or release."
      />
      {error && <div className={errorBox}>{error}</div>}
      <Table
        headings={['IP', 'Enforcement', 'Reason', 'Threat score', 'Added', 'Expires']}
        empty="No addresses are blocked right now."
        rows={active.map((r) => [
          <span className="text-cyan-300">{r.ip}</span>,
          r.status === 'SIMULATED_BLOCK'
            ? <span className="text-amber-300">Simulated only</span>
            : <span className="text-rose-300">{r.status.replace(/_/g, ' ')}</span>,
          r.reason,
          r.threatScore,
          formatTime(r.addedAt),
          r.expiresAt ? formatTime(r.expiresAt) : 'No expiry',
        ])}
      />
    </div>
  );
};

export const AttackHistoryView: React.FC = () => {
  const { data, error } = usePolled<{ events: PredictionResult[]; attackSummary: Record<string, number> }>('/api/reports/data', 6000);
  return (
    <div className="space-y-6">
      <PageTitle
        icon={<History className="w-5 h-5 text-cyan-400" />}
        title="Attack History"
        description="Attack classifications from recent stored detections."
      />
      {error && <div className={errorBox}>{error}</div>}
      <div className="flex flex-wrap gap-2">
        {Object.entries(data?.attackSummary || {}).map(([type, count]) => (
          <span key={type} className="px-3 py-1.5 rounded bg-slate-900 border border-slate-800 text-xs font-mono text-slate-300">
            {type}: <span className="text-rose-300 font-bold">{count}</span>
          </span>
        ))}
      </div>
      <DetectionTable detections={(data?.events || []).filter((e) => e.prediction === 1)} showFilters={true} />
    </div>
  );
};
