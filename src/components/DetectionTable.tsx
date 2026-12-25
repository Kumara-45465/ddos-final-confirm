import React, { useState } from 'react';
import { Download, Search, ShieldAlert, X, HelpCircle } from 'lucide-react';
import { PredictionResult } from '../ml/types.ts';

interface DetectionTableProps {
  detections: PredictionResult[];
  maxRows?: number;
  showFilters?: boolean;
  onIpKilled?: () => void;
}

export const DetectionTable: React.FC<DetectionTableProps> = ({
  detections,
  maxRows = 50,
  showFilters = true,
}) => {
  const [filterType, setFilterType] = useState<'all' | 'ddos' | 'normal' | 'monitor' | 'simulation'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedDetection, setSelectedDetection] = useState<PredictionResult | null>(null);

  const filtered = detections
    .filter((d) => {
      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        const matchId = (d.trafficId || '').toLowerCase().includes(q);
        const matchIp = (d.srcIp || '').toLowerCase().includes(q);
        const matchDst = (d.dstIp || '').toLowerCase().includes(q);
        const matchType = String(d.attackType || '').toLowerCase().includes(q);
        if (!matchId && !matchIp && !matchDst && !matchType) return false;
      }
      if (filterType === 'ddos') return d.prediction === 1;
      if (filterType === 'normal') return d.prediction === 0;
      if (filterType === 'monitor') return d.operatingMode === 'MONITOR';
      if (filterType === 'simulation') return d.operatingMode === 'SIMULATION';
      return true;
    })
    .slice(0, maxRows);

  const exportCSV = () => {
    if (detections.length === 0) return;
    const headers = [
      'Timestamp',
      'Mode',
      'Source IP',
      'Destination IP',
      'Src Port',
      'Dst Port',
      'Protocol',
      'Packet Count',
      'Byte Count',
      'Packet Rate (pps)',
      'Flow Duration (us)',
      'Attack Type',
      'Severity',
      'Confidence',
      'Status',
      'Recommended Action',
    ];
    const rows = detections.map((d) => [
      new Date(d.timestamp).toISOString(),
      d.operatingMode || 'MONITOR',
      d.srcIp || 'Unavailable',
      d.dstIp || 'Unavailable',
      d.srcPort ?? '',
      d.dstPort ?? '',
      d.protocolName || 'TCP',
      d.packetCount ?? 0,
      d.byteCount ?? 0,
      d.packetRate ?? 0,
      d.flowDuration ?? 0,
      d.attackType || (d.prediction === 1 ? 'UNKNOWN_ATTACK' : 'BENIGN'),
      d.severityLevel || 'Normal',
      `${(d.confidence * 100).toFixed(1)}%`,
      d.prediction === 1 ? 'ATTACK' : 'BENIGN',
      d.recommendedResponse || d.firewallAction || 'MONITOR',
    ]);

    const csvContent = 'data:text/csv;charset=utf-8,' + [headers.join(','), ...rows.map((e) => e.join(','))].join('\n');
    const link = document.createElement('a');
    link.setAttribute('href', encodeURI(csvContent));
    link.setAttribute('download', `ddos_detections_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden flex flex-col">
      {showFilters && (
        <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold uppercase text-slate-400 tracking-wider">
              Detection Telemetry Log
            </span>
            <span className="text-xs font-mono text-slate-500 tabular-nums">
              ({detections.length} events)
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search IP, Attack Type..."
                className="pl-8 pr-3 py-1 bg-slate-950 border border-slate-700 rounded-md text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono w-52"
              />
            </div>

            <div className="flex items-center p-0.5 bg-slate-950 border border-slate-800 rounded-md text-xs">
              {(['all', 'ddos', 'normal', 'monitor', 'simulation'] as const).map((mode) => (
                <button
                  key={mode}
                  onClick={() => setFilterType(mode)}
                  className={`px-2.5 py-1 rounded capitalize font-medium transition-colors ${
                    filterType === mode
                      ? 'bg-cyan-500/20 text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {mode}
                </button>
              ))}
            </div>

            <button
              onClick={exportCSV}
              className="flex items-center gap-1.5 px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-xs border border-slate-700"
            >
              <Download className="w-3 h-3" />
              CSV
            </button>
          </div>
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="bg-slate-950/70 border-b border-slate-800 text-slate-400 font-medium font-mono text-[11px] uppercase">
              <th className="py-2.5 px-3">Timestamp</th>
              <th className="py-2.5 px-3">Source IP : Port</th>
              <th className="py-2.5 px-3">Dest IP : Port</th>
              <th className="py-2.5 px-3">Proto</th>
              <th className="py-2.5 px-3 text-right">Pkts / Bytes</th>
              <th className="py-2.5 px-3 text-right">Rate / Dur</th>
              <th className="py-2.5 px-3">Attack Type</th>
              <th className="py-2.5 px-3 text-center">Severity</th>
              <th className="py-2.5 px-3 text-right">Conf.</th>
              <th className="py-2.5 px-3 text-center">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 font-mono tabular-nums">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={10} className="py-8 text-center text-slate-500 font-sans">
                  No detection events recorded in this view.
                </td>
              </tr>
            ) : (
              filtered.map((d, idx) => {
                const isPredDDoS = d.prediction === 1;
                return (
                  <tr
                    key={`${d.trafficId}-${idx}`}
                    onClick={() => setSelectedDetection(d)}
                    className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <td className="py-2 px-3 text-slate-400 text-[11px] whitespace-nowrap">
                      <div>{new Date(d.timestamp).toLocaleTimeString()}</div>
                      <div className="text-[10px] text-slate-500">{d.operatingMode || 'MONITOR'}</div>
                    </td>
                    <td className="py-2 px-3 text-cyan-300 whitespace-nowrap">
                      {d.srcIp || 'Unavailable'}
                      {d.srcPort !== undefined && d.srcPort > 0 ? `:${d.srcPort}` : ''}
                      {d.endpointsSimulated && (
                        <span title="Dataset has no IP columns; simulated RFC5737/RFC6598 address" className="ml-1 text-[9px] text-purple-400 border border-purple-500/40 rounded px-1">SIM</span>
                      )}
                    </td>
                    <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                      {d.dstIp || 'Unavailable'}
                      {d.dstPort !== undefined && d.dstPort > 0 ? `:${d.dstPort}` : ''}
                    </td>
                    <td className="py-2 px-3 text-slate-300 whitespace-nowrap">{d.protocolName || 'TCP'}</td>
                    <td className="py-2 px-3 text-right text-slate-300 whitespace-nowrap">
                      {(d.packetCount ?? 0).toLocaleString()} / {(d.byteCount ?? 0).toLocaleString()}B
                    </td>
                    <td className="py-2 px-3 text-right text-slate-300 whitespace-nowrap">
                      {(d.packetRate ?? 0).toLocaleString()}pps · {Math.round((d.flowDuration ?? 0) / 1000)}ms
                    </td>
                    <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                      {d.attackType || (isPredDDoS ? 'UNKNOWN_ATTACK' : 'BENIGN')}
                    </td>
                    <td className="py-2 px-3 text-center whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          d.severityLevel === 'High' || d.severityLevel === 'Critical'
                            ? 'bg-rose-500/15 text-rose-400 border-rose-500/40'
                            : d.severityLevel === 'Moderate'
                            ? 'bg-amber-500/15 text-amber-400 border-amber-500/40'
                            : d.severityLevel === 'Low'
                            ? 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40'
                            : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}
                      >
                        {d.severityLevel || 'Normal'}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-right font-bold text-slate-200 whitespace-nowrap">
                      {(d.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="py-2 px-3 text-center whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          isPredDDoS
                            ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                            : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                        }`}
                      >
                        {isPredDDoS ? d.mitigationStatus || 'ATTACK' : 'BENIGN'}
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {selectedDetection && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-lg w-full p-5 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-cyan-400" />
                <h3 className="text-sm font-bold text-white uppercase tracking-wider">Flow Attribution & Telemetry</h3>
              </div>
              <button onClick={() => setSelectedDetection(null)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs font-mono bg-slate-950 p-3 rounded-lg border border-slate-800">
              <div><span className="text-slate-500 block text-[10px]">Source</span>{selectedDetection.srcIp}:{selectedDetection.srcPort ?? '-'}</div>
              <div><span className="text-slate-500 block text-[10px]">Destination</span>{selectedDetection.dstIp}:{selectedDetection.dstPort ?? '-'}</div>
              <div><span className="text-slate-500 block text-[10px]">Dataset / Mode</span>{selectedDetection.datasetSource} ({selectedDetection.operatingMode})</div>
              <div><span className="text-slate-500 block text-[10px]">Model / Version</span>{selectedDetection.modelType} {selectedDetection.modelVersion}</div>
              <div><span className="text-slate-500 block text-[10px]">Packets / Bytes</span>{selectedDetection.packetCount} pkts / {selectedDetection.byteCount} B</div>
              <div><span className="text-slate-500 block text-[10px]">Recommended Action</span>{selectedDetection.recommendedResponse || 'MONITOR'}</div>
            </div>
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1.5">
              <div className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
                <HelpCircle className="w-3.5 h-3.5 text-cyan-400" />
                Decision Evidence
              </div>
              <ul className="text-xs text-slate-300 space-y-1">
                {(selectedDetection.reasons || []).map((r, i) => (
                  <li key={i}>• {r}</li>
                ))}
              </ul>
            </div>
            <div className="flex justify-end">
              <button onClick={() => setSelectedDetection(null)} className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs rounded-lg">
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
