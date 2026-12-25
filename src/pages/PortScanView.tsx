import React, { useEffect, useState } from 'react';
import { ScanSearch, ShieldAlert, Ban } from 'lucide-react';
import { PortScanEvent } from '../ml/types.ts';

interface PortScanViewProps {
  onRequireAdmin?: () => void;
}

export const PortScanView: React.FC<PortScanViewProps> = ({ onRequireAdmin }) => {
  const [srcIp, setSrcIp] = useState('198.51.100.88');
  const [dstIp, setDstIp] = useState('10.0.0.10');
  const [portsCsv, setPortsCsv] = useState('21, 22, 23, 25, 80, 443, 445, 3306, 3389, 8080');
  const [tcpFlag, setTcpFlag] = useState('SYN');
  const [events, setEvents] = useState<PortScanEvent[]>([]);
  const [banner, setBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadEvents = async () => {
    try {
      const res = await fetch('/api/security/port-scan/events');
      if (res.ok) {
        const d = await res.json();
        setEvents(d.events || []);
      }
    } catch {}
  };

  useEffect(() => {
    loadEvents();
  }, []);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    const ports = portsCsv
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
    if (ports.length === 0) {
      setBanner({ type: 'error', text: 'Provide valid comma-separated TCP/UDP port numbers.' });
      return;
    }

    const connections = ports.map((p, idx) => ({
      srcIp: srcIp.trim(),
      dstIp: dstIp.trim(),
      dstPort: p,
      flags: tcpFlag,
      timestamp: Date.now() + idx * 50,
    }));

    try {
      const res = await fetch('/api/security/port-scan/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ connections }),
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner({ type: 'error', text: data.error || 'Port scan analysis failed.' });
        return;
      }
      setBanner({
        type: 'success',
        text:
          data.detectedCount > 0
            ? `Detected ${data.detectedCount} port scan pattern(s) and dispatched IDS alert.`
            : 'Connection batch recorded; probe count below port-scan alert threshold.',
      });
      await loadEvents();
    } catch (err: any) {
      setBanner({ type: 'error', text: err?.message || 'Error running port scan analysis.' });
    }
  };

  const handleControlledBlock = async (targetIp: string) => {
    setBanner(null);
    try {
      const res = await fetch('/api/firewall/simulate-block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          ip: targetIp,
          durationMinutes: 15,
          reason: 'Controlled temporary block triggered from Port Scanning Detection',
          confidence: 0.9,
        }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator login required.' });
        return;
      }
      setBanner({
        type: data.error ? 'error' : 'success',
        text: data.error || `Rule created (${data.rule?.executionMode} · ${data.rule?.status}) for ${targetIp}.`,
      });
    } catch {}
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <h1 className="text-base font-bold text-white flex items-center gap-2">
          <ScanSearch className="w-5 h-5 text-cyan-400" />
          <span>Port Scanning &amp; Host Sweep Detection</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Tracks vertical port sweeps, horizontal multi-host reconnaissance, and SYN stealth probes in sliding 120s windows with controlled temporary blocking.
        </p>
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

      <form onSubmit={handleAnalyze} className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Analyze Connection Probe Sequence
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 font-mono">
          <div>
            <label className="text-slate-400 block mb-1">Source IP</label>
            <input
              type="text"
              value={srcIp}
              onChange={(e) => setSrcIp(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-cyan-300"
            />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">Destination Host</label>
            <input
              type="text"
              value={dstIp}
              onChange={(e) => setDstIp(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
            />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">TCP Flags</label>
            <select
              value={tcpFlag}
              onChange={(e) => setTcpFlag(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
            >
              <option value="SYN">SYN (Stealth / Half-Open)</option>
              <option value="ACK">ACK / Full Connect</option>
            </select>
          </div>
          <div>
            <label className="text-slate-400 block mb-1">Target Ports (comma-separated)</label>
            <input
              type="text"
              value={portsCsv}
              onChange={(e) => setPortsCsv(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
            />
          </div>
        </div>
        <button
          type="submit"
          className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold rounded-lg"
        >
          Inspect Connection Pattern
        </button>
      </form>

      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-amber-400" />
          <span>Detected Port Scan Events ({events.length})</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-2">Time</th>
                <th className="px-4 py-2">Source IP</th>
                <th className="px-4 py-2">Pattern</th>
                <th className="px-4 py-2">Ports / Hosts</th>
                <th className="px-4 py-2">Severity</th>
                <th className="px-4 py-2 text-right">Controlled Prevention</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 font-sans">
                    No port-scanning activity detected yet.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-slate-400 tabular-nums">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                    <td className="px-4 py-2 text-cyan-300 font-bold">{ev.srcIp}</td>
                    <td className="px-4 py-2 text-slate-200">{ev.scanType}</td>
                    <td className="px-4 py-2 text-slate-300 tabular-nums">
                      {ev.distinctPortsCount} ports / {ev.distinctHostsCount} host(s)
                      <div className="text-[10px] text-slate-500">[{ev.samplePorts.join(', ')}]</div>
                    </td>
                    <td className="px-4 py-2 text-amber-300 font-bold">{ev.severity}</td>
                    <td className="px-4 py-2 text-right">
                      <button
                        onClick={() => handleControlledBlock(ev.srcIp)}
                        className="px-2.5 py-1 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 rounded text-[11px] inline-flex items-center gap-1"
                      >
                        <Ban className="w-3 h-3" /> Temp Block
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
  );
};
