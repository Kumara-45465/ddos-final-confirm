import React, { useEffect, useState } from 'react';
import { Shield, RefreshCw, Filter, CheckCircle2 } from 'lucide-react';
import { IdsEvent } from '../ml/types.ts';

interface IdsViewProps {
  onRequireAdmin?: () => void;
}

const CATEGORIES = [
  'ALL',
  'DDOS_DOS',
  'PORT_SCAN',
  'BRUTE_FORCE',
  'IP_SPOOFING',
  'MALICIOUS_IP_COMM',
  'BOTNET_BEACON',
  'MALWARE_C2',
  'PHISHING_URL',
  'WAF_INTRUSION',
];

export const IdsView: React.FC<IdsViewProps> = ({ onRequireAdmin }) => {
  const [events, setEvents] = useState<IdsEvent[]>([]);
  const [category, setCategory] = useState('ALL');
  const [notice, setNotice] = useState('');
  const [noteInput, setNoteInput] = useState<Record<string, string>>({});
  const [banner, setBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadIds = async () => {
    try {
      const res = await fetch(`/api/security/ids/events?category=${encodeURIComponent(category)}`);
      if (res.ok) {
        const d = await res.json();
        setEvents(d.events || []);
        setNotice(d.separationNotice || '');
      }
    } catch {}
  };

  useEffect(() => {
    loadIds();
  }, [category]);

  const handleUpdateInvestigation = async (ev: IdsEvent, status: IdsEvent['investigationStatus']) => {
    setBanner(null);
    try {
      const res = await fetch('/api/security/ids/investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          eventId: ev.id,
          eventCategory: ev.category,
          status,
          notes: noteInput[ev.id] || `Updated status to ${status}`,
          actionTaken: ev.recommendedAction,
        }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setBanner({ type: 'error', text: data.error || 'Administrator login required to log investigation notes.' });
        return;
      }
      setBanner({ type: 'success', text: `Investigation recorded for ${ev.id} (${status}).` });
      await loadIds();
    } catch {}
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <Shield className="w-5 h-5 text-cyan-400" />
            <span>Unified Intrusion Detection System (IDS)</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            {notice || 'Correlates DDoS, Port Scans, Brute-Force, Spoofing, Botnet, and Malware C2 detections independently from Firewall Prevention.'}
          </p>
        </div>

        <button
          onClick={loadIds}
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

      <div className="flex flex-wrap items-center gap-1.5 bg-slate-900/60 p-3 rounded-lg border border-slate-800">
        <span className="text-xs text-slate-400 flex items-center gap-1 mr-1">
          <Filter className="w-3.5 h-3.5" /> Category:
        </span>
        {CATEGORIES.map((cat) => (
          <button
            key={cat}
            onClick={() => setCategory(cat)}
            className={`px-2.5 py-1 text-xs rounded font-mono whitespace-nowrap ${
              category === cat ? 'bg-cyan-500 text-slate-950 font-bold' : 'bg-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-2.5">Time / Category</th>
                <th className="px-4 py-2.5">Source / Target</th>
                <th className="px-4 py-2.5">Detection &amp; Evidence</th>
                <th className="px-4 py-2.5">Prevention State</th>
                <th className="px-4 py-2.5">Investigation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500 font-sans">
                    No IDS events recorded for this category yet.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5">
                      <div className="text-slate-400 tabular-nums">{new Date(ev.timestamp).toLocaleTimeString()}</div>
                      <div className="text-cyan-300 font-bold">{ev.category}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="text-slate-200">{ev.srcIp}</div>
                      {ev.dstIp && <div className="text-[11px] text-slate-500">→ {ev.dstIp}</div>}
                    </td>
                    <td className="px-4 py-2.5 font-sans">
                      <div className="text-slate-200 font-semibold">{ev.title}</div>
                      <div className="text-slate-400 text-[11px]">{ev.evidence[0]}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="text-amber-300">{ev.recommendedAction}</div>
                      <div className="text-[11px] text-slate-500">
                        {ev.preventionApplied ? 'Blocked' : 'Detection Only'}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 space-y-1.5">
                      <div className="flex items-center gap-1.5">
                        <span className="text-emerald-300">{ev.investigationStatus}</span>
                        {ev.investigationStatus !== 'RESOLVED' && (
                          <button
                            onClick={() => handleUpdateInvestigation(ev, 'RESOLVED')}
                            className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-emerald-300 rounded text-[11px] inline-flex items-center gap-1"
                          >
                            <CheckCircle2 className="w-3 h-3" /> Resolve
                          </button>
                        )}
                      </div>
                      <input
                        type="text"
                        placeholder="Add note..."
                        value={noteInput[ev.id] || ''}
                        onChange={(e) => setNoteInput({ ...noteInput, [ev.id]: e.target.value })}
                        className="w-full px-2 py-1 bg-slate-950 border border-slate-800 rounded text-[11px] font-sans text-slate-300"
                      />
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
