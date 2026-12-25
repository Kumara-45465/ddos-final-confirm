import React, { useCallback, useEffect, useState } from 'react';
import { ClipboardCheck, MessageSquarePlus } from 'lucide-react';
import { api } from '../api.ts';
import { PageTitle } from '../components/PageTitle.tsx';
import { errorBox, formatTime, input, panel, primaryButton, quietButton, roleLabel } from '../components/ui.ts';
import { Incident, IncidentStatus, IncidentUpdate } from '../ml/types.ts';

const STATUSES: IncidentStatus[] = ['NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED'];
const STATUS_STYLE: Record<IncidentStatus, string> = {
  NEW: 'text-rose-300 border-rose-500/40 bg-rose-950/50',
  ACKNOWLEDGED: 'text-cyan-300 border-cyan-500/40 bg-cyan-950/50',
  INVESTIGATING: 'text-amber-300 border-amber-500/40 bg-amber-950/50',
  RESOLVED: 'text-emerald-300 border-emerald-500/40 bg-emerald-950/50',
};
const label = (s: string) => s.charAt(0) + s.slice(1).toLowerCase();
const badge = (s: IncidentStatus) => (
  <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${STATUS_STYLE[s]}`}>{label(s)}</span>
);

export const IncidentsView: React.FC<{ selectedId?: string | null }> = ({ selectedId = null }) => {
  const [filter, setFilter] = useState<IncidentStatus | 'ALL'>('ALL');
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [openId, setOpenId] = useState<string | null>(selectedId);
  const [detail, setDetail] = useState<{ incident: Incident; updates: IncidentUpdate[] } | null>(null);
  const [note, setNote] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const query = filter === 'ALL' ? '' : `&status=${filter}`;
      setIncidents((await api(`/api/incidents?limit=150${query}`)).incidents);
      if (openId) setDetail(await api(`/api/incidents/${encodeURIComponent(openId)}/history`));
    } catch (err: any) {
      setError(err.message);
    }
  }, [filter, openId]);

  useEffect(() => {
    load();
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, [load]);

  useEffect(() => {
    if (selectedId) setOpenId(selectedId);
  }, [selectedId]);

  const act = async (action: 'status' | 'notes', body: object) => {
    if (!openId) return;
    setBusy(true);
    setError('');
    try {
      await api(`/api/incidents/${encodeURIComponent(openId)}/${action}`, body);
      setNote('');
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const open = detail && detail.incident.id === openId ? detail : null;

  return (
    <div className="space-y-6">
      <PageTitle
        icon={<ClipboardCheck className="w-5 h-5 text-cyan-400" />}
        title="Incident Management"
        description="Every security alert is an incident. Each change is recorded with the person, time and action. Nothing here changes firewall rules."
      >
        <div className="flex flex-wrap gap-1.5">
          {(['ALL', ...STATUSES] as const).map((s) => (
            <button
              key={s}
              onClick={() => setFilter(s)}
              aria-pressed={filter === s}
              className={`px-2.5 py-1 text-xs rounded font-mono ${
                filter === s ? 'bg-cyan-500 text-slate-950 font-bold' : 'bg-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {label(s)}
            </button>
          ))}
        </div>
      </PageTitle>

      {error && <div className={errorBox} role="alert">{error}</div>}

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-6 items-start">
        <div className={`${panel} xl:col-span-2 max-h-[70vh] overflow-y-auto divide-y divide-slate-800`}>
          {incidents.length === 0 && <div className="p-8 text-center text-xs text-slate-500">No incidents match this filter.</div>}
          {incidents.map((i) => (
            <button
              key={i.id}
              onClick={() => { setOpenId(i.id); setNote(''); setError(''); }}
              className={`w-full text-left p-3 text-xs hover:bg-slate-800/50 ${openId === i.id ? 'bg-cyan-950/40' : ''}`}
            >
              <div className="flex items-center justify-between gap-2">
                {badge(i.status)}
                <span className="text-[10px] font-mono text-slate-500">{formatTime(i.timestamp)}</span>
              </div>
              <div className="mt-1.5 font-semibold text-slate-200">{i.title}</div>
              <div className="text-[11px] text-slate-500 font-mono mt-0.5">
                {i.severity} · {i.srcIp || 'source unavailable'}{i.updateCount ? ` · ${i.updateCount} update(s)` : ''}
              </div>
            </button>
          ))}
        </div>

        <div className={`${panel} xl:col-span-3 p-5 space-y-4`}>
          {!open ? (
            <div className="py-12 text-center text-xs text-slate-500">Select an incident to see its history.</div>
          ) : (
            <>
              <div>
                <div className="flex items-center gap-2">{badge(open.incident.status)}<h2 className="text-sm font-bold text-white">{open.incident.title}</h2></div>
                <p className="text-xs text-slate-400 mt-2">{open.incident.message}</p>
                <p className="text-[11px] font-mono text-slate-500 mt-1 break-all">
                  {open.incident.id} · {open.incident.severity} · {open.incident.attackType || 'unclassified'} · {open.incident.srcIp || 'source unavailable'}
                </p>
              </div>

              <label className="block">
                <span className="text-xs text-slate-400">Investigation note</span>
                <textarea
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  maxLength={2000}
                  rows={3}
                  placeholder="Findings, evidence, next steps..."
                  className={`${input} mt-1`}
                />
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <button className={primaryButton} disabled={busy || !note.trim()} onClick={() => act('notes', { note })}>
                  <MessageSquarePlus className="w-3.5 h-3.5 inline mr-1.5" />Add note
                </button>
                <span className="text-xs text-slate-500 ml-2">Set status:</span>
                {STATUSES.map((s) => (
                  <button
                    key={s}
                    className={quietButton}
                    disabled={busy || open.incident.status === s}
                    onClick={() => act('status', { status: s, note })}
                  >
                    {label(s)}
                  </button>
                ))}
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">History</h3>
                {open.updates.length === 0 && <div className="text-xs text-slate-500">No actions recorded yet.</div>}
                <ol className="space-y-2">
                  {open.updates.map((u) => (
                    <li key={u.id} className="p-3 rounded bg-slate-950 border border-slate-800 text-xs">
                      <div className="flex flex-wrap justify-between gap-2 font-mono">
                        <span className="text-slate-200">
                          {u.username} <span className="text-slate-500">({u.employeeId} · {roleLabel(u.actorRole)})</span>
                        </span>
                        <span className="text-slate-500">{formatTime(u.timestamp)}</span>
                      </div>
                      <div className="text-cyan-300 mt-1">
                        {u.action === 'NOTE' ? 'Added a note' : `${label(u.fromStatus)} → ${label(u.toStatus)}`}
                      </div>
                      {u.note && <div className="text-slate-300 mt-1 whitespace-pre-wrap break-words">{u.note}</div>}
                    </li>
                  ))}
                </ol>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
