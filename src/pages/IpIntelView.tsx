import React, { useEffect, useState } from 'react';
import { Radar, Search, ShieldCheck, ShieldAlert, Plus, Trash2, Info } from 'lucide-react';
import { IpReputationRecord } from '../ml/types.ts';

interface IpIntelViewProps {
  onRequireAdmin?: () => void;
}

export const IpIntelView: React.FC<IpIntelViewProps> = ({ onRequireAdmin }) => {
  const [queryIp, setQueryIp] = useState('8.8.8.8');
  const [lookupResult, setLookupResult] = useState<IpReputationRecord | null>(null);
  const [isLookingUp, setIsLookingUp] = useState(false);

  const [lists, setLists] = useState<{ ip: string; listType: string; reason: string; addedBy: string; createdAt: number }[]>([]);
  const [protectedIps, setProtectedIps] = useState<string[]>([]);
  const [abuseConfigured, setAbuseConfigured] = useState(false);

  const [newListIp, setNewListIp] = useState('');
  const [newListType, setNewListType] = useState<'WHITELIST' | 'TRUSTED' | 'BLACKLIST'>('TRUSTED');
  const [newListReason, setNewListReason] = useState('');
  const [statusMsg, setStatusMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadLists = async () => {
    try {
      const res = await fetch('/api/intel/lists');
      if (res.ok) {
        const d = await res.json();
        setLists(d.lists || []);
        setProtectedIps(d.protectedSystemIps || []);
        setAbuseConfigured(Boolean(d.abuseIpDbConfigured));
      }
    } catch {}
  };

  useEffect(() => {
    loadLists();
  }, []);

  const handleLookup = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!queryIp.trim()) return;
    setIsLookingUp(true);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/intel/lookup/${encodeURIComponent(queryIp.trim())}`);
      const data = await res.json();
      if (!res.ok) {
        setStatusMsg({ type: 'error', text: data.error || 'IP reputation lookup failed.' });
        return;
      }
      setLookupResult(data);
    } catch (err: any) {
      setStatusMsg({ type: 'error', text: err?.message || 'Network lookup failed.' });
    } finally {
      setIsLookingUp(false);
    }
  };

  const handleAddList = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newListIp.trim()) return;
    setStatusMsg(null);
    try {
      const res = await fetch('/api/intel/lists', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          ip: newListIp.trim(),
          listType: newListType,
          reason: newListReason.trim() || `Added to ${newListType}`,
        }),
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setStatusMsg({ type: 'error', text: data.error || 'Administrator login required.' });
        return;
      }
      if (!res.ok) {
        setStatusMsg({ type: 'error', text: data.error || 'Failed to update IP list.' });
        return;
      }
      setLists(data.lists || []);
      setNewListIp('');
      setNewListReason('');
      setStatusMsg({ type: 'success', text: `Updated ${newListType} entry.` });
    } catch (err: any) {
      setStatusMsg({ type: 'error', text: err?.message || 'Error updating IP list.' });
    }
  };

  const handleRemoveList = async (ip: string) => {
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/intel/lists/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
        credentials: 'include',
      });
      const data = await res.json();
      if (res.status === 401) {
        if (onRequireAdmin) onRequireAdmin();
        setStatusMsg({ type: 'error', text: data.error || 'Administrator login required.' });
        return;
      }
      if (res.ok) {
        setLists(data.lists || []);
        setStatusMsg({ type: 'success', text: `Removed ${ip} from custom lists.` });
      }
    } catch {}
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <Radar className="w-5 h-5 text-cyan-400" />
            <span>IP Intelligence, Reputation &amp; Access Lists</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Inspect GeoIP metadata, AbuseIPDB reputation (when configured on server), historical attack frequency, and manage Whitelist / Trusted / Blacklist policies.
          </p>
        </div>

        <span
          className={`px-3 py-1 rounded text-xs font-mono border ${
            abuseConfigured
              ? 'bg-emerald-950/60 text-emerald-300 border-emerald-500/40'
              : 'bg-slate-950 text-slate-400 border-slate-700'
          }`}
        >
          AbuseIPDB Key: {abuseConfigured ? 'CONFIGURED (SERVER ENV)' : 'NOT CONFIGURED (LOCAL GEO/HISTORY ACTIVE)'}
        </span>
      </div>

      {statusMsg && (
        <div
          className={`p-3 rounded-lg border text-xs ${
            statusMsg.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
              : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
          }`}
        >
          {statusMsg.text}
        </div>
      )}

      {/* Lookup Form & Result */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            IP Threat &amp; Geolocation Lookup
          </h2>
          <form onSubmit={handleLookup} className="flex gap-2">
            <input
              type="text"
              value={queryIp}
              onChange={(e) => setQueryIp(e.target.value)}
              placeholder="Enter IPv4 or IPv6 address..."
              className="flex-1 px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs font-mono text-cyan-300 focus:outline-none focus:border-cyan-500"
            />
            <button
              type="submit"
              disabled={isLookingUp}
              className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs rounded-lg flex items-center gap-1.5"
            >
              <Search className="w-3.5 h-3.5" />
              {isLookingUp ? 'Checking...' : 'Check IP'}
            </button>
          </form>

          {!lookupResult ? (
            <div className="py-10 text-center text-xs text-slate-500">
              Enter an IP address and click &quot;Check IP&quot; to inspect GeoIP, ISP/ASN, AbuseIPDB score, and local attack history.
            </div>
          ) : (
            <div className="space-y-3 text-xs font-mono">
              <div className="grid grid-cols-2 gap-2.5">
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <span className="text-[10px] text-slate-500 block">Reputation Risk</span>
                  <span
                    className={`text-base font-bold ${
                      lookupResult.reputationScore >= 70
                        ? 'text-rose-400'
                        : lookupResult.reputationScore >= 30
                        ? 'text-amber-300'
                        : 'text-emerald-400'
                    }`}
                  >
                    {lookupResult.reputationScore} / 100
                  </span>
                </div>
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <span className="text-[10px] text-slate-500 block">List Status</span>
                  <span className="text-base font-bold text-cyan-300">{lookupResult.listStatus}</span>
                </div>
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <span className="text-[10px] text-slate-500 block">Location (Approximate)</span>
                  <span className="text-slate-200">
                    {lookupResult.geo.status === 'RESOLVED'
                      ? `${lookupResult.geo.city}, ${lookupResult.geo.country}`
                      : lookupResult.geo.status === 'PRIVATE_OR_RESERVED'
                      ? 'Private / Reserved IP'
                      : 'Location unavailable'}
                  </span>
                </div>
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <span className="text-[10px] text-slate-500 block">ISP / ASN</span>
                  <span className="text-slate-200">{lookupResult.geo.isp} ({lookupResult.geo.asn})</span>
                </div>
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <span className="text-[10px] text-slate-500 block">Historical Attacks</span>
                  <span className="text-rose-300 font-bold">{lookupResult.historicalAttackCount}</span>
                </div>
                <div className="p-2.5 bg-slate-950 rounded border border-slate-800">
                  <span className="text-[10px] text-slate-500 block">AbuseIPDB</span>
                  <span className="text-slate-200">
                    {lookupResult.abuseConfidenceScore !== null
                      ? `${lookupResult.abuseConfidenceScore}% (${lookupResult.abuseTotalReports} reports)`
                      : 'Unavailable / Offline'}
                  </span>
                </div>
              </div>

              <div className="p-2.5 bg-slate-950 rounded border border-slate-800 font-sans text-[11px] text-slate-400 flex items-start gap-1.5">
                <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                <span>{lookupResult.notes || lookupResult.geo.disclaimer}</span>
              </div>
            </div>
          )}
        </div>

        {/* Add to Whitelist / Trusted / Blacklist + Protected System IPs */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Manage Whitelist, Trusted &amp; Blacklist Entries
          </h2>
          <form onSubmit={handleAddList} className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
            <input
              type="text"
              value={newListIp}
              onChange={(e) => setNewListIp(e.target.value)}
              placeholder="IP address"
              className="px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono"
            />
            <select
              value={newListType}
              onChange={(e) => setNewListType(e.target.value as any)}
              className="px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono"
            >
              <option value="TRUSTED">TRUSTED</option>
              <option value="WHITELIST">WHITELIST</option>
              <option value="BLACKLIST">BLACKLIST</option>
            </select>
            <button
              type="submit"
              className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-cyan-500/30 rounded font-semibold flex items-center justify-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" /> Add Entry
            </button>
            <input
              type="text"
              value={newListReason}
              onChange={(e) => setNewListReason(e.target.value)}
              placeholder="Justification / notes (optional)"
              className="sm:col-span-3 px-3 py-2 bg-slate-950 border border-slate-700 rounded text-slate-200"
            />
          </form>

          <div className="pt-2 border-t border-slate-800">
            <div className="text-[11px] font-semibold uppercase text-slate-400 mb-2 flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              Protected System / Gateway IPs (Auto-Block Shielded)
            </div>
            <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
              {protectedIps.map((pip) => (
                <span key={pip} className="px-2 py-0.5 bg-emerald-950/60 border border-emerald-500/30 text-emerald-300 rounded">
                  {pip}
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Custom IP Lists Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Configured IP Policy Lists ({lists.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 text-[11px] uppercase">
                <th className="py-2.5 px-4">IP Address</th>
                <th className="py-2.5 px-4">Policy List</th>
                <th className="py-2.5 px-4">Reason</th>
                <th className="py-2.5 px-4">Added By</th>
                <th className="py-2.5 px-4">Timestamp</th>
                <th className="py-2.5 px-4 text-right">Remove</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {lists.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-500 font-sans">
                    No custom whitelist, trusted, or blacklist entries configured.
                  </td>
                </tr>
              ) : (
                lists.map((item) => (
                  <tr key={item.ip} className="hover:bg-slate-800/40">
                    <td className="py-2.5 px-4 text-cyan-300 font-semibold">{item.ip}</td>
                    <td className="py-2.5 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          item.listType === 'BLACKLIST'
                            ? 'bg-rose-950 text-rose-300 border-rose-500/40'
                            : 'bg-emerald-950 text-emerald-300 border-emerald-500/40'
                        }`}
                      >
                        {item.listType}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 font-sans text-slate-300">{item.reason}</td>
                    <td className="py-2.5 px-4 text-slate-400">{item.addedBy}</td>
                    <td className="py-2.5 px-4 text-slate-400">{new Date(item.createdAt).toLocaleString()}</td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        onClick={() => handleRemoveList(item.ip)}
                        className="p-1 text-slate-400 hover:text-rose-400"
                        title="Remove entry"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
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
