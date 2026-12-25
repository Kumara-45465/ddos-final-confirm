import React, { useState, useEffect } from 'react';
import {
  Fingerprint,
  ShieldAlert,
  Search,
  RefreshCw,
  AlertTriangle,
  Globe,
  Radio,
  Server,
  Layers,
  Terminal,
  Activity,
  CheckCircle,
} from 'lucide-react';
import { AttackFingerprint, BlacklistedIpRecord } from '../ml/types.ts';

export const IpForensicsView: React.FC = () => {
  const [fingerprints, setFingerprints] = useState<AttackFingerprint[]>([]);
  const [probeIp, setProbeIp] = useState<string>('185.220.101.52');
  const [probeResult, setProbeResult] = useState<any | null>(null);
  const [probing, setProbing] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);

  const fetchForensics = async () => {
    try {
      const res = await fetch('/api/forensics');
      if (res.ok) {
        const data = await res.json();
        setFingerprints(data.fingerprints || []);
      }
    } catch (e) {
      console.error('Error fetching forensics:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchForensics();
    const interval = setInterval(fetchForensics, 3000);
    return () => clearInterval(interval);
  }, []);

  const handleRunProbe = async (ipToProbe = probeIp) => {
    setProbing(true);
    try {
      const res = await fetch('/api/ips/unmask', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: ipToProbe }),
      });
      if (res.ok) {
        const data = await res.json();
        setProbeResult(data);
      }
    } catch (e) {
      console.error('Error running forensic probe:', e);
    } finally {
      setProbing(false);
    }
  };

  useEffect(() => {
    handleRunProbe('185.220.101.52');
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-5 rounded-xl border border-slate-800">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-indigo-500/10 border border-indigo-500/30 rounded-lg text-indigo-400">
              <Fingerprint className="w-6 h-6" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-slate-100 flex items-center gap-2">
                IP Forensics & Traffic Fingerprinting
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-indigo-950 text-indigo-400 border border-indigo-800">
                  BEHAVIORAL CLUSTERING
                </span>
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Correlate distributed attack flows into invariant traffic fingerprints across changing or spoofed source addresses
              </p>
            </div>
          </div>
        </div>

        <button
          onClick={fetchForensics}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-lg border border-slate-700 transition"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {/* Academic Integrity Notice */}
      <div className="p-4 bg-indigo-950/20 border border-indigo-800/40 rounded-xl text-xs text-indigo-300 flex items-start gap-3">
        <ShieldAlert className="w-5 h-5 text-indigo-400 shrink-0 mt-0.5" />
        <div className="leading-relaxed">
          <span className="font-semibold text-indigo-200">Ethical Defensive Design Principle: </span>
          The system identifies <span className="underline font-mono">Suspicious traffic sources</span> and{' '}
          <span className="underline font-mono">Source IPs appearing potentially spoofed/masked</span> by analyzing TTL inconsistencies, TCP flag distributions, and packet inter-arrival behavior. In accordance with rigorous cybersecurity standards, it does not fabricate claims of unmasking real individuals behind proxies or Tor relays, but instead generates verifiable <span className="font-mono text-cyan-300">Traffic Fingerprints</span> that allow defensive firewalls to block multi-source DDoS campaigns uniformly.
        </div>
      </div>

      {/* Section 1: Active Attack Fingerprints */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400" />
            Active Attack Fingerprints (Distributed Aggregation)
          </h3>
          <span className="text-xs text-slate-400 font-mono">
            {fingerprints.length} Distinct Fingerprints Correlated
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {fingerprints.length === 0 ? (
            <div className="col-span-full p-8 text-center bg-slate-900/30 rounded-xl border border-slate-800 text-slate-500 text-xs">
              No active attack fingerprints identified yet. Start simulation to observe live traffic clustering.
            </div>
          ) : (
            fingerprints.map((fp) => (
              <div
                key={fp.id}
                className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3 hover:border-slate-700 transition"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Fingerprint className="w-4 h-4 text-cyan-400" />
                    <span className="text-xs font-bold font-mono text-cyan-300">{fp.id}</span>
                  </div>
                  <span
                    className={`px-2 py-0.5 text-[10px] font-mono font-bold rounded ${
                      fp.status === 'ACTIVE'
                        ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40 animate-pulse'
                        : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
                    }`}
                  >
                    {fp.status}
                  </span>
                </div>

                <div className="space-y-1.5 text-xs">
                  <div className="flex justify-between text-slate-400">
                    <span>Attack Type:</span>
                    <span className="text-slate-200 font-medium">{fp.attackType}</span>
                  </div>
                  <div className="flex justify-between text-slate-400">
                    <span>Related Sources:</span>
                    <span className="text-cyan-400 font-mono font-bold">{fp.relatedSourcesCount} unique IPs</span>
                  </div>
                  <div className="flex justify-between text-slate-400">
                    <span>Total Packets:</span>
                    <span className="text-slate-200 font-mono font-bold">{fp.totalPackets.toLocaleString()}</span>
                  </div>
                  <div className="flex justify-between text-slate-400">
                    <span>Attack Confidence:</span>
                    <span className="text-amber-400 font-mono font-bold">{fp.attackConfidence.toFixed(1)}%</span>
                  </div>
                </div>

                <div className="p-2 bg-slate-950/60 rounded border border-slate-800 text-[11px] font-mono text-slate-400 truncate">
                  {fp.characteristics}
                </div>

                {fp.sampleIps && fp.sampleIps.length > 0 && (
                  <div className="text-[11px] text-slate-500">
                    <span className="font-semibold text-slate-400">Sample Sources: </span>
                    {fp.sampleIps.slice(0, 3).join(', ')}
                    {fp.sampleIps.length > 3 && ` +${fp.sampleIps.length - 3} more`}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      {/* Section 2: Interactive Source IP Inspector */}
      <div className="bg-slate-900/60 rounded-xl border border-slate-800 p-5 space-y-4">
        <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
          <Search className="w-4 h-4 text-cyan-400" />
          Interactive Source IP & Header Anomaly Inspector
        </h3>

        <div className="flex flex-col sm:flex-row gap-3">
          <div className="flex-1 relative">
            <input
              type="text"
              value={probeIp}
              onChange={(e) => setProbeIp(e.target.value)}
              placeholder="Enter IP to analyze (e.g. 185.220.101.52, 198.51.100.99)"
              className="w-full px-3.5 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-cyan-300 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                setProbeIp('185.220.101.52');
                handleRunProbe('185.220.101.52');
              }}
              className="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded border border-slate-700"
            >
              Tor Preset
            </button>
            <button
              onClick={() => {
                setProbeIp('198.51.100.99');
                handleRunProbe('198.51.100.99');
              }}
              className="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded border border-slate-700"
            >
              Spoofed TTL
            </button>
            <button
              onClick={() => {
                setProbeIp('104.28.19.42');
                handleRunProbe('104.28.19.42');
              }}
              className="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded border border-slate-700"
            >
              Proxy Pool
            </button>
            <button
              onClick={() => handleRunProbe(probeIp)}
              disabled={probing}
              className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs rounded-lg transition"
            >
              {probing ? 'Inspecting...' : 'Analyze Source IP'}
            </button>
          </div>
        </div>

        {probeResult && (
          <div className="p-4 bg-slate-950/80 rounded-xl border border-slate-800/80 space-y-3 font-mono text-xs">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="p-3 bg-slate-900/60 rounded border border-slate-800">
                <div className="text-slate-500 text-[10px]">INSPECTED SOURCE</div>
                <div className="text-cyan-400 font-bold text-sm mt-0.5">{probeResult.srcIp}</div>
                <div className="text-slate-400 text-[11px] mt-1">{probeResult.suspectOriginLabel}</div>
              </div>

              <div className="p-3 bg-slate-900/60 rounded border border-slate-800">
                <div className="text-slate-500 text-[10px]">MASKING CLASSIFICATION</div>
                <div className="text-amber-400 font-bold text-sm mt-0.5">{probeResult.maskingType}</div>
                <div className="text-slate-400 text-[11px] mt-1">Threat Score: {probeResult.threatScore}/100</div>
              </div>

              <div className="p-3 bg-slate-900/60 rounded border border-slate-800">
                <div className="text-slate-500 text-[10px]">ATTACK FINGERPRINT</div>
                <div className="text-indigo-400 font-bold text-sm mt-0.5">
                  {probeResult.fingerprint?.id || 'SYN-BURST-07'}
                </div>
                <div className="text-slate-400 text-[11px] mt-1">Invariant Pattern Clustered</div>
              </div>
            </div>

            <div className="p-3 bg-slate-900/40 rounded border border-slate-800/60 text-slate-300">
              <span className="text-slate-500 font-bold">Analysis Verdict: </span>
              {probeResult.anomalyReason}
            </div>

            {probeResult.explainabilityReasons && probeResult.explainabilityReasons.length > 0 && (
              <div className="p-3 bg-slate-900/40 rounded border border-slate-800/60">
                <div className="text-slate-400 font-bold mb-1.5">Detection Attribution Reasons:</div>
                <ul className="space-y-1 text-slate-300">
                  {probeResult.explainabilityReasons.map((r: string, idx: number) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="text-cyan-400">•</span>
                      <span>{r}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="p-3 bg-slate-900/40 rounded border border-slate-800/60 space-y-1.5">
              <div className="text-slate-400 font-bold">Generated Firewall Defenses:</div>
              <div className="text-emerald-400 text-[11px]">
                <span className="text-slate-500">iptables: </span>
                {probeResult.firewallIptablesRule}
              </div>
              <div className="text-cyan-400 text-[11px]">
                <span className="text-slate-500">nftables: </span>
                {probeResult.firewallNftablesRule}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
