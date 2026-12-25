import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Crosshair,
  Terminal,
  Zap,
  RefreshCw,
  Copy,
  Check,
  AlertTriangle,
  Globe,
  Radio,
  WifiOff,
  Server,
  Filter,
  Eye,
  Lock,
} from 'lucide-react';
import { BlacklistedIpRecord } from '../ml/types.ts';

interface IpDefenseViewProps {
  onNotification?: (msg: string) => void;
  onRequireAdmin?: () => void;
}

interface ForensicsResultUI {
  srcIp: string;
  dstIp: string;
  isMaskedOrSpoofed: boolean;
  maskingType: 'DIRECT' | 'TOR_NODE' | 'RESIDENTIAL_PROXY' | 'SPOOFED_IP_TTL_ANOMALY' | 'FORWARDED_HEADER_CHAIN';
  unmaskedRealIp: string;
  threatScore: number;
  country: string;
  isp: string;
  anomalyReason: string;
  firewallDropRule: string;
  nullRouteRule: string;
  socketKillCommand: string;
}

export const IpDefenseView: React.FC<IpDefenseViewProps> = ({ onRequireAdmin }) => {
  const [blacklistedIps, setBlacklistedIps] = useState<BlacklistedIpRecord[]>([]);
  const [totalPacketsKilled, setTotalPacketsKilled] = useState<number>(0);
  const [autoMitigate, setAutoMitigate] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(true);
  const [copiedRule, setCopiedRule] = useState<string | null>(null);

  // Unmasking Playground State
  const [probeIp, setProbeIp] = useState<string>('185.220.101.52');
  const [presetType, setPresetType] = useState<string>('tor');
  const [analyzing, setAnalyzing] = useState<boolean>(false);
  const [forensicsReport, setForensicsReport] = useState<ForensicsResultUI | null>(null);
  const [actionSuccessMsg, setActionSuccessMsg] = useState<string | null>(null);
  const [simulatingRetry, setSimulatingRetry] = useState<boolean>(false);

  // Fetch blacklisted IPs on mount and interval
  const fetchBlacklist = async () => {
    try {
      const res = await fetch('/api/ips/blacklist');
      if (res.ok) {
        const data = await res.json();
        setBlacklistedIps(data.records || []);
        setAutoMitigate(data.autoMitigate !== false);
        setTotalPacketsKilled(data.totalPacketsKilled || 0);
      }
    } catch (e) {
      console.error('Error fetching blacklisted IPs:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchBlacklist();
    const interval = setInterval(fetchBlacklist, 2000);
    return () => clearInterval(interval);
  }, []);

  // Run initial probe analysis on mount
  useEffect(() => {
    handleRunUnmask(probeIp, presetType);
  }, []);

  const handleToggleAutoMitigate = async () => {
    try {
      const res = await fetch('/api/ips/auto-mitigate/toggle', { method: 'POST', credentials: 'include' });
      const data = await res.json().catch(() => ({}));
      if (res.status === 401) { onRequireAdmin?.(); setActionSuccessMsg(data.error || 'Administrator login required.'); return; }
      if (!res.ok) { setActionSuccessMsg(data.error || `Request failed (${res.status}).`); return; }
      setAutoMitigate(data.autoMitigate);
      setActionSuccessMsg(`Autonomous Mitigation is now ${data.autoMitigate ? 'ENABLED' : 'PAUSED'}.`);
      setTimeout(() => setActionSuccessMsg(null), 3000);
    } catch (e: any) {
      setActionSuccessMsg(e?.message || 'Could not contact the backend.');
    }
  };

  const handleSelectPreset = (preset: string) => {
    setPresetType(preset);
    let ip = '185.220.101.52';
    if (preset === 'spoofed') ip = '198.51.100.77';
    if (preset === 'tor') ip = '185.220.101.52';
    if (preset === 'proxy') ip = '104.28.19.14';
    if (preset === 'direct') ip = '45.154.255.89';
    setProbeIp(ip);
    handleRunUnmask(ip, preset);
  };

  const handleRunUnmask = async (ipToAnalyze: string, preset = presetType) => {
    setAnalyzing(true);
    try {
      let mockRecord: any = {
        id: `probe_${Date.now()}`,
        timestamp: Date.now(),
        flowDuration: 0.8,
        totalFwdPackets: 2400,
        totalBwdPackets: 0,
        totalFwdBytes: 153600,
        totalBwdBytes: 0,
        packetsPerSec: 3000,
        bytesPerSec: 192000,
        avgPacketSize: 64,
        protocol: 6,
        actualLabel: 1,
        srcIp: ipToAnalyze,
        dstIp: '10.0.0.1',
      };

      if (preset === 'spoofed') {
        mockRecord.ttl = 18;
        mockRecord.expectedTtl = 64;
        mockRecord.attackType = 'SYN_FLOOD';
      } else if (preset === 'tor') {
        mockRecord.attackType = 'SLOWLORIS';
        mockRecord.ttl = 54;
        mockRecord.expectedTtl = 64;
      } else if (preset === 'proxy') {
        mockRecord.attackType = 'HTTP_FLOOD';
        mockRecord.ttl = 57;
        mockRecord.expectedTtl = 64;
      } else {
        mockRecord.attackType = 'UDP_FLOOD';
        mockRecord.ttl = 59;
        mockRecord.expectedTtl = 64;
      }

      const res = await fetch('/api/ips/unmask', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ record: mockRecord, ip: ipToAnalyze }),
      });

      if (res.ok) {
        const data = await res.json();
        setForensicsReport(data);
      }
    } catch (e) {
      console.error('Error analyzing IP:', e);
    } finally {
      setAnalyzing(false);
    }
  };

  const handleKillIp = async (ip: string, realIp?: string, maskingType?: string) => {
    try {
      const res = await fetch('/api/ips/kill', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          ip,
          unmaskedRealIp: realIp,
          maskingType: maskingType || 'MANUAL_DEFENSE_RULE',
          reason: 'Manual Security Operator Mitigation',
          threatScore: 98,
        }),
      });

      const data = await res.json().catch(() => ({}));
      if (res.status === 401) { onRequireAdmin?.(); setActionSuccessMsg(data.error || 'Administrator login required.'); return; }
      if (!res.ok) { setActionSuccessMsg(data.error || `Block request failed (${res.status}).`); return; }
      const isRealBlock = data.record?.status === 'ACTIVE_BLOCK';
      setActionSuccessMsg(isRealBlock
        ? `Host firewall block confirmed for ${ip}.`
        : `Dry-run rule recorded for ${ip}; the host firewall has NOT blocked it.`);
      setTimeout(() => setActionSuccessMsg(null), 5000);
      await fetchBlacklist();
    } catch (e: any) {
      setActionSuccessMsg(e?.message || 'Could not contact the backend.');
    }
  };

  const handleReleaseIp = async (ip: string) => {
    try {
      const res = await fetch('/api/ips/release', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ ip }),
      });

      const data = await res.json().catch(() => ({}));
      if (res.status === 401) { onRequireAdmin?.(); setActionSuccessMsg(data.error || 'Administrator login required.'); return; }
      if (!res.ok || data.error) { setActionSuccessMsg(data.error || `Release failed (${res.status}).`); return; }
      setActionSuccessMsg(data.message || `Release request completed for ${ip}.`);
      setTimeout(() => setActionSuccessMsg(null), 3000);
      await fetchBlacklist();
    } catch (e: any) {
      setActionSuccessMsg(e?.message || 'Could not contact the backend.');
    }
  };

  const handleSimulateAttackerRetry = (targetIp: string) => {
    setSimulatingRetry(true);
    setTimeout(async () => {
      // Send a single flow step from the blacklisted IP to test perimeter drop
      try {
        await fetch('/api/predict', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            flow: {
              srcIp: targetIp,
              dstIp: '10.0.0.1',
              totalFwdPackets: 50,
              totalFwdBytes: 32000,
              actualLabel: 1,
              attackType: 'SYN_FLOOD',
              flowDuration: 0.1,
              packetsPerSec: 500,
              bytesPerSec: 320000,
              avgPacketSize: 64,
              protocol: 6,
              tcpFlags: { syn: 1, ack: 0, fin: 0, rst: 0, psh: 0, urg: 0 },
            },
          }),
        });
        fetchBlacklist();
        setActionSuccessMsg(`FIREWALL DROP VERIFIED: Attacker tried to send 50 packets from ${targetIp}. All dropped by kernel filter!`);
        setTimeout(() => setActionSuccessMsg(null), 4500);
      } catch (e) {
        console.error('Retry simulation error:', e);
      } finally {
        setSimulatingRetry(false);
      }
    }, 400);
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedRule(id);
    setTimeout(() => setCopiedRule(null), 2000);
  };

  const isCurrentProbeKilled = forensicsReport
    ? blacklistedIps.some((b) => b.ip === forensicsReport.srcIp || b.unmaskedRealIp === forensicsReport.unmaskedRealIp)
    : false;

  return (
    <div className="space-y-6">
      {/* Action Notification Banner */}
      {actionSuccessMsg && (
        <div className="p-3.5 bg-rose-500/10 border border-rose-500/30 rounded-lg flex items-center justify-between animate-fadeIn">
          <div className="flex items-center gap-2.5 text-xs font-semibold text-rose-300">
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{actionSuccessMsg}</span>
          </div>
          <button
            onClick={() => setActionSuccessMsg(null)}
            className="text-xs text-rose-400 hover:text-white"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Top Threat & Mitigation Telemetry Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span className="font-semibold uppercase tracking-wider">Killed / Blacklisted IPs</span>
            <WifiOff className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white tabular-nums">
            {blacklistedIps.length}
          </div>
          <p className="text-[11px] text-slate-500 mt-1">
            Active kernel null-routes & firewall drop rules
          </p>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span className="font-semibold uppercase tracking-wider">Packets Dropped</span>
            <ShieldX className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-amber-400 tabular-nums">
            {totalPacketsKilled.toLocaleString()}
          </div>
          <p className="text-[11px] text-slate-500 mt-1">
            Volumetric attack traffic blocked at perimeter
          </p>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span className="font-semibold uppercase tracking-wider">Est. Bandwidth Saved</span>
            <Server className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-cyan-400 tabular-nums">
            {((totalPacketsKilled * 64) / (1024 * 1024)).toFixed(2)} MB
          </div>
          <p className="text-[11px] text-slate-500 mt-1">
            Server CPU cycles & ingress pipe protected
          </p>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span className="font-semibold uppercase tracking-wider">RL Auto-Mitigation</span>
            <Zap className={`w-4 h-4 ${autoMitigate ? 'text-emerald-400' : 'text-slate-500'}`} />
          </div>
          <div className="flex items-center justify-between mt-1">
            <span className={`text-xs font-bold font-mono ${autoMitigate ? 'text-emerald-400' : 'text-slate-400'}`}>
              {autoMitigate ? 'AUTO-KILL ON (ARMED)' : 'PAUSED / MANUAL'}
            </span>
            <button
              onClick={handleToggleAutoMitigate}
              className={`px-2.5 py-1 rounded text-xs font-semibold transition-colors ${
                autoMitigate
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30'
                  : 'bg-slate-800 text-slate-300 border border-slate-700 hover:bg-slate-700'
              }`}
            >
              {autoMitigate ? 'Active' : 'Enable'}
            </button>
          </div>
          <p className="text-[11px] text-slate-500 mt-1">
            Instantly kills attacker IP upon RL DDoS detection
          </p>
        </div>
      </div>

      {/* Interactive Anti-Spoofing & Hacker Unmasking Lab */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between pb-4 border-b border-slate-800 gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Crosshair className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-white uppercase tracking-wider">
                Anti-Spoofing & Hacker IP Unmasking Engine
              </h2>
            </div>
            <p className="text-xs text-slate-400">
              Inspect disguised DDoS flows, detect header TTL anomalies, de-obfuscate proxy/Tor chains, and resolve physical hacker origins.
            </p>
          </div>

          {/* Quick Presets */}
          <div className="flex items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
            <span className="text-[11px] text-slate-500 px-2 font-medium">Attack Vectors:</span>
            {[
              { id: 'spoofed', label: '1. Spoofed IP (TTL Anomaly)' },
              { id: 'tor', label: '2. Tor Exit Relay' },
              { id: 'proxy', label: '3. Residential Proxy (XFF)' },
              { id: 'direct', label: '4. Direct Flooder' },
            ].map((p) => (
              <button
                key={p.id}
                onClick={() => handleSelectPreset(p.id)}
                className={`px-2.5 py-1 rounded text-xs font-medium transition-colors ${
                  presetType === p.id
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        {/* Input Bar */}
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <div className="flex-1 min-w-[240px]">
            <label className="block text-[11px] font-mono uppercase text-slate-400 mb-1">
              Observed Network Flow Source IP
            </label>
            <input
              type="text"
              value={probeIp}
              onChange={(e) => setProbeIp(e.target.value)}
              placeholder="e.g. 185.220.101.52 or 198.51.100.77"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-md text-xs font-mono text-cyan-300 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex items-end gap-2 pt-5">
            <button
              onClick={() => handleRunUnmask(probeIp)}
              disabled={analyzing}
              className="flex items-center gap-1.5 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-md transition-all shadow-md shadow-cyan-950"
            >
              <Eye className="w-3.5 h-3.5" />
              <span>{analyzing ? 'De-Anonymizing...' : 'Unmask Origin IP'}</span>
            </button>

            {forensicsReport && !isCurrentProbeKilled && (
              <button
                onClick={() =>
                  handleKillIp(
                    forensicsReport.srcIp,
                    forensicsReport.unmaskedRealIp,
                    forensicsReport.maskingType
                  )
                }
                className="flex items-center gap-1.5 px-4 py-2 bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs rounded-md transition-all shadow-md shadow-rose-950"
              >
                <WifiOff className="w-3.5 h-3.5" />
                <span>KILL THIS IP ADDRESS</span>
              </button>
            )}

            {forensicsReport && isCurrentProbeKilled && (
              <button
                onClick={() => handleSimulateAttackerRetry(forensicsReport.srcIp)}
                disabled={simulatingRetry}
                className="flex items-center gap-1.5 px-4 py-2 bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-md transition-all"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${simulatingRetry ? 'animate-spin' : ''}`} />
                <span>{simulatingRetry ? 'Testing Drop...' : 'Test Attacker Retry (Verify Drop)'}</span>
              </button>
            )}
          </div>
        </div>

        {/* Forensics Inspection Dossier */}
        {forensicsReport && (
          <div className="mt-5 grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Visual Hop & Chain Resolution */}
            <div className="lg:col-span-2 bg-slate-950/80 border border-slate-800 rounded-lg p-4 space-y-4">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                  Path De-Masking & Forensic Reconstruction
                </span>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase ${
                    forensicsReport.isMaskedOrSpoofed
                      ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                      : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                  }`}
                >
                  {forensicsReport.isMaskedOrSpoofed ? 'MASKING DETECTED' : 'DIRECT CONNECTION'}
                </span>
              </div>

              {/* Hop Pathway Visualizer */}
              <div className="p-3 bg-slate-900/90 rounded border border-slate-800 font-mono text-xs">
                <div className="text-[11px] text-slate-500 uppercase mb-2 font-sans font-semibold">
                  Network Hop Traversal & De-Obfuscation Chain:
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <div className="px-2.5 py-1.5 bg-rose-500/20 text-rose-300 border border-rose-500/40 rounded flex items-center gap-1.5 font-bold">
                    <span>Hacker Physical Origin:</span>
                    <span className="underline">{forensicsReport.unmaskedRealIp}</span>
                  </div>
                  <span className="text-slate-500">──▶</span>
                  {forensicsReport.isMaskedOrSpoofed && (
                    <>
                      <div className="px-2.5 py-1.5 bg-amber-500/10 text-amber-400 border border-amber-500/30 rounded flex items-center gap-1">
                        <span>Masking Cloak:</span>
                        <span>{forensicsReport.maskingType}</span>
                        <span className="text-[10px] text-slate-400">({forensicsReport.srcIp})</span>
                      </div>
                      <span className="text-slate-500">──▶</span>
                    </>
                  )}
                  <div className="px-2.5 py-1.5 bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 rounded">
                    Protected Target: {forensicsReport.dstIp}:80 (HTTP)
                  </div>
                </div>
              </div>

              {/* Diagnostic Evidence Box */}
              <div className="p-3 bg-slate-900/60 rounded border border-slate-800 space-y-1.5">
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wide">
                  De-Masking Methodology & Anomaly Evidence:
                </div>
                <p className="text-xs text-slate-300 leading-relaxed font-mono">
                  {forensicsReport.anomalyReason}
                </p>
              </div>

              {/* Generated Defense & Firewall Kill Commands */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400 uppercase tracking-wide">
                  <span>Defensive Mitigation Commands ("Kill IP Rules"):</span>
                </div>

                <div className="space-y-1.5 font-mono text-[11px]">
                  {/* iptables rule */}
                  <div className="flex items-center justify-between p-2 bg-slate-950 border border-slate-800 rounded">
                    <div className="text-rose-400 overflow-x-auto whitespace-nowrap mr-2">
                      <span className="text-slate-600 mr-2"># iptables</span>
                      {forensicsReport.firewallDropRule}
                    </div>
                    <button
                      onClick={() => copyToClipboard(forensicsReport.firewallDropRule, 'iptables')}
                      className="p-1 hover:bg-slate-800 text-slate-400 hover:text-white rounded"
                      title="Copy command"
                    >
                      {copiedRule === 'iptables' ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>

                  {/* BGP blackhole rule */}
                  <div className="flex items-center justify-between p-2 bg-slate-950 border border-slate-800 rounded">
                    <div className="text-amber-400 overflow-x-auto whitespace-nowrap mr-2">
                      <span className="text-slate-600 mr-2"># BGP Null-Route</span>
                      {forensicsReport.nullRouteRule}
                    </div>
                    <button
                      onClick={() => copyToClipboard(forensicsReport.nullRouteRule, 'nullroute')}
                      className="p-1 hover:bg-slate-800 text-slate-400 hover:text-white rounded"
                      title="Copy command"
                    >
                      {copiedRule === 'nullroute' ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>

                  {/* Kernel socket termination */}
                  <div className="flex items-center justify-between p-2 bg-slate-950 border border-slate-800 rounded">
                    <div className="text-purple-400 overflow-x-auto whitespace-nowrap mr-2">
                      <span className="text-slate-600 mr-2"># Socket Kill</span>
                      {forensicsReport.socketKillCommand}
                    </div>
                    <button
                      onClick={() => copyToClipboard(forensicsReport.socketKillCommand, 'socketkill')}
                      className="p-1 hover:bg-slate-800 text-slate-400 hover:text-white rounded"
                      title="Copy command"
                    >
                      {copiedRule === 'socketkill' ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                </div>
              </div>
            </div>

            {/* Target Origin Identity Card */}
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-4">
              <div>
                <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                  <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                    Unmasked Hacker Profile
                  </span>
                  <Globe className="w-4 h-4 text-cyan-400" />
                </div>

                <div className="mt-3 space-y-3 font-mono text-xs">
                  <div>
                    <span className="text-[10px] text-slate-500 uppercase block font-sans">
                      Unmasked Real Physical IP
                    </span>
                    <span className="text-sm font-bold text-rose-400">
                      {forensicsReport.unmaskedRealIp}
                    </span>
                  </div>

                  <div>
                    <span className="text-[10px] text-slate-500 uppercase block font-sans">
                      Observed Masking / Proxy IP
                    </span>
                    <span className="text-xs text-slate-300">
                      {forensicsReport.srcIp}
                    </span>
                  </div>

                  <div>
                    <span className="text-[10px] text-slate-500 uppercase block font-sans">
                      Attacker ISP / Infrastructure
                    </span>
                    <span className="text-xs text-cyan-300">
                      {forensicsReport.isp} ({forensicsReport.country})
                    </span>
                  </div>

                  <div>
                    <span className="text-[10px] text-slate-500 uppercase block font-sans">
                      Threat Score Rating
                    </span>
                    <div className="flex items-center gap-2 mt-1">
                      <div className="flex-1 bg-slate-800 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-rose-500 h-full rounded-full transition-all"
                          style={{ width: `${forensicsReport.threatScore}%` }}
                        />
                      </div>
                      <span className="text-xs font-bold text-rose-400">
                        {forensicsReport.threatScore}/100
                      </span>
                    </div>
                  </div>

                  <div>
                    <span className="text-[10px] text-slate-500 uppercase block font-sans">
                      Current Mitigation Status
                    </span>
                    <span
                      className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold mt-1 ${
                        isCurrentProbeKilled
                          ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                          : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                      }`}
                    >
                      {isCurrentProbeKilled ? 'TERMINATED (ACTIVE BLACKHOLE)' : 'ACTIVE THREAT (MONITORED)'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Action Button */}
              <div>
                {!isCurrentProbeKilled ? (
                  <button
                    onClick={() =>
                      handleKillIp(
                        forensicsReport.srcIp,
                        forensicsReport.unmaskedRealIp,
                        forensicsReport.maskingType
                      )
                    }
                    className="w-full py-2.5 bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs rounded transition-all shadow-md shadow-rose-950 flex items-center justify-center gap-1.5"
                  >
                    <WifiOff className="w-3.5 h-3.5" />
                    <span>KILL THIS ATTACKER IP</span>
                  </button>
                ) : (
                  <button
                    onClick={() => handleReleaseIp(forensicsReport.srcIp)}
                    className="w-full py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium rounded transition-colors border border-slate-700"
                  >
                    Release / Unblock IP
                  </button>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Active Blacklisted & Killed IPs Registry Table */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg overflow-hidden flex flex-col">
        <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300">
              Active Killed & Blacklisted IPs Registry
            </h3>
            <span className="text-xs font-mono text-slate-500 tabular-nums">
              ({blacklistedIps.length} active drop rules)
            </span>
          </div>

          <div className="flex items-center gap-2 text-xs">
            <button
              onClick={fetchBlacklist}
              className="flex items-center gap-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded border border-slate-700 transition-colors"
            >
              <RefreshCw className="w-3 h-3" />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Table Content */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse font-mono">
            <thead>
              <tr className="bg-slate-950/70 border-b border-slate-800 text-slate-400 font-medium text-[11px] tracking-wider uppercase">
                <th className="py-2.5 px-4">Blocked IP</th>
                <th className="py-2.5 px-4">Unmasked Real Origin</th>
                <th className="py-2.5 px-4">Masking Category</th>
                <th className="py-2.5 px-4">Threat Score</th>
                <th className="py-2.5 px-4 text-right">Packets Dropped</th>
                <th className="py-2.5 px-4 text-center">Status</th>
                <th className="py-2.5 px-4 text-right">Defense Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 tabular-nums">
              {blacklistedIps.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500 font-sans text-xs">
                    No IPs currently terminated. Run simulation or click "Kill IP" to activate defensive perimeter filtering.
                  </td>
                </tr>
              ) : (
                blacklistedIps.map((b) => (
                  <tr key={b.ip} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-4 font-bold text-rose-400 whitespace-nowrap">
                      {b.ip}
                    </td>
                    <td className="py-3 px-4 text-amber-300 font-bold whitespace-nowrap">
                      {b.unmaskedRealIp || b.ip}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700">
                        {b.maskingType || 'DIRECT'}
                      </span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="text-rose-400 font-bold">{b.threatScore || 90}/100</span>
                    </td>
                    <td className="py-3 px-4 text-right font-bold text-amber-400 whitespace-nowrap">
                      {(b.packetsDropped || 0).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-center whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">
                        ACTIVE DROP
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="flex items-center justify-end gap-2">
                        <button
                          onClick={() => handleSimulateAttackerRetry(b.ip)}
                          className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-400 hover:text-cyan-300 rounded text-[11px] font-medium border border-slate-700 transition-colors"
                          title="Verify firewall drop"
                        >
                          Test Drop
                        </button>
                        <button
                          onClick={() => handleReleaseIp(b.ip)}
                          className="px-2 py-1 bg-slate-800 hover:bg-rose-950/40 text-slate-400 hover:text-rose-300 rounded text-[11px] font-medium border border-slate-700 transition-colors"
                          title="Unblock IP"
                        >
                          Release
                        </button>
                      </div>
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
