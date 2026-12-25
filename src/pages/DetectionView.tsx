import React, { useState } from 'react';
import { Crosshair, Sparkles, SlidersHorizontal, Zap } from 'lucide-react';
import { DetectionTable } from '../components/DetectionTable.tsx';
import { PredictionResult } from '../ml/types.ts';

interface DetectionViewProps {
  detections: PredictionResult[];
  activeModel: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE';
  onPredict?: (customSample?: any) => Promise<PredictionResult>;
  readOnly?: boolean;
  onSetModel?: (model: any) => void;
}

export const DetectionView: React.FC<DetectionViewProps> = ({
  detections,
  activeModel,
  onPredict,
  onSetModel,
  readOnly = false,
}) => {
  const [lastPred, setLastPred] = useState<PredictionResult | null>(detections[0] || null);
  const [isProcessing, setIsProcessing] = useState(false);

  const [srcIp, setSrcIp] = useState('8.8.8.8');
  const [dstIp, setDstIp] = useState('10.0.0.1');
  const [dstPort, setDstPort] = useState(443);
  const [protocol, setProtocol] = useState(6);
  const [fwdPkts, setFwdPkts] = useState(450);
  const [synFlag, setSynFlag] = useState(320);
  const [ackFlag, setAckFlag] = useState(12);
  const [duration, setDuration] = useState(5000000);

  // Read-only viewers follow the live stream instead of their own probes.
  const shown = readOnly ? detections[0] || null : lastPred;

  const handleAnalyzeCustom = async () => {
    setIsProcessing(true);
    try {
      const sample = {
        id: `inspect-${Date.now()}`,
        timestamp: Date.now(),
        flowDuration: duration,
        totalFwdPackets: fwdPkts,
        totalBwdPackets: ackFlag,
        totalFwdBytes: fwdPkts * 64,
        totalBwdBytes: ackFlag * 64,
        packetsPerSec: fwdPkts / Math.max(0.1, duration / 1_000_000),
        bytesPerSec: (fwdPkts * 64) / Math.max(0.1, duration / 1_000_000),
        avgPacketSize: 64,
        protocol,
        tcpFlags: { syn: synFlag, synAck: Math.min(ackFlag, 10), ack: ackFlag, fin: 0, rst: 0, psh: 0, urg: 0 },
        actualLabel: synFlag > ackFlag * 2 || fwdPkts > 200 ? 1 : 0,
        attackType: dstPort === 443 ? 'HTTPS_METADATA_ANOMALY' : protocol === 17 ? 'UDP_FLOOD' : 'SYN_FLOOD',
        srcIp,
        dstIp,
        srcPort: 51422,
        dstPort,
      };
      const res = await fetch('/api/detect/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sample, modelType: activeModel }),
      });
      if (res.ok) {
        const pred: PredictionResult = await res.json();
        setLastPred(pred);
      }
    } finally {
      setIsProcessing(false);
    }
  };

  const handleReplayOne = async () => {
    setIsProcessing(true);
    try {
      const pred = await onPredict?.();
      if (pred) setLastPred(pred);
    } finally {
      setIsProcessing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <Crosshair className="w-5 h-5 text-cyan-400" />
            <span>Real-Time DDoS Attack Detection Inspector</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Inspect live traffic flows across the 21-feature vector, Q-values, GeoIP metadata, and recommended DQN defense actions.
          </p>
        </div>
        {!readOnly && <div className="flex items-center gap-2">
          <select
            value={activeModel}
            onChange={(e) => onSetModel?.(e.target.value)}
            className="px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 font-mono"
          >
            <option value="DQN_ADAPTIVE">Adaptive DQN</option>
            <option value="DQN_STANDARD">Standard DQN</option>
            <option value="RANDOM_FOREST">Random Forest</option>
          </select>
          <button
            onClick={handleReplayOne}
            disabled={isProcessing}
            className="flex items-center gap-2 px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs rounded-lg"
          >
            <Sparkles className="w-3.5 h-3.5" />
            Evaluate Dataset Sample
          </button>
        </div>}
      </div>

      {readOnly && (
        <div className="grid grid-cols-2 gap-4 font-mono">
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-sans">Classified normal (recent)</div>
            <div className="text-2xl font-bold text-emerald-400 mt-1">{detections.filter((d) => d.prediction === 0).length}</div>
          </div>
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-sans">Classified DDoS (recent)</div>
            <div className="text-2xl font-bold text-rose-400 mt-1">{detections.filter((d) => d.prediction === 1).length}</div>
          </div>
        </div>
      )}

      <div className={`grid grid-cols-1 gap-6 ${readOnly ? '' : 'lg:grid-cols-2'}`}>
        {!readOnly && <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <SlidersHorizontal className="w-4 h-4 text-cyan-400" />
            <span>Flow / Window Metadata Probe</span>
          </h2>
          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div>
              <label className="text-slate-400 block mb-1">Source IP</label>
              <input value={srcIp} onChange={(e) => setSrcIp(e.target.value)} className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Destination IP</label>
              <input value={dstIp} onChange={(e) => setDstIp(e.target.value)} className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Protocol</label>
              <select value={protocol} onChange={(e) => setProtocol(Number(e.target.value))} className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200">
                <option value={6}>TCP (6)</option>
                <option value={17}>UDP (17)</option>
                <option value={1}>ICMP (1)</option>
              </select>
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Destination Port</label>
              <input type="number" value={dstPort} onChange={(e) => setDstPort(Number(e.target.value))} className="w-full px-3 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Packets ({fwdPkts})</label>
              <input type="range" min={5} max={2000} value={fwdPkts} onChange={(e) => setFwdPkts(Number(e.target.value))} className="w-full accent-cyan-500" />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">SYN ({synFlag}) / ACK ({ackFlag})</label>
              <input type="range" min={0} max={1000} value={synFlag} onChange={(e) => setSynFlag(Number(e.target.value))} className="w-full accent-rose-500" />
            </div>
          </div>
          <button
            onClick={handleAnalyzeCustom}
            disabled={isProcessing}
            className="w-full py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-cyan-500/30 rounded-lg text-xs font-semibold flex items-center justify-center gap-2"
          >
            <Zap className="w-3.5 h-3.5" />
            Analyze Flow & Resolve GeoIP
          </button>
        </div>}

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Latest Classification Result
          </h2>
          {!shown ? (
            <div className="text-xs text-slate-500 py-10 text-center">No inference executed yet.</div>
          ) : (
            <div className="space-y-3 text-xs font-mono">
              <div className="grid grid-cols-2 gap-2 p-3 bg-slate-950 rounded border border-slate-800">
                <div><span className="text-slate-500 block text-[10px]">Verdict</span><span className={shown.prediction === 1 ? 'text-rose-400 font-bold' : 'text-emerald-400 font-bold'}>{shown.attackType} ({(shown.confidence * 100).toFixed(1)}%)</span></div>
                <div><span className="text-slate-500 block text-[10px]">RL Response</span><span className="text-cyan-300 font-bold">{shown.recommendedResponse || shown.firewallAction}</span></div>
                <div><span className="text-slate-500 block text-[10px]">GeoIP Status</span><span className="text-slate-200">{shown.geo ? `${shown.geo.city}, ${shown.geo.country}` : 'Location unavailable'}</span></div>
                <div><span className="text-slate-500 block text-[10px]">TLS Inspection</span><span className="text-amber-300">{shown.httpsMetadataOnly ? 'Metadata Only (Encrypted)' : 'N/A'}</span></div>
              </div>
              <div className="p-3 bg-slate-950 rounded border border-slate-800 font-sans text-slate-300 space-y-1">
                {(shown.reasons || []).map((r, i) => (
                  <div key={i}>• {r}</div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      <DetectionTable detections={detections} showFilters={true} />
    </div>
  );
};
