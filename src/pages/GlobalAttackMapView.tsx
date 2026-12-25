import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Globe,
  Layers,
  Filter,
  RefreshCw,
  Info,
  MapPin,
  Crosshair,
  AlertTriangle,
  Radio,
  Network,
  ShieldAlert,
} from 'lucide-react';
import { AttackMapCanvas, AttackMapMarker } from '../components/AttackMapCanvas.tsx';
import { StatCard } from '../components/StatCard.tsx';

interface DistributedClusterSummary {
  clusterId: string;
  timestamp: number;
  evaluationContext: 'LIVE_MONITOR' | 'CONTROLLED_SIMULATION' | 'BENCHMARK' | string;
  originCategory: string;
  pattern: string;
  uniqueSourceIps: number;
  uniqueSubnets: number;
  topSubnet: string;
  combinedRps: number;
  ipRotationVelocity: number;
  newIpArrivalRate: number;
  selectedAction: string;
  confidence: number;
  topCandidateIps: string[];
  evidence: string[];
}

interface LiveStatusTelemetry {
  isReceivingLiveTelemetry: boolean;
  lastLiveTelemetryAt: number;
  liveRequests15s: number;
  activeStreamClients?: number;
  geoHealth?: {
    providerUrl: string;
    providerValid: boolean;
    cacheHits: number;
    liveLookups: number;
    errorCount: number;
    lastErrorMessage: string | null;
    memoryCacheSize: number;
  };
}

const TIME_WINDOWS: Record<string, { label: string; minutes: number }> = {
  '5m': { label: 'Last 5 Minutes', minutes: 5 },
  '15m': { label: 'Last 15 Minutes', minutes: 15 },
  '1h': { label: 'Last 1 Hour', minutes: 60 },
  '24h': { label: 'Last 24 Hours', minutes: 1440 },
  '7d': { label: 'Last 7 Days', minutes: 10080 },
};

function renderOriginBadge(origin?: string) {
  switch ((origin || '').toUpperCase()) {
    case 'LIVE_DETECTION':
      return (
        <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
          LIVE
        </span>
      );
    case 'CONTROLLED_SIMULATION':
      return (
        <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-purple-500/20 text-purple-300 border border-purple-500/40">
          SIMULATION
        </span>
      );
    case 'DATASET_RECORD':
      return (
        <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-sky-500/20 text-sky-300 border border-sky-500/40">
          DATASET
        </span>
      );
    case 'MANUAL_PROBE':
      return (
        <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-amber-500/20 text-amber-300 border border-amber-500/40">
          MANUAL PROBE
        </span>
      );
    default:
      return (
        <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-slate-800 text-slate-300 border border-slate-700">
          RECORD
        </span>
      );
  }
}

export const GlobalAttackMapView: React.FC = () => {
  const [markers, setMarkers] = useState<AttackMapMarker[]>([]);
  const [countryDist, setCountryDist] = useState<{ country: string; count: number }[]>([]);
  const [distributedClusters, setDistributedClusters] = useState<DistributedClusterSummary[]>([]);
  const [stats, setStats] = useState({
    totalAttacksMatched: 0,
    mappedMarkersCount: 0,
    uniqueSourceIpsCount: 0,
    privateExcludedCount: 0,
    unavailableGeoCount: 0,
  });
  const [originCounts, setOriginCounts] = useState<Record<string, number>>({
    LIVE_DETECTION: 0,
    CONTROLLED_SIMULATION: 0,
    DATASET_RECORD: 0,
    MANUAL_PROBE: 0,
  });
  const [severityCounts, setSeverityCounts] = useState<Record<string, number>>({
    Critical: 0,
    High: 0,
    Moderate: 0,
    Low: 0,
  });
  const [liveStatus, setLiveStatus] = useState<LiveStatusTelemetry>({
    isReceivingLiveTelemetry: false,
    lastLiveTelemetryAt: 0,
    liveRequests15s: 0,
  });
  const [streamState, setStreamState] = useState<'CONNECTING' | 'CONNECTED' | 'FALLBACK_POLLING'>('CONNECTING');
  const [disclaimer, setDisclaimer] = useState('');
  const [attackType, setAttackType] = useState('ALL');
  const [severity, setSeverity] = useState('ALL');
  const [country, setCountry] = useState('ALL');
  const [originCategory, setOriginCategory] = useState('ALL');
  const [timeRange, setTimeRange] = useState<'5m' | '15m' | '1h' | '24h' | '7d'>('24h');
  const [showHeatmap, setShowHeatmap] = useState(true);
  const [showClusters, setShowClusters] = useState(true);
  const [loading, setLoading] = useState(false);
  const [mapError, setMapError] = useState<string | null>(null);
  const [manualFitSeq, setManualFitSeq] = useState(0);

  // Interactive GeoIP probe & plot bar state
  const [probeIp, setProbeIp] = useState('');
  const [probeAttackType, setProbeAttackType] = useState('SYN_FLOOD');
  const [probeSeverity, setProbeSeverity] = useState('High');
  const [probing, setProbing] = useState(false);
  const [probeNotice, setProbeNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const minutesBack = TIME_WINDOWS[timeRange]?.minutes ?? 1440;
  const streamStateRef = useRef(streamState);
  streamStateRef.current = streamState;

  const buildFilterQuery = useCallback(() => {
    return new URLSearchParams({
      attackType,
      severity,
      country,
      originCategory,
      minutesBack: String(minutesBack),
    });
  }, [attackType, severity, country, originCategory, minutesBack]);

  const applySnapshotPayload = useCallback((d: any) => {
    setMarkers(d.markers || []);
    setCountryDist(d.countryDistribution || []);
    setDistributedClusters(d.distributedClusters || []);
    setStats({
      totalAttacksMatched: d.totalAttacksMatched || 0,
      mappedMarkersCount: d.mappedMarkersCount || 0,
      uniqueSourceIpsCount:
        d.uniqueSourceIpsCount ?? new Set((d.markers || []).map((m: AttackMapMarker) => m.srcIp)).size,
      privateExcludedCount: d.privateExcludedCount || 0,
      unavailableGeoCount: d.unavailableGeoCount || 0,
    });
    if (d.originCounts) setOriginCounts(d.originCounts);
    if (d.severityCounts) setSeverityCounts(d.severityCounts);
    if (d.liveStatus) setLiveStatus(d.liveStatus);
    if (d.disclaimer) setDisclaimer(d.disclaimer);
  }, []);

  const loadMap = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setMapError(null);
      try {
        const qs = buildFilterQuery();
        const r = await fetch(`/api/map/attacks?${qs.toString()}`);
        if (!r.ok) {
          const errBody = await r.json().catch(() => ({}));
          setMapError(errBody.error || `Failed to load Global Attack Map (HTTP ${r.status}).`);
          return;
        }
        const d = await r.json();
        applySnapshotPayload(d);
      } catch (err: any) {
        setMapError(err?.message || 'Unable to reach Global Attack Map API.');
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [buildFilterQuery, applySnapshotPayload]
  );

  // Primary live transport: Server-Sent Events (/api/map/stream) with automatic reconnection
  useEffect(() => {
    let cancelled = false;
    let source: EventSource | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const connectSse = () => {
      if (cancelled) return;
      if (typeof EventSource === 'undefined') {
        setStreamState('FALLBACK_POLLING');
        loadMap(false);
        return;
      }

      setStreamState('CONNECTING');
      const qs = buildFilterQuery();
      source = new EventSource(`/api/map/stream?${qs.toString()}`);

      source.onopen = () => {
        if (cancelled) return;
        setStreamState('CONNECTED');
        setMapError(null);
      };

      source.addEventListener('snapshot', (ev: MessageEvent) => {
        if (cancelled) return;
        try {
          const data = JSON.parse(ev.data);
          applySnapshotPayload(data);
          setStreamState('CONNECTED');
          setMapError(null);
        } catch {}
      });

      source.addEventListener('attack', (ev: MessageEvent) => {
        if (cancelled) return;
        try {
          const payload = JSON.parse(ev.data);
          if (payload.liveStatus) setLiveStatus(payload.liveStatus);
          const incoming: AttackMapMarker | undefined = payload.marker;
          if (!incoming || !incoming.trafficId) return;

          setMarkers((prev) => {
            if (prev.some((m) => m.trafficId === incoming.trafficId)) return prev;
            const next = [incoming, ...prev].slice(0, 500);
            const uniqueIps = new Set(next.map((m) => m.srcIp)).size;
            setStats((s) => ({
              ...s,
              totalAttacksMatched: s.totalAttacksMatched + 1,
              mappedMarkersCount: next.length,
              uniqueSourceIpsCount: uniqueIps,
            }));

            const countryMap: Record<string, number> = {};
            for (const item of next) {
              countryMap[item.country] = (countryMap[item.country] || 0) + 1;
            }
            setCountryDist(
              Object.entries(countryMap)
                .map(([c, count]) => ({ country: c, count }))
                .sort((a, b) => b.count - a.count)
            );
            return next;
          });

          if (incoming.originCategory) {
            const oKey = String(incoming.originCategory);
            setOriginCounts((prev) => ({ ...prev, [oKey]: (prev[oKey] || 0) + 1 }));
          }
          if (incoming.severity) {
            const sLow = String(incoming.severity).toLowerCase();
            const sKey =
              sLow === 'critical' ? 'Critical' : sLow === 'high' ? 'High' : sLow === 'low' ? 'Low' : 'Moderate';
            setSeverityCounts((prev) => ({ ...prev, [sKey]: (prev[sKey] || 0) + 1 }));
          }
        } catch {}
      });

      source.addEventListener('cluster', (ev: MessageEvent) => {
        if (cancelled) return;
        try {
          const payload = JSON.parse(ev.data);
          if (payload.liveStatus) setLiveStatus(payload.liveStatus);
          const cl: DistributedClusterSummary | undefined = payload.cluster;
          if (!cl) return;
          setDistributedClusters((prev) => {
            const filtered = prev.filter((c) => c.clusterId !== cl.clusterId);
            return [cl, ...filtered].slice(0, 12);
          });
        } catch {}
      });

      source.addEventListener('telemetry', (ev: MessageEvent) => {
        if (cancelled) return;
        try {
          const payload = JSON.parse(ev.data);
          if (payload.liveStatus) setLiveStatus(payload.liveStatus);
        } catch {}
      });

      source.addEventListener('heartbeat', (ev: MessageEvent) => {
        if (cancelled) return;
        try {
          const payload = JSON.parse(ev.data);
          if (payload.liveStatus) setLiveStatus(payload.liveStatus);
        } catch {}
      });

      source.onerror = () => {
        if (cancelled) return;
        setStreamState('FALLBACK_POLLING');
        if (source && source.readyState === EventSource.CLOSED) {
          source.close();
          if (!reconnectTimer) {
            reconnectTimer = setTimeout(() => {
              reconnectTimer = null;
              connectSse();
            }, 5000);
          }
        }
      };
    };

    loadMap(false);
    connectSse();

    // 5-second automatic fallback polling whenever SSE is unavailable/reconnecting
    const fallbackTimer = setInterval(() => {
      if (!cancelled && streamStateRef.current !== 'CONNECTED') {
        loadMap(true);
      }
    }, 5000);

    return () => {
      cancelled = true;
      clearInterval(fallbackTimer);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (source) source.close();
    };
  }, [buildFilterQuery, applySnapshotPayload, loadMap]);

  const handleProbeIp = async (ipOverride?: string) => {
    const targetIp = (ipOverride ?? probeIp).trim();
    if (!targetIp) {
      setProbeNotice({ type: 'error', text: 'Enter a public IPv4 or IPv6 address to geolocate and plot.' });
      return;
    }
    if (ipOverride) setProbeIp(ipOverride);
    setProbing(true);
    setProbeNotice(null);
    try {
      const resp = await fetch('/api/map/probe-ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: targetIp,
          attackType: probeAttackType,
          severity: probeSeverity,
          plotOnMap: true,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setProbeNotice({ type: 'error', text: data.error || `GeoIP lookup failed (HTTP ${resp.status}).` });
        return;
      }
      if (data.plotted && data.marker) {
        setProbeNotice({
          type: 'success',
          text: `Manual IP Probe resolved ${data.marker.srcIp} -> ${data.marker.city}, ${data.marker.country} (${Number(data.marker.latitude).toFixed(3)}, ${Number(data.marker.longitude).toFixed(3)}) [${data.marker.isp}] (labeled MANUAL_PROBE)`,
        });
        await loadMap(true);
      } else {
        setProbeNotice({
          type: 'error',
          text: `GeoIP provider returned no coordinates for ${targetIp} (${data.geo?.status || 'UNAVAILABLE'}).`,
        });
      }
    } catch (err: any) {
      setProbeNotice({ type: 'error', text: err?.message || 'GeoIP probe request failed.' });
    } finally {
      setProbing(false);
    }
  };

  const fitViewKey = useMemo(
    () => `${attackType}|${severity}|${country}|${originCategory}|${timeRange}|${manualFitSeq}`,
    [attackType, severity, country, originCategory, timeRange, manualFitSeq]
  );

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex flex-wrap items-center gap-2.5">
            <Globe className="w-5 h-5 text-cyan-400" />
            <span>Global Attack Intelligence Map (Leaflet & OpenStreetMap)</span>
            {liveStatus.isReceivingLiveTelemetry ? (
              <span
                data-testid="live-telemetry-badge"
                className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
              >
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
                LIVE TELEMETRY ({liveStatus.liveRequests15s} req/15s)
              </span>
            ) : (
              <span
                data-testid="live-telemetry-badge"
                className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-slate-800 text-slate-400 border border-slate-700"
              >
                <span className="w-2 h-2 rounded-full bg-slate-500" />
                IDLE · NO LIVE FEED
              </span>
            )}
            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono bg-slate-950 text-slate-300 border border-slate-800">
              <Radio className={`w-3 h-3 ${streamState === 'CONNECTED' ? 'text-cyan-400' : 'text-amber-400'}`} />
              {streamState === 'CONNECTED'
                ? 'SSE LIVE STREAM'
                : streamState === 'FALLBACK_POLLING'
                  ? '5S FALLBACK POLLING'
                  : 'CONNECTING'}
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Streams verified live detections, distributed RL clusters, dataset flows, and manual GeoIP probes with strict origin separation and approximate GeoIP resolution. Never fabricates coordinates.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setShowHeatmap((v) => !v)}
            className={`px-3 py-1.5 rounded-md text-xs font-medium border ${
              showHeatmap ? 'bg-rose-500/20 text-rose-300 border-rose-500/40' : 'bg-slate-950 text-slate-400 border-slate-800'
            }`}
          >
            Heatmap Overlay: {showHeatmap ? 'ON' : 'OFF'}
          </button>
          <button
            onClick={() => setShowClusters((v) => !v)}
            className={`px-3 py-1.5 rounded-md text-xs font-medium border ${
              showClusters ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40' : 'bg-slate-950 text-slate-400 border-slate-800'
            }`}
          >
            Cluster Markers: {showClusters ? 'ON' : 'OFF'}
          </button>
          <button
            onClick={() => {
              setManualFitSeq((n) => n + 1);
              loadMap(false);
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-md text-xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {mapError && (
        <div className="p-3 bg-rose-950/50 border border-rose-500/40 rounded-lg text-xs text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{mapError}</span>
        </div>
      )}

      {/* Geo Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Geo-Resolved Attack Markers"
          value={stats.mappedMarkersCount}
          subtitle={`${stats.uniqueSourceIpsCount} unique public IPs`}
          accent="rose"
          icon={<MapPin className="w-4 h-4" />}
        />
        <StatCard
          title="Matching Attack Events"
          value={stats.totalAttacksMatched}
          subtitle={`${TIME_WINDOWS[timeRange]?.label} · ${severityCounts.Critical || 0} Crit / ${severityCounts.High || 0} High`}
          accent="cyan"
        />
        <StatCard
          title="Excluded Private / Aggregate"
          value={stats.privateExcludedCount}
          subtitle="RFC1918 / Loopback / Window rows filtered"
          accent="emerald"
        />
        <StatCard
          title="Location Unavailable"
          value={stats.unavailableGeoCount}
          subtitle={
            liveStatus.geoHealth
              ? `Cache hits: ${liveStatus.geoHealth.cacheHits} · Errors: ${liveStatus.geoHealth.errorCount}`
              : 'No fabricated coordinates'
          }
          accent="amber"
        />
      </div>

      {/* Origin Attribution & Severity Breakdown Strip */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-4">
          <span className="text-slate-400 font-semibold uppercase tracking-wider text-[11px] flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-cyan-400" /> Data Origin Breakdown:
          </span>
          <span className="font-mono text-emerald-300">Live Detections: <b>{originCounts.LIVE_DETECTION || 0}</b></span>
          <span className="font-mono text-purple-300">Controlled Simulations: <b>{originCounts.CONTROLLED_SIMULATION || 0}</b></span>
          <span className="font-mono text-sky-300">Dataset Records: <b>{originCounts.DATASET_RECORD || 0}</b></span>
          <span className="font-mono text-amber-300">Manual Probes: <b>{originCounts.MANUAL_PROBE || 0}</b></span>
        </div>
        <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
          <span>Unique Public IPs: <b className="text-slate-200">{stats.uniqueSourceIpsCount}</b></span>
          <span>Severity: <b className="text-rose-300">{severityCounts.Critical || 0}C</b> / <b className="text-amber-300">{severityCounts.High || 0}H</b> / <b className="text-cyan-300">{severityCounts.Moderate || 0}M</b> / <b className="text-slate-300">{severityCounts.Low || 0}L</b></span>
        </div>
      </div>

      {/* Diagnostic banner explaining why TSD-DDoS / Private events are excluded */}
      {stats.mappedMarkersCount === 0 && stats.privateExcludedCount > 0 && (
        <div className="p-3.5 bg-amber-950/30 border border-amber-500/30 rounded-lg text-xs text-amber-200 flex items-start gap-2.5">
          <Info className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold text-amber-100">
              {stats.privateExcludedCount} detected attack events are excluded from the public map:
            </span>{' '}
            <span>
              The bundled TSD-DDoS 2026 dataset consists of 5-second aggregated time windows without public source IP addresses, and RFC1918/loopback/reserved IPs are filtered out for integrity. Upload an Orion 2026 flow CSV with public source IPs or geolocate &amp; plot a public IP below to visualize markers.
            </span>
          </div>
        </div>
      )}

      {/* Interactive Geolocate & Plot Public Attack IP */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Crosshair className="w-4 h-4 text-cyan-400" />
            <span>Geolocate &amp; Plot Public Attack IP (Labeled as Manual Probe)</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="text-slate-400 mr-1">Quick public IPs:</span>
            {['8.8.8.8', '1.1.1.1', '9.9.9.9'].map((sampleIp) => (
              <button
                key={sampleIp}
                type="button"
                disabled={probing}
                onClick={() => handleProbeIp(sampleIp)}
                className="px-2 py-1 bg-slate-950 hover:bg-slate-800 text-cyan-300 border border-slate-700 rounded font-mono disabled:opacity-50"
              >
                {sampleIp}
              </button>
            ))}
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleProbeIp();
          }}
          className="flex flex-wrap items-center gap-2.5 text-xs"
        >
          <input
            type="text"
            value={probeIp}
            onChange={(e) => setProbeIp(e.target.value)}
            placeholder="Enter public IPv4 / IPv6 (e.g. 8.8.8.8)"
            className="flex-1 min-w-[210px] px-3 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-100 font-mono placeholder:text-slate-500"
          />
          <select
            value={probeAttackType}
            onChange={(e) => setProbeAttackType(e.target.value)}
            className="px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono"
          >
            <option value="SYN_FLOOD">SYN_FLOOD</option>
            <option value="UDP_FLOOD">UDP_FLOOD</option>
            <option value="HTTP_FLOOD">HTTP_FLOOD</option>
            <option value="DNS_AMPLIFICATION">DNS_AMPLIFICATION</option>
            <option value="PORT_SCAN">PORT_SCAN</option>
            <option value="BRUTE_FORCE">BRUTE_FORCE</option>
            <option value="MALWARE_C2">MALWARE_C2</option>
            <option value="BOTNET">BOTNET</option>
            <option value="SUSPICIOUS_ANOMALY">SUSPICIOUS_ANOMALY</option>
          </select>
          <select
            value={probeSeverity}
            onChange={(e) => setProbeSeverity(e.target.value)}
            className="px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono"
          >
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Moderate">Moderate</option>
            <option value="Low">Low</option>
          </select>
          <button
            type="submit"
            disabled={probing}
            className="px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold rounded transition-colors"
          >
            {probing ? 'Resolving...' : 'Geolocate & Plot'}
          </button>
        </form>

        {probeNotice && (
          <div
            className={`px-3 py-2 rounded text-xs border ${
              probeNotice.type === 'success'
                ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
                : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
            }`}
          >
            {probeNotice.text}
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center gap-3 text-xs">
        <span className="flex items-center gap-1.5 text-slate-400 font-semibold">
          <Filter className="w-3.5 h-3.5" /> Filters:
        </span>
        <select value={attackType} onChange={(e) => setAttackType(e.target.value)} className="px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono">
          <option value="ALL">All Attack Types</option>
          <option value="SYN_FLOOD">SYN_FLOOD</option>
          <option value="UDP_FLOOD">UDP_FLOOD</option>
          <option value="ICMP_FLOOD">ICMP_FLOOD</option>
          <option value="HTTP_FLOOD">HTTP_FLOOD</option>
          <option value="HTTPS_METADATA_ANOMALY">HTTPS_METADATA_ANOMALY</option>
          <option value="DNS_AMPLIFICATION">DNS_AMPLIFICATION</option>
          <option value="TCP_CONNECTION_EXHAUSTION">TCP_CONNECTION_EXHAUSTION</option>
          <option value="VOLUMETRIC_ATTACK">VOLUMETRIC_ATTACK</option>
          <option value="DISTRIBUTED_ATTACK">DISTRIBUTED_ATTACK</option>
          <option value="LOW_RATE_ATTACK">LOW_RATE_ATTACK</option>
          <option value="SUSPICIOUS_ANOMALY">SUSPICIOUS_ANOMALY</option>
          <option value="PORT_SCAN">PORT_SCAN</option>
          <option value="BRUTE_FORCE">BRUTE_FORCE</option>
          <option value="MALWARE_C2">MALWARE_C2</option>
          <option value="BOTNET">BOTNET</option>
          <option value="IP_SPOOFING">IP_SPOOFING</option>
          <option value="MALICIOUS_IP">MALICIOUS_IP</option>
        </select>

        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono">
          <option value="ALL">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Moderate">Moderate</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select value={country} onChange={(e) => setCountry(e.target.value)} className="px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono">
          <option value="ALL">All Countries</option>
          {countryDist.map((c) => (
            <option key={c.country} value={c.country}>{c.country} ({c.count})</option>
          ))}
        </select>

        <select
          value={originCategory}
          onChange={(e) => setOriginCategory(e.target.value)}
          className="px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono"
        >
          <option value="ALL">All Origins</option>
          <option value="LIVE_DETECTION">Live Detections Only</option>
          <option value="CONTROLLED_SIMULATION">Controlled Simulations</option>
          <option value="DATASET_RECORD">Dataset Records</option>
          <option value="MANUAL_PROBE">Manual IP Probes</option>
        </select>

        <select
          value={timeRange}
          onChange={(e) => setTimeRange(e.target.value as '5m' | '15m' | '1h' | '24h' | '7d')}
          className="px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200 font-mono"
        >
          <option value="5m">Last 5 Minutes</option>
          <option value="15m">Last 15 Minutes</option>
          <option value="1h">Last 1 Hour</option>
          <option value="24h">Last 24 Hours</option>
          <option value="7d">Last 7 Days</option>
        </select>
      </div>

      {/* Map + Country Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        <div className="lg:col-span-3 space-y-3">
          <AttackMapCanvas
            markers={markers}
            heightClass="h-[460px]"
            showHeatmap={showHeatmap}
            showClusters={showClusters}
            fitViewKey={fitViewKey}
          />
          <div className="p-3 bg-slate-900/70 border border-slate-800 rounded-lg text-xs text-slate-400 flex items-start gap-2">
            <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <span>{disclaimer || 'IP geolocation is approximate and does not identify an exact physical attacker location.'}</span>
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4 flex flex-col">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3 flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400" />
            <span>Country Distribution</span>
          </h2>
          <div className="space-y-2 flex-1 overflow-y-auto text-xs font-mono">
            {countryDist.length === 0 ? (
              <div className="text-slate-500 font-sans py-6 text-center">
                No public GeoIP attack origins resolved yet. Use the Geolocate &amp; Plot bar above, analyze an Orion 2026 flow CSV, or inspect a public IP event.
              </div>
            ) : (
              countryDist.map((c) => (
                <div key={c.country} className="flex items-center justify-between p-2 bg-slate-950 rounded border border-slate-800">
                  <span className="text-slate-200 truncate">{c.country}</span>
                  <span className="text-rose-400 font-bold">{c.count}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Distributed RL Source Clusters & IP Rotation Patterns */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Network className="w-4 h-4 text-purple-400" />
            <span>Distributed RL Source Clusters &amp; IP Rotation Patterns ({distributedClusters.length})</span>
          </h2>
          <span className="text-[11px] text-slate-400">
            Includes behavioral Double-DQN detections across rotating IPs and shared subnets (isolated simulations strictly tagged).
          </span>
        </div>

        {distributedClusters.length === 0 ? (
          <div className="text-xs text-slate-500 py-3">
            No distributed multi-IP clusters or rotation bursts recorded inside the selected time window.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {distributedClusters.map((c, idx) => (
              <div key={`${c.clusterId}-${c.timestamp}-${idx}`} className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-bold text-cyan-300 truncate">{c.pattern}</span>
                  {renderOriginBadge(c.originCategory)}
                </div>
                <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] font-mono text-slate-400">
                  <div>Unique IPs: <b className="text-slate-200">{c.uniqueSourceIps}</b></div>
                  <div>Top Subnet: <b className="text-slate-200">{c.topSubnet}</b></div>
                  <div>Rotation Vel: <b className="text-amber-300">{(c.ipRotationVelocity * 100).toFixed(0)}%</b></div>
                  <div>New IP Rate: <b className="text-slate-200">{(c.newIpArrivalRate * 100).toFixed(0)}%</b></div>
                  <div>Combined RPS: <b className="text-rose-300">{c.combinedRps.toFixed(1)}</b></div>
                  <div>RL Action: <b className="text-emerald-300">{c.selectedAction}</b></div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Mapped Attack Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Geolocated Public Attack Sources ({markers.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 text-[11px] uppercase">
                <th className="py-2.5 px-3">Origin</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Country / City</th>
                <th className="py-2.5 px-3">Latitude / Longitude</th>
                <th className="py-2.5 px-3">ISP / ASN</th>
                <th className="py-2.5 px-3">Attack Type</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {markers.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-slate-500 font-sans">
                    No public geolocation markers in current filter.
                  </td>
                </tr>
              ) : (
                markers.map((m, i) => (
                  <tr key={`${m.trafficId}-${i}`} className="hover:bg-slate-800/40">
                    <td className="py-2 px-3">{renderOriginBadge(m.originCategory)}</td>
                    <td className="py-2 px-3 text-cyan-300">{m.srcIp}</td>
                    <td className="py-2 px-3 text-slate-200">{m.city}, {m.country}</td>
                    <td className="py-2 px-3 text-slate-300">{m.latitude.toFixed(4)}, {m.longitude.toFixed(4)}</td>
                    <td className="py-2 px-3 text-slate-400">{m.isp} ({m.asn})</td>
                    <td className="py-2 px-3 text-rose-300">{m.attackType}</td>
                    <td className="py-2 px-3 text-amber-300">{m.severity}</td>
                    <td className="py-2 px-3 text-slate-400">{new Date(m.timestamp).toLocaleString()}</td>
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
