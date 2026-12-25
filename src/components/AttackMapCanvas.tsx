import React, { useEffect, useRef, useState } from 'react';
import L from 'leaflet';

export interface AttackMapMarker {
  trafficId: string;
  srcIp: string;
  country: string;
  countryCode: string;
  city: string;
  latitude: number;
  longitude: number;
  isp: string;
  asn: string;
  attackType: string;
  severity: string;
  timestamp: number;
  confidence: number;
  operatingMode?: string;
  originCategory?: 'LIVE_DETECTION' | 'CONTROLLED_SIMULATION' | 'DATASET_RECORD' | 'MANUAL_PROBE' | string;
  datasetSource?: string;
}

interface AttackMapCanvasProps {
  markers: AttackMapMarker[];
  heightClass?: string;
  showHeatmap: boolean;
  showClusters: boolean;
  fitViewKey?: string | number;
}

function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatOriginLabel(origin?: string): { label: string; color: string } {
  switch ((origin || '').toUpperCase()) {
    case 'LIVE_DETECTION':
      return { label: 'LIVE DETECTION', color: '#10b981' };
    case 'CONTROLLED_SIMULATION':
      return { label: 'CONTROLLED SIMULATION', color: '#a855f7' };
    case 'DATASET_RECORD':
      return { label: 'DATASET RECORD', color: '#38bdf8' };
    case 'MANUAL_PROBE':
      return { label: 'MANUAL IP PROBE', color: '#f59e0b' };
    default:
      return { label: 'VERIFIED EVENT', color: '#94a3b8' };
  }
}

function getSeverityColor(severity: string): string {
  const s = (severity || '').toLowerCase();
  if (s === 'critical' || s === 'high') return '#f43f5e';
  if (s === 'moderate' || s === 'medium') return '#f59e0b';
  if (s === 'low') return '#06b6d4';
  return '#38bdf8';
}

export const AttackMapCanvas: React.FC<AttackMapCanvasProps> = ({
  markers,
  heightClass = 'h-[460px]',
  showHeatmap,
  showClusters,
  fitViewKey = 'default',
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<L.Map | null>(null);
  const layerGroupRef = useRef<L.LayerGroup | null>(null);
  const lastFitKeyRef = useRef<string | number | null>(null);
  const hasAutoFitRef = useRef<boolean>(false);
  const [tileWarning, setTileWarning] = useState<string | null>(null);

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;

    const map = L.map(containerRef.current, {
      center: [22, 10],
      zoom: 2,
      minZoom: 2,
      worldCopyJump: true,
    });

    const osmLayer = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 18,
    });

    let tileErrors = 0;
    osmLayer.on('tileerror', () => {
      tileErrors += 1;
      if (tileErrors >= 3) {
        setTileWarning(
          'OpenStreetMap tiles could not load from this browser network (check firewall/ad-blocker or offline mode). Marker coordinates remain accurate.'
        );
      }
    });
    osmLayer.on('tileload', () => {
      setTileWarning(null);
    });

    osmLayer.addTo(map);

    const group = L.layerGroup().addTo(map);
    mapRef.current = map;
    layerGroupRef.current = group;

    // Ensure Leaflet recalculates tile grid after React/Flex/Grid mount
    const initTimer = setTimeout(() => {
      try {
        map.invalidateSize();
      } catch {}
    }, 150);

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined' && containerRef.current) {
      observer = new ResizeObserver(() => {
        try {
          map.invalidateSize();
        } catch {}
      });
      observer.observe(containerRef.current);
    }

    return () => {
      clearTimeout(initTimer);
      if (observer) observer.disconnect();
      map.remove();
      mapRef.current = null;
      layerGroupRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (lastFitKeyRef.current !== fitViewKey) {
      hasAutoFitRef.current = false;
      lastFitKeyRef.current = fitViewKey;
    }
  }, [fitViewKey]);

  useEffect(() => {
    const map = mapRef.current;
    const group = layerGroupRef.current;
    if (!map || !group) return;

    group.clearLayers();
    try {
      map.invalidateSize();
    } catch {}

    if (markers.length === 0) return;

    if (showHeatmap) {
      for (const m of markers) {
        const color = getSeverityColor(m.severity);
        L.circle([m.latitude, m.longitude], {
          radius: 180000,
          color: 'transparent',
          fillColor: color,
          fillOpacity: 0.18,
        }).addTo(group);
      }
    }

    if (showClusters) {
      const buckets = new Map<string, AttackMapMarker[]>();
      for (const m of markers) {
        const key = `${Math.round(m.latitude / 4) * 4},${Math.round(m.longitude / 4) * 4}`;
        const list = buckets.get(key) || [];
        list.push(m);
        buckets.set(key, list);
      }

      for (const list of buckets.values()) {
        if (list.length === 1) {
          const m = list[0];
          const color = getSeverityColor(m.severity);
          const circle = L.circleMarker([m.latitude, m.longitude], {
            radius: m.severity.toLowerCase() === 'high' || m.severity.toLowerCase() === 'critical' ? 8 : 6,
            color,
            fillColor: color,
            fillOpacity: 0.8,
            weight: 1.5,
          });
          circle.bindPopup(buildPopupHtml(m));
          circle.addTo(group);
        } else {
          const avgLat = list.reduce((s, x) => s + x.latitude, 0) / list.length;
          const avgLng = list.reduce((s, x) => s + x.longitude, 0) / list.length;
          const uniqueClusterIps = new Set(list.map((x) => x.srcIp)).size;
          const icon = L.divIcon({
            className: 'sentinel-cluster-icon',
            html: `<div style="background:#0f172a;border:2px solid #22d3ee;color:#f8fafc;width:30px;height:30px;border-radius:9999px;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;font-family:monospace;">${list.length}</div>`,
            iconSize: [30, 30],
            iconAnchor: [15, 15],
          });
          const clusterMarker = L.marker([avgLat, avgLng], { icon });
          const sample = list[0];
          const originBadge = formatOriginLabel(sample.originCategory);
          clusterMarker.bindPopup(
            `<div style="font-size:12px;line-height:1.45;">
              <div style="font-weight:700;color:#22d3ee;margin-bottom:4px;">Attack Source Cluster (${list.length} events · ${uniqueClusterIps} unique IPs)</div>
              <div><b>Primary Origin:</b> <span style="color:${originBadge.color};font-weight:700;">${escapeHtml(originBadge.label)}</span></div>
              <div><b>Country:</b> ${escapeHtml(sample.country)}</div>
              <div><b>Sample IP:</b> <span style="font-family:monospace;">${escapeHtml(sample.srcIp)}</span></div>
              <div><b>Top Type:</b> ${escapeHtml(sample.attackType)}</div>
              <div><b>Centroid Coords:</b> ${avgLat.toFixed(3)}, ${avgLng.toFixed(3)}</div>
            </div>`
          );
          clusterMarker.addTo(group);
        }
      }
    } else {
      for (const m of markers) {
        const color = getSeverityColor(m.severity);
        const circle = L.circleMarker([m.latitude, m.longitude], {
          radius: m.severity.toLowerCase() === 'high' || m.severity.toLowerCase() === 'critical' ? 8 : 6,
          color,
          fillColor: color,
          fillOpacity: 0.8,
          weight: 1.5,
        });
        circle.bindPopup(buildPopupHtml(m));
        circle.addTo(group);
      }
    }

    // Fit map view cleanly on first non-empty markers load or explicit filter change
    if (!hasAutoFitRef.current) {
      try {
        const bounds = L.latLngBounds(markers.map((m) => [m.latitude, m.longitude] as [number, number]));
        if (bounds.isValid()) {
          map.fitBounds(bounds, { padding: [45, 45], maxZoom: 5 });
          hasAutoFitRef.current = true;
        }
      } catch {}
    }
  }, [markers, showHeatmap, showClusters]);

  return (
    <div className="space-y-2">
      <div
        ref={containerRef}
        className={`w-full ${heightClass} min-h-[380px] rounded-lg border border-slate-800 z-0 relative`}
      />
      {tileWarning && (
        <div className="px-3 py-2 bg-amber-950/50 border border-amber-500/40 rounded text-[11px] text-amber-300">
          {tileWarning}
        </div>
      )}
    </div>
  );
};

function buildPopupHtml(m: AttackMapMarker): string {
  const origin = formatOriginLabel(m.originCategory);
  return `<div style="font-size:12px;line-height:1.45;min-width:225px;">
    <div style="font-weight:700;color:#f43f5e;margin-bottom:4px;">${escapeHtml(m.attackType)} (${escapeHtml(m.severity)})</div>
    <div><b>Source Attribution:</b> <span style="color:${origin.color};font-weight:700;">${escapeHtml(origin.label)}</span></div>
    <div><b>Source IP:</b> <span style="font-family:monospace;">${escapeHtml(m.srcIp)}</span></div>
    <div><b>Location:</b> ${escapeHtml(m.city)}, ${escapeHtml(m.country)}</div>
    <div><b>Lat / Lng:</b> <span style="font-family:monospace;">${Number(m.latitude).toFixed(4)}, ${Number(m.longitude).toFixed(4)}</span></div>
    <div><b>ISP / ASN:</b> ${escapeHtml(m.isp)} (${escapeHtml(m.asn)})</div>
    <div><b>Confidence:</b> ${(Number(m.confidence || 0) * 100).toFixed(1)}%</div>
    <div><b>Time:</b> ${escapeHtml(new Date(m.timestamp).toLocaleString())}</div>
  </div>`;
}
