import React, { useEffect, useState } from 'react';
import { FileSpreadsheet, Download, FileText, Filter, RefreshCw } from 'lucide-react';
import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';

/** Quotes a CSV cell and stops spreadsheet programs from treating text as a formula. */
const csvCell = (value: unknown) => {
  let text = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
};

const saveCsv = (name: string, headers: string[], rows: unknown[][]) => {
  const csv = [headers, ...rows].map((r) => r.map(csvCell).join(',')).join('\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `${name}-${Date.now()}.csv`;
  a.click();
  URL.revokeObjectURL(url);
};

const logDownload = (format: 'CSV' | 'PDF') => {
  fetch('/api/reports/download-log', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ format }),
  }).catch(() => {});
};

export const ReportsView: React.FC<{ employeeMode?: boolean }> = ({ employeeMode = false }) => {
  const [reportData, setReportData] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [attackType, setAttackType] = useState('ALL');
  const [severity, setSeverity] = useState('ALL');
  const [country, setCountry] = useState('ALL');

  const loadReport = async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      if (startDate) qs.set('startDate', String(new Date(startDate).getTime()));
      if (endDate) qs.set('endDate', String(new Date(endDate).getTime() + 86399999));
      if (attackType !== 'ALL') qs.set('attackType', attackType);
      if (severity !== 'ALL') qs.set('severity', severity);
      if (country !== 'ALL') qs.set('country', country);

      const res = await fetch(`/api/reports/data?${qs.toString()}`);
      if (res.ok) {
        setReportData(await res.json());
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadReport();
  }, [startDate, endDate, attackType, severity, country]);

  const countries: string[] = Array.from(
    new Set(
      (reportData?.events || [])
        .map((e: any) => e.geo?.country)
        .filter((c: any) => typeof c === 'string' && c.length > 0)
    )
  );

  const handleDownloadCSV = () => {
    if (!reportData) return;
    const headers = [
      'Timestamp', 'Mode', 'Model', 'Version', 'Source IP', 'Country', 'City',
      'Protocol', 'Attack Type', 'Severity', 'Confidence', 'RL Action', 'Actual Label', 'Prediction',
    ];
    const rows = (reportData.events || []).map((e: any) => [
      new Date(e.timestamp).toISOString(),
      e.operatingMode || 'MONITOR',
      e.modelType,
      e.modelVersion || 'untrained',
      e.srcIp || 'Unavailable',
      e.geo?.country || 'Unavailable',
      e.geo?.city || 'Location unavailable',
      e.protocolName || 'TCP',
      e.attackType || 'UNKNOWN',
      e.severityLevel || 'Normal',
      (e.confidence * 100).toFixed(1) + '%',
      e.recommendedResponse || e.firewallAction || 'MONITOR',
      e.actualLabel,
      e.prediction,
    ]);
    saveCsv('ddos-soc-report', headers, rows);
    logDownload('CSV');
  };

  const handleDownloadIncidents = () => {
    if (!reportData) return;
    saveCsv(
      'ddos-incident-report',
      ['Alert ID', 'Raised', 'Severity', 'Title', 'Source IP', 'Status', 'Actor ID', 'Actor', 'Action', 'Action Time', 'Note'],
      (reportData.incidents || []).flatMap((i: any) => {
        const base = [i.id, new Date(i.timestamp).toISOString(), i.severity, i.title, i.srcIp || 'Unavailable', i.status];
        const updates = (reportData.incidentUpdates || []).filter((u: any) => u.alertId === i.id);
        if (updates.length === 0) return [[...base, '', '', '', '', '']];
        return updates.map((u: any) => [
          ...base, u.employeeId, u.username,
          u.action === 'NOTE' ? 'NOTE' : `${u.fromStatus} to ${u.toStatus}`,
          new Date(u.timestamp).toISOString(), u.note,
        ]);
      })
    );
    logDownload('CSV');
  };

  const handleDownloadPDF = () => {
    if (!reportData) return;
    const doc = new jsPDF();
    doc.setFontSize(14);
    doc.text('AI-Enabled DDoS Detection & Prevention Report (DQN + RF)', 14, 16);
    doc.setFontSize(9);
    doc.text(
      `Generated: ${new Date(reportData.generatedAt).toLocaleString()} | Mode: ${reportData.operatingMode} | Active Model: ${reportData.activeModelType}`,
      14,
      23
    );
    doc.text(
      `Events Matched: ${reportData.totalRecords} | False Positives: ${reportData.falsePositivesCount}`,
      14,
      29
    );

    if (!employeeMode) autoTable(doc, {
      startY: 35,
      head: [['Dataset Source', 'File Name', 'Status', 'Records', 'SHA-256 Verified']],
      body: (reportData.datasets || []).map((d: any) => [
        d.datasetSource,
        d.fileName,
        d.status,
        String(d.recordCount),
        d.sha256Verified ? 'Yes' : 'N/A',
      ]),
      styles: { fontSize: 8 },
    });

    const afterDsY = employeeMode ? 35 : (doc as any).lastAutoTable.finalY + 8;
    if (!employeeMode) autoTable(doc, {
      startY: afterDsY,
      head: [['Model', 'Version', 'Dataset', 'Test Acc', 'Test F1', 'Test FPR', 'Active']],
      body: (reportData.modelVersions || []).slice(0, 8).map((v: any) => [
        v.modelType,
        v.versionTag,
        v.datasetSource,
        `${(v.testMetrics.accuracy * 100).toFixed(2)}%`,
        `${(v.testMetrics.f1Score * 100).toFixed(2)}%`,
        `${(v.testMetrics.fpr * 100).toFixed(2)}%`,
        v.isActive ? 'Yes' : 'No',
      ]),
      styles: { fontSize: 8 },
    });

    const afterModY = employeeMode ? 35 : (doc as any).lastAutoTable.finalY + 8;
    autoTable(doc, {
      startY: afterModY,
      head: [['Timestamp', 'Source IP', 'Geo Location', 'Attack Type', 'Severity', 'Conf', 'Response']],
      body: (reportData.events || []).slice(0, 40).map((e: any) => [
        new Date(e.timestamp).toLocaleTimeString(),
        e.srcIp || 'Unavailable',
        e.geo?.status === 'RESOLVED' ? `${e.geo.city}, ${e.geo.country}` : 'Unavailable',
        e.attackType || 'UNKNOWN',
        e.severityLevel || 'Normal',
        `${(e.confidence * 100).toFixed(0)}%`,
        e.recommendedResponse || e.firewallAction || 'MONITOR',
      ]),
      styles: { fontSize: 7 },
    });

    autoTable(doc, {
      startY: (doc as any).lastAutoTable.finalY + 8,
      head: [['Incident', 'Severity', 'Status', 'Last updated by', 'Latest note']],
      body: (reportData.incidents || []).slice(0, 60).map((i: any) => [
        i.title,
        i.severity,
        i.status,
        i.updatedByUsername ? `${i.updatedByUsername} (${i.updatedByEmployeeId})` : '-',
        (reportData.incidentUpdates || []).find((u: any) => u.alertId === i.id && u.note)?.note || '-',
      ]),
      styles: { fontSize: 7 },
    });

    doc.save(`ddos-soc-report-${Date.now()}.pdf`);
    logDownload('PDF');
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <FileSpreadsheet className="w-5 h-5 text-cyan-400" />
            <span>Downloadable SOC Reports (PDF &amp; CSV)</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            {employeeMode
              ? 'Exports attack classifications, GeoIP origins, false positives, prevention history and incident handling.'
              : 'Exports dataset provenance, model versions & evaluation results, attack classifications, GeoIP origins, false positives, firewall history and incidents.'}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={handleDownloadCSV}
            disabled={!reportData}
            className="flex items-center gap-1.5 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" /> Download CSV
          </button>
          <button
            onClick={handleDownloadIncidents}
            disabled={!reportData}
            className="flex items-center gap-1.5 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" /> Incidents CSV
          </button>
          <button
            onClick={handleDownloadPDF}
            disabled={!reportData}
            className="flex items-center gap-1.5 px-3.5 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-lg text-xs font-bold"
          >
            <FileText className="w-3.5 h-3.5" /> Download PDF Report
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4 grid grid-cols-1 sm:grid-cols-5 gap-3 text-xs font-mono">
        <div>
          <label className="text-slate-400 block mb-1 flex items-center gap-1"><Filter className="w-3 h-3" /> Start Date</label>
          <input type="date" value={startDate} onChange={(e) => setStartDate(e.target.value)} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
        </div>
        <div>
          <label className="text-slate-400 block mb-1">End Date</label>
          <input type="date" value={endDate} onChange={(e) => setEndDate(e.target.value)} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200" />
        </div>
        <div>
          <label className="text-slate-400 block mb-1">Attack Type</label>
          <select value={attackType} onChange={(e) => setAttackType(e.target.value)} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200">
            <option value="ALL">ALL</option>
            <option value="SYN_FLOOD">SYN_FLOOD</option>
            <option value="UDP_FLOOD">UDP_FLOOD</option>
            <option value="ICMP_FLOOD">ICMP_FLOOD</option>
            <option value="HTTP_FLOOD">HTTP_FLOOD</option>
            <option value="HTTPS_METADATA_ANOMALY">HTTPS_METADATA_ANOMALY</option>
            <option value="DNS_AMPLIFICATION">DNS_AMPLIFICATION</option>
            <option value="VOLUMETRIC_ATTACK">VOLUMETRIC_ATTACK</option>
          </select>
        </div>
        <div>
          <label className="text-slate-400 block mb-1">Severity</label>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200">
            <option value="ALL">ALL</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Moderate">Moderate</option>
            <option value="Low">Low</option>
            <option value="Normal">Normal</option>
          </select>
        </div>
        <div>
          <label className="text-slate-400 block mb-1">Country</label>
          <select value={country} onChange={(e) => setCountry(e.target.value)} className="w-full px-2.5 py-1.5 bg-slate-950 border border-slate-700 rounded text-slate-200">
            <option value="ALL">ALL</option>
            {countries.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </div>
      </div>

      {/* Report Summary Metrics */}
      {reportData && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 font-mono">
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-sans">Matched Events</div>
            <div className="text-2xl font-bold text-white mt-1">{reportData.totalRecords}</div>
          </div>
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-sans">False Positives</div>
            <div className="text-2xl font-bold text-amber-400 mt-1">{reportData.falsePositivesCount}</div>
          </div>
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-sans">{employeeMode ? 'Incidents' : 'Saved Model Checkpoints'}</div>
            <div className="text-2xl font-bold text-cyan-400 mt-1">{((employeeMode ? reportData.incidents : reportData.modelVersions) || []).length}</div>
          </div>
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400 font-sans">Prevention Log Entries</div>
            <div className="text-2xl font-bold text-rose-400 mt-1">{(reportData.firewallHistory || []).length}</div>
          </div>
        </div>
      )}

      {/* Preview Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Report Preview (Filtered Events)
          </h2>
          <button onClick={loadReport} className="text-xs text-cyan-400 flex items-center gap-1">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Reload
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Geo Location</th>
                <th className="py-2.5 px-3">Attack Type</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Conf</th>
                <th className="py-2.5 px-3">Response</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {!reportData || (reportData.events || []).length === 0 ? (
                <tr><td colSpan={7} className="py-8 text-center text-slate-500 font-sans">No events match current filters.</td></tr>
              ) : (
                reportData.events.slice(0, 50).map((e: any, idx: number) => (
                  <tr key={`${e.trafficId}-${idx}`} className="hover:bg-slate-800/30">
                    <td className="py-2 px-3 text-slate-400">{new Date(e.timestamp).toLocaleString()}</td>
                    <td className="py-2 px-3 text-cyan-300">{e.srcIp || 'Unavailable'}</td>
                    <td className="py-2 px-3 text-slate-300">
                      {e.geo?.status === 'RESOLVED' ? `${e.geo.city}, ${e.geo.country}${e.geo.provider === 'SIMULATED' ? ' (sim)' : ''}` : 'Location unavailable'}
                    </td>
                    <td className="py-2 px-3 text-rose-300">{e.attackType}</td>
                    <td className="py-2 px-3 text-amber-300">{e.severityLevel || 'Normal'}</td>
                    <td className="py-2 px-3 text-slate-200">{(e.confidence * 100).toFixed(1)}%</td>
                    <td className="py-2 px-3 text-emerald-300">{e.recommendedResponse || e.firewallAction}</td>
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
