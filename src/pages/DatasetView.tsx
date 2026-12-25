import React, { useState } from 'react';
import {
  Database,
  Upload,
  CheckCircle2,
  AlertTriangle,
  FileSpreadsheet,
  ShieldCheck,
  Clock,
  Layers,
  Info,
} from 'lucide-react';
import { DatasetDescriptor, NetworkFlowRecord } from '../ml/types.ts';

interface DatasetViewProps {
  datasetInfo: any;
  onUploadDataset: (file: File, datasetSource: 'ORION-2026' | 'TSD-DDoS-2026') => Promise<any>;
  onSelectDataset: (datasetId: string) => Promise<void>;
  onImportLocalOrion: (inputDir: string) => Promise<any>;
}

export const DatasetView: React.FC<DatasetViewProps> = ({
  datasetInfo,
  onUploadDataset,
  onSelectDataset,
  onImportLocalOrion,
}) => {
  const [uploadSource, setUploadSource] = useState<'ORION-2026' | 'TSD-DDoS-2026'>('ORION-2026');
  const [isUploading, setIsUploading] = useState(false);
  const [selectingId, setSelectingId] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploadStatus, setUploadStatus] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [inspectedDatasetId, setInspectedDatasetId] = useState<string | null>(null);
  const [localOrionPath, setLocalOrionPath] = useState('E:/oniondataset');

  const datasets: DatasetDescriptor[] = datasetInfo?.datasets || [];
  const activeDescriptor: DatasetDescriptor | null = datasetInfo?.activeDescriptor || null;
  const inspectedDescriptor =
    datasets.find((d) => d.id === inspectedDatasetId) || activeDescriptor || datasets[0] || null;

  const handleFile = async (file: File) => {
    try {
      setIsUploading(true);
      setUploadStatus(null);
      const res = await onUploadDataset(file, uploadSource);
      const count = res?.descriptors?.length || 1;
      setUploadStatus({
        type: 'success',
        text: `Validated and ingested ${count} file(s) from ${file.name} under ${uploadSource}.`,
      });
    } catch (err: any) {
      setUploadStatus({
        type: 'error',
        text: err?.message || 'Dataset validation failed.',
      });
    } finally {
      setIsUploading(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFile(e.dataTransfer.files[0]);
    }
  };

  const handleActivate = async (id: string) => {
    try {
      setSelectingId(id);
      await onSelectDataset(id);
      setInspectedDatasetId(id);
    } catch (err: any) {
      setUploadStatus({ type: 'error', text: err?.message || 'Failed to switch active dataset.' });
    } finally {
      setSelectingId(null);
    }
  };

  const formatBytes = (bytes: number) => {
    if (!bytes) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <h1 className="text-base font-bold text-white tracking-tight flex items-center gap-2">
          <Database className="w-5 h-5 text-cyan-400" />
          <span>Dataset Management (TSD-DDoS 2026 &amp; Orion 2026)</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Exclusive real-dataset pipeline supporting TSD-DDoS 2026 (5-second time-window TCP/SYN-Flood benchmarks) and Orion 2026 (flow-level CSV &amp; ZIP uploads). No synthetic dataset generators or legacy third-party datasets are used.
        </p>
      </div>

      {/* Upload Zone + Pipeline Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Upload Orion 2026 / TSD-DDoS 2026 CSV or ZIP */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Upload className="w-4 h-4 text-cyan-400" />
              <span>Upload CSV or ZIP Dataset (Up to 500 MB)</span>
            </h2>
            <select
              value={uploadSource}
              onChange={(e) => setUploadSource(e.target.value as 'ORION-2026' | 'TSD-DDoS-2026')}
              className="px-2.5 py-1 bg-slate-950 border border-slate-700 rounded text-xs font-mono text-cyan-300"
            >
              <option value="ORION-2026">Orion 2026</option>
              <option value="TSD-DDoS-2026">TSD-DDoS 2026</option>
            </select>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => !isUploading && document.getElementById('dataset-upload-input')?.click()}
            className={`border-2 border-dashed rounded-lg p-6 text-center cursor-pointer transition-colors ${
              dragActive
                ? 'border-cyan-400 bg-cyan-950/20'
                : 'border-slate-800 hover:border-slate-700 bg-slate-950/60'
            }`}
          >
            <input
              id="dataset-upload-input"
              type="file"
              accept=".csv,.zip"
              className="hidden"
              onChange={(e) => e.target.files?.[0] && handleFile(e.target.files[0])}
            />
            <FileSpreadsheet className="w-8 h-8 text-slate-500 mx-auto mb-2" />
            <div className="text-xs font-semibold text-slate-200">
              {isUploading ? 'Streaming, validating & extracting schema...' : 'Click or drop .csv or .zip dataset archive'}
            </div>
            <div className="text-[11px] text-slate-500 mt-1 font-mono">
              Detects missing cells, duplicates, invalid rows, class imbalance &amp; 21-feature mappings
            </div>
          </div>

          <div className="rounded border border-indigo-500/30 bg-indigo-950/20 p-3 space-y-2">
            <div className="text-xs font-semibold text-indigo-200">Import local Dataset Orion 2026 (.csv.zst)</div>
            <input
              value={localOrionPath}
              onChange={(e) => setLocalOrionPath(e.target.value)}
              className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-2 text-xs font-mono text-slate-200"
              placeholder="E:/oniondataset"
              aria-label="Local ORION dataset folder"
            />
            <button
              type="button"
              disabled={isUploading}
              onClick={async () => {
                try {
                  setIsUploading(true);
                  setUploadStatus(null);
                  const result = await onImportLocalOrion(localOrionPath.trim());
                  setUploadStatus({ type: 'success', text: `Imported ${result.descriptor.recordCount.toLocaleString()} sampled records from all five ORION days. Train ${result.trainCount.toLocaleString()} / validation ${result.valCount.toLocaleString()} / test ${result.testCount.toLocaleString()}.` });
                } catch (err: any) {
                  setUploadStatus({ type: 'error', text: err?.message || 'Local ORION import failed.' });
                } finally {
                  setIsUploading(false);
                }
              }}
              className="w-full rounded bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-3 py-2 text-xs font-semibold text-white"
            >
              {isUploading ? 'Streaming five ORION files…' : 'Import all 5 local ORION files'}
            </button>
            <p className="text-[10px] leading-relaxed text-slate-500">Reads compressed files sequentially with class-aware sampling (up to 2,000 rows per class per day). Requires Python package: zstandard. The full 2.8 GB archive is not loaded into RAM or extracted.</p>
          </div>

          {uploadStatus && (
            <div
              className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                uploadStatus.type === 'success'
                  ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
                  : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
              }`}
            >
              {uploadStatus.type === 'success' ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>{uploadStatus.text}</span>
            </div>
          )}
        </div>

        {/* Active Dataset Chronological Split & Provenance */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>Active Training Split &amp; Leak-Free Provenance</span>
          </h2>

          {datasetInfo ? (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono tabular-nums">
                <div className="p-3 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase">Total Valid</div>
                  <div className="text-lg font-bold text-white mt-0.5">{(datasetInfo.total || 0).toLocaleString()}</div>
                </div>
                <div className="p-3 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase">Train Split</div>
                  <div className="text-lg font-bold text-cyan-400 mt-0.5">{(datasetInfo.trainCount || 0).toLocaleString()}</div>
                </div>
                <div className="p-3 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase">Validation</div>
                  <div className="text-lg font-bold text-amber-400 mt-0.5">{(datasetInfo.valCount || 0).toLocaleString()}</div>
                </div>
                <div className="p-3 bg-slate-950 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase">Test Split</div>
                  <div className="text-lg font-bold text-emerald-400 mt-0.5">{(datasetInfo.testCount || 0).toLocaleString()}</div>
                </div>
              </div>

              <div className="p-3 bg-slate-950 rounded border border-slate-800 text-xs space-y-1.5">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-400">Active ID:</span>
                  <span className="text-cyan-300 font-semibold">{datasetInfo.activeDatasetId}</span>
                </div>
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-400">Class Balance (Normal / DDoS):</span>
                  <span className="text-slate-200">
                    {(datasetInfo.normalCount || 0).toLocaleString()} / {(datasetInfo.ddosCount || 0).toLocaleString()}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 pt-1 border-t border-slate-800 flex items-start gap-1.5">
                  <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                  <span>
                    Chronological time-ordered splits and paired official train/test files prevent temporal window leakage across attack campaigns. StandardScaler is fit strictly on the training split.
                  </span>
                </div>
              </div>
            </>
          ) : (
            <div className="text-xs text-slate-500 py-8 text-center">Loading active dataset metadata...</div>
          )}
        </div>
      </div>

      {/* Dataset Inventory Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400" />
            <span>Registered Dataset Files ({datasets.length})</span>
          </h2>
          <span className="text-[11px] font-mono text-slate-500">TSD-DDoS 2026 &amp; Orion 2026 Only</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/80 text-slate-400 font-mono text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-4">Dataset Source</th>
                <th className="py-2.5 px-4">File Name</th>
                <th className="py-2.5 px-4 text-right">Size</th>
                <th className="py-2.5 px-4 text-right">Records</th>
                <th className="py-2.5 px-4">Granularity</th>
                <th className="py-2.5 px-4">Labels / Classes</th>
                <th className="py-2.5 px-4">Integrity / Validation</th>
                <th className="py-2.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono tabular-nums">
              {datasets.map((d) => {
                const isActive = d.id === datasetInfo?.activeDatasetId;
                const isPending = d.status === 'PENDING_UPLOAD';
                return (
                  <tr
                    key={d.id}
                    onClick={() => setInspectedDatasetId(d.id)}
                    className={`cursor-pointer transition-colors ${
                      isActive ? 'bg-cyan-950/20' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="py-2.5 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          d.datasetSource === 'ORION-2026'
                            ? 'bg-indigo-950 text-indigo-300 border-indigo-500/40'
                            : 'bg-cyan-950 text-cyan-300 border-cyan-500/40'
                        }`}
                      >
                        {d.datasetSource}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-slate-200">
                      <div>{d.fileName}</div>
                      {d.taskType && (
                        <div className="text-[10px] text-slate-500">
                          {d.taskType} {d.splitRole ? `· ${d.splitRole}` : ''}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-4 text-right text-slate-400">{formatBytes(d.fileSizeBytes)}</td>
                    <td className="py-2.5 px-4 text-right text-white font-semibold">
                      {d.recordCount.toLocaleString()}
                    </td>
                    <td className="py-2.5 px-4 text-slate-400 text-[11px]">{d.validation.granularity}</td>
                    <td className="py-2.5 px-4 text-[11px] text-slate-300 max-w-[180px] truncate" title={d.attackCategories.join(', ')}>
                      {d.attackCategories.length > 0 ? d.attackCategories.join(', ') : 'None'}
                    </td>
                    <td className="py-2.5 px-4">
                      {isPending ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] bg-amber-950 text-amber-300 border border-amber-500/40">
                          <Clock className="w-3 h-3" /> PENDING_UPLOAD
                        </span>
                      ) : d.status === 'UNLABELED_ARCHIVE' ? (
                        <span className="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                          UNLABELED ARCHIVE
                        </span>
                      ) : (
                        <div className="space-y-0.5">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                              d.validation.valid
                                ? 'bg-emerald-950 text-emerald-300 border-emerald-500/40'
                                : 'bg-rose-950 text-rose-300 border-rose-500/40'
                            }`}
                          >
                            {d.validation.valid ? 'VALIDATED' : 'INVALID'}
                          </span>
                          {d.sha256Verified && (
                            <div className="text-[10px] text-emerald-400">SHA-256 Verified</div>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-4 text-right" onClick={(e) => e.stopPropagation()}>
                      {d.status === 'READY' && d.recordCount > 0 ? (
                        <button
                          onClick={() => handleActivate(d.id)}
                          disabled={isActive || selectingId === d.id}
                          className={`px-2.5 py-1 rounded text-[11px] font-semibold ${
                            isActive
                              ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                              : 'bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700'
                          }`}
                        >
                          {isActive ? 'Active' : selectingId === d.id ? 'Loading...' : 'Use Dataset'}
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-500">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Validation & 21-Feature Mapping Inspector */}
      {inspectedDescriptor && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Validation Diagnostics: {inspectedDescriptor.fileName}
            </h2>
            <div className="space-y-2 text-xs font-mono">
              <div className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                <span className="text-slate-400">Raw Rows</span>
                <span className="text-slate-200">{inspectedDescriptor.validation.totalRowsRaw.toLocaleString()}</span>
              </div>
              <div className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                <span className="text-slate-400">Valid Parsed Rows</span>
                <span className="text-emerald-400">{inspectedDescriptor.validation.validRowsParsed.toLocaleString()}</span>
              </div>
              <div className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                <span className="text-slate-400">Missing Cells</span>
                <span className="text-amber-300">{inspectedDescriptor.validation.missingValueCells}</span>
              </div>
              <div className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                <span className="text-slate-400">Duplicates Flagged</span>
                <span className="text-amber-300">{inspectedDescriptor.validation.duplicateRowsDetected}</span>
              </div>
              <div className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                <span className="text-slate-400">Invalid Rows Skipped</span>
                <span className="text-rose-400">{inspectedDescriptor.validation.invalidRowsSkipped}</span>
              </div>
              <div className="flex justify-between p-2 bg-slate-950 rounded border border-slate-800">
                <span className="text-slate-400">Imbalance Ratio</span>
                <span className="text-cyan-300">{inspectedDescriptor.validation.imbalanceRatio}:1</span>
              </div>
            </div>

            {inspectedDescriptor.validation.warnings.length > 0 && (
              <div className="p-3 bg-amber-950/20 border border-amber-500/30 rounded text-[11px] text-amber-200 space-y-1">
                {inspectedDescriptor.validation.warnings.map((w, i) => (
                  <div key={i}>• {w}</div>
                ))}
              </div>
            )}

            {inspectedDescriptor.validation.errors.length > 0 && (
              <div className="p-3 bg-rose-950/20 border border-rose-500/30 rounded text-[11px] text-rose-200 space-y-1">
                {inspectedDescriptor.validation.errors.map((err, i) => (
                  <div key={i}>• {err}</div>
                ))}
              </div>
            )}
          </div>

          <div className="lg:col-span-2 bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                21-Feature Provenance &amp; Mapping Audit
              </h2>
              <span className="text-[11px] font-mono text-slate-500">
                Columns: {inspectedDescriptor.columns.length}
              </span>
            </div>
            <div className="max-h-80 overflow-y-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-950 text-slate-400 text-[10px] uppercase sticky top-0 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-3">#</th>
                    <th className="py-2 px-3">Canonical Feature</th>
                    <th className="py-2 px-3">Source Column</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 px-3">Mapping Justification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {inspectedDescriptor.validation.featureMapping.map((m) => (
                    <tr key={m.targetFeatureIndex} className="hover:bg-slate-800/30">
                      <td className="py-1.5 px-3 text-slate-500">{m.targetFeatureIndex}</td>
                      <td className="py-1.5 px-3 text-slate-200">{m.targetFeatureName}</td>
                      <td className="py-1.5 px-3 text-cyan-300">{m.sourceColumn || 'null'}</td>
                      <td className="py-1.5 px-3">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                            m.mappingStatus === 'DIRECT'
                              ? 'bg-emerald-950 text-emerald-300 border border-emerald-500/40'
                              : m.mappingStatus === 'ENGINEERED'
                              ? 'bg-amber-950 text-amber-300 border border-amber-500/40'
                              : 'bg-slate-800 text-slate-400 border border-slate-700'
                          }`}
                        >
                          {m.mappingStatus}
                        </span>
                      </td>
                      <td className="py-1.5 px-3 font-sans text-[11px] text-slate-400">{m.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Sample Parsed Records Table */}
      {datasetInfo?.sampleRecords && datasetInfo.sampleRecords.length > 0 && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Parsed Feature Vectors Preview (First {datasetInfo.sampleRecords.length} Records)
            </h2>
            <span className="text-[11px] font-mono text-slate-500">Traceable to source CSV</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono tabular-nums">
              <thead>
                <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 text-[11px] uppercase">
                  <th className="py-2.5 px-3">Record ID</th>
                  <th className="py-2.5 px-3">Granularity</th>
                  <th className="py-2.5 px-3 text-right">Duration (μs)</th>
                  <th className="py-2.5 px-3 text-right">Fwd Pkts</th>
                  <th className="py-2.5 px-3 text-right">Packets/s</th>
                  <th className="py-2.5 px-3 text-right">SYN</th>
                  <th className="py-2.5 px-3 text-right">SYN-ACK</th>
                  <th className="py-2.5 px-3">Attack / Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {datasetInfo.sampleRecords.map((r: NetworkFlowRecord) => (
                  <tr key={r.id} className="hover:bg-slate-800/30">
                    <td className="py-2 px-3 text-slate-200">{r.id}</td>
                    <td className="py-2 px-3 text-slate-400">{r.granularity || 'TIME_WINDOW_5S'}</td>
                    <td className="py-2 px-3 text-right text-slate-300">{r.flowDuration.toLocaleString()}</td>
                    <td className="py-2 px-3 text-right text-slate-300">{r.totalFwdPackets}</td>
                    <td className="py-2 px-3 text-right text-cyan-300">{r.packetsPerSec.toFixed(2)}</td>
                    <td className="py-2 px-3 text-right text-amber-300">{r.tcpFlags?.syn ?? 0}</td>
                    <td className="py-2 px-3 text-right text-slate-300">{r.tcpFlags?.synAck ?? 0}</td>
                    <td className="py-2 px-3">
                      <span className={r.actualLabel === 1 ? 'text-rose-400 font-bold' : 'text-emerald-400 font-bold'}>
                        {r.attackType || (r.actualLabel === 1 ? 'DDOS' : 'BENIGN')} ({r.severityLevel || 'Normal'})
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
