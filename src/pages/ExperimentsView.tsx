import React, { useState, useEffect } from 'react';
import {
  GitCompare,
  Download,
  Play,
  RefreshCw,
  Award,
  CheckCircle,
  TrendingUp,
  BarChart,
  Layers,
  Sparkles,
  ShieldCheck,
} from 'lucide-react';
import { ModelComparisonResult } from '../ml/types.ts';

export const ExperimentsView: React.FC = () => {
  const [comparisons, setComparisons] = useState<ModelComparisonResult[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [evaluating, setEvaluating] = useState<boolean>(false);
  const [sampleCount, setSampleCount] = useState<number>(0);

  const fetchExperiments = async () => {
    try {
      const res = await fetch('/api/model-comparison');
      if (res.ok) {
        const data = await res.json();
        setComparisons(data.results || []);
        setSampleCount(data.totalTestSamples || 0);
      }
    } catch (e) {
      console.error('Error fetching experiments:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchExperiments();
  }, []);

  const handleRunEvaluation = async () => {
    setEvaluating(true);
    try {
      await fetchExperiments();
    } finally {
      setEvaluating(false);
    }
  };

  const exportCSV = () => {
    if (comparisons.length === 0) return;
    const rf = comparisons.find((c) => c.modelType === 'RANDOM_FOREST');
    const adaptive = comparisons.find((c) => c.modelType === 'DQN_ADAPTIVE');
    const standard = comparisons.find((c) => c.modelType === 'DQN_STANDARD');

    const headers = [
      'Stage',
      'Stage Description',
      'Random Forest Accuracy',
      'Random Forest Recall',
      'Standard DQN Accuracy',
      'Standard DQN Recall',
      'Adaptive Model Accuracy',
      'Adaptive Model Recall',
      'Adaptive FNR',
      'Adaptive Avg Reward',
    ];

    const stages = [
      { id: 0, name: 'Stage 0: Normal Traffic Baseline' },
      { id: 1, name: 'Stage 1: Volumetric DDoS (SYN/UDP Flood)' },
      { id: 2, name: 'Stage 2: Low-Rate / App-Layer (Slowloris/HTTP)' },
      { id: 3, name: 'Stage 3: Amplification Attacks (DNS/NTP Amp)' },
      { id: 4, name: 'Stage 4: Distribution-Shift / Held-Out Evasive' },
    ];

    const rows = stages.map((stg) => {
      const rfStage = rf?.stageBreakdown.find((s) => s.stage === stg.id);
      const stdStage = standard?.stageBreakdown.find((s) => s.stage === stg.id);
      const adaptStage = adaptive?.stageBreakdown.find((s) => s.stage === stg.id);

      const rfAcc = rfStage ? (rfStage.accuracy * 100).toFixed(2) + '%' : 'N/A';
      const rfRec = rfStage ? (rfStage.recall * 100).toFixed(2) + '%' : 'N/A';
      const stdAcc = stdStage ? (stdStage.accuracy * 100).toFixed(2) + '%' : 'N/A';
      const stdRec = stdStage ? (stdStage.recall * 100).toFixed(2) + '%' : 'N/A';
      const adaptAcc = adaptStage ? (adaptStage.accuracy * 100).toFixed(2) + '%' : 'N/A';
      const adaptRec = adaptStage ? (adaptStage.recall * 100).toFixed(2) + '%' : 'N/A';
      const adaptFnr = adaptStage ? ((1 - adaptStage.recall) * 100).toFixed(2) + '%' : 'N/A';
      const adaptRew = adaptStage ? adaptStage.avgReward.toFixed(2) : 'N/A';

      return [
        stg.id,
        `"${stg.name}"`,
        rfAcc,
        rfRec,
        stdAcc,
        stdRec,
        adaptAcc,
        adaptRec,
        adaptFnr,
        adaptRew,
      ];
    });

    const csvContent =
      'data:text/csv;charset=utf-8,' +
      [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');

    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `ddos_adaptive_stages_experiment_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const rfModel = comparisons.find((c) => c.modelType === 'RANDOM_FOREST');
  const dqnAdaptiveModel = comparisons.find((c) => c.modelType === 'DQN_ADAPTIVE');
  const dqnStandardModel = comparisons.find((c) => c.modelType === 'DQN_STANDARD');

  const stageDescriptions = [
    {
      stage: 0,
      title: 'Stage 0: Normal Traffic Baseline',
      desc: '100% Benign flows (Web browsing, API, Video streaming, DNS queries). Zero malicious packets.',
    },
    {
      stage: 1,
      title: 'Stage 1: Volumetric DDoS Patterns',
      desc: 'High packet-per-second volumetric saturation: TCP SYN Flood and raw UDP floods.',
    },
    {
      stage: 2,
      title: 'Stage 2: Low-Rate / Application-Style',
      desc: 'Low-bandwidth, persistent socket exhaustion: Slowloris and repetitive HTTP GET/POST attacks.',
    },
    {
      stage: 3,
      title: 'Stage 3: Amplification-Style Traffic',
      desc: 'High asymmetry reflector attacks: DNS and NTP monlist amplification (response 50x-100x larger).',
    },
    {
      stage: 4,
      title: 'Stage 4: Distribution-Shift / Held-Out Patterns',
      desc: 'Previously unseen distribution shifts: Multi-vector pulsing DDoS with randomized inter-arrival rates.',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-5 rounded-xl border border-slate-800">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-cyan-500/10 border border-cyan-500/30 rounded-lg text-cyan-400">
              <GitCompare className="w-6 h-6" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-slate-100 flex items-center gap-2">
                Multi-Stage Empirical Research Experiments
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950 text-cyan-400 border border-cyan-800">
                  STAGE 0 TO STAGE 4
                </span>
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Empirical comparative evaluation between Conventional Random Forest and Adaptive RL (DQN) with dynamic reward scaling
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={exportCSV}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs rounded-lg border border-slate-700 transition"
          >
            <Download className="w-3.5 h-3.5" />
            Export Experiment CSV
          </button>
          <button
            onClick={handleRunEvaluation}
            disabled={evaluating}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs rounded-lg transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${evaluating ? 'animate-spin' : ''}`} />
            {evaluating ? 'Evaluating...' : 'Re-Run Evaluation'}
          </button>
        </div>
      </div>

      {/* Overview Metric Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-slate-900/50 p-4 rounded-xl border border-slate-800">
          <div className="text-xs text-slate-400 font-medium">Model A: Random Forest (Baseline)</div>
          <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">
            {rfModel ? `${(rfModel.metrics.accuracy * 100).toFixed(1)}%` : '--'}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Recall: {rfModel ? `${(rfModel.metrics.recall * 100).toFixed(1)}%` : '--'} | FNR: {rfModel ? `${(rfModel.metrics.fnr * 100).toFixed(1)}%` : '--'}
          </div>
        </div>

        <div className="bg-slate-900/50 p-4 rounded-xl border border-slate-800">
          <div className="text-xs text-slate-400 font-medium">Model B: Adaptive RL / DQN (Proposed)</div>
          <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">
            {dqnAdaptiveModel ? `${(dqnAdaptiveModel.metrics.accuracy * 100).toFixed(1)}%` : '--'}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Recall: {dqnAdaptiveModel ? `${(dqnAdaptiveModel.metrics.recall * 100).toFixed(1)}%` : '--'} | FNR: {dqnAdaptiveModel ? `${(dqnAdaptiveModel.metrics.fnr * 100).toFixed(1)}%` : '--'}
          </div>
        </div>

        <div className="bg-slate-900/50 p-4 rounded-xl border border-slate-800">
          <div className="text-xs text-slate-400 font-medium">Adaptive FNR Advantage</div>
          <div className="text-2xl font-bold font-mono text-amber-400 mt-1">
            {rfModel && dqnAdaptiveModel
              ? `${Math.max(0, (rfModel.metrics.fnr - dqnAdaptiveModel.metrics.fnr) * 100).toFixed(1)}% lower FNR`
              : '--'}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Dynamic penalty prevents catastrophic missed attacks
          </div>
        </div>
      </div>

      {/* Stage-by-Stage Empirical Comparison Table */}
      <div className="bg-slate-900/60 rounded-xl border border-slate-800 overflow-hidden">
        <div className="p-4 bg-slate-950/80 border-b border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400" />
            Empirical Results Across 5 Attack Stages (Actual Model Predictions)
          </h3>
          <span className="text-xs text-slate-400 font-mono">
            Evaluated on {sampleCount} held-out test flows
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/90 text-slate-400 text-[11px] uppercase tracking-wider border-b border-slate-800">
              <tr>
                <th className="px-4 py-3">Attack Stage</th>
                <th className="px-4 py-3 text-right">RF Accuracy</th>
                <th className="px-4 py-3 text-right">RF Recall</th>
                <th className="px-4 py-3 text-right">Adaptive Accuracy</th>
                <th className="px-4 py-3 text-right">Adaptive Recall</th>
                <th className="px-4 py-3 text-right">Adaptive FNR</th>
                <th className="px-4 py-3 text-right">Avg Reward</th>
                <th className="px-4 py-3 text-center">Adaptive Margin</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {loading ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                    Running stage-by-stage empirical evaluation...
                  </td>
                </tr>
              ) : (
                stageDescriptions.map((desc) => {
                  const rfStg = rfModel?.stageBreakdown.find((s) => s.stage === desc.stage);
                  const adaptStg = dqnAdaptiveModel?.stageBreakdown.find((s) => s.stage === desc.stage);

                  const rfAcc = rfStg ? (rfStg.accuracy * 100).toFixed(1) + '%' : '--';
                  const rfRec = rfStg ? (rfStg.recall * 100).toFixed(1) + '%' : '--';
                  const adaptAcc = adaptStg ? (adaptStg.accuracy * 100).toFixed(1) + '%' : '--';
                  const adaptRec = adaptStg ? (adaptStg.recall * 100).toFixed(1) + '%' : '--';
                  const adaptFnr = adaptStg ? ((1 - adaptStg.recall) * 100).toFixed(1) + '%' : '--';
                  const avgRew = adaptStg ? adaptStg.avgReward.toFixed(2) : '--';

                  const margin =
                    rfStg && adaptStg
                      ? ((adaptStg.accuracy - rfStg.accuracy) * 100).toFixed(1)
                      : '0.0';

                  const isPositive = parseFloat(margin) >= 0;

                  return (
                    <tr key={desc.stage} className="hover:bg-slate-800/30 transition">
                      <td className="px-4 py-3.5">
                        <div className="font-sans font-bold text-slate-200">{desc.title}</div>
                        <div className="font-sans text-[11px] text-slate-500 mt-0.5">{desc.desc}</div>
                      </td>
                      <td className="px-4 py-3.5 text-right text-slate-300">{rfAcc}</td>
                      <td className="px-4 py-3.5 text-right text-slate-300">{rfRec}</td>
                      <td className="px-4 py-3.5 text-right text-emerald-400 font-bold">{adaptAcc}</td>
                      <td className="px-4 py-3.5 text-right text-emerald-400 font-bold">{adaptRec}</td>
                      <td className="px-4 py-3.5 text-right text-rose-400 font-bold">{adaptFnr}</td>
                      <td className="px-4 py-3.5 text-right text-amber-400 font-bold">{avgRew}</td>
                      <td className="px-4 py-3.5 text-center">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            isPositive
                              ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
                              : 'bg-rose-500/20 text-rose-400 border border-rose-500/40'
                          }`}
                        >
                          {isPositive ? `+${margin}%` : `${margin}%`}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
