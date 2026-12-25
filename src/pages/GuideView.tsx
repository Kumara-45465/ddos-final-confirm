import React from 'react';
import {
  BookOpen,
  CheckCircle2,
  Cpu,
  Layers,
  ShieldAlert,
  ArrowRight,
  GitBranch,
  Play,
  RotateCcw,
} from 'lucide-react';

interface GuideViewProps {
  onGoToTab: (tab: any) => void;
  onResetForDemo: () => void;
  onTrainStep: () => void;
}

export const GuideView: React.FC<GuideViewProps> = ({
  onGoToTab,
  onResetForDemo,
  onTrainStep,
}) => {
  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <h1 className="text-base font-bold text-white tracking-tight flex items-center gap-2">
          <BookOpen className="w-5 h-5 text-cyan-400" />
          <span>Engineering Project & Evaluation Guide</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Project Statement: &ldquo;Design and Development of an Adaptive AI-Enabled DDoS Detection System Using Reinforcement Learning&rdquo;
        </p>
      </div>

      {/* 10-Step Interactive Evaluation Walkthrough */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5">
        <div className="flex items-center justify-between mb-4 pb-3 border-b border-slate-800">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Prescribed 10-Step Live Demonstration Walkthrough
            </h2>
            <p className="text-xs text-slate-500">
              Follow this verified protocol during engineering project review or live defense.
            </p>
          </div>

          <button
            onClick={onResetForDemo}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 border border-slate-700 rounded-lg transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Agent to Step 1 (Untrained)</span>
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 1: Start Untrained</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Reset the agent weights to random initialization ($\epsilon = 1.0$) with zero experience in replay memory.
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 2: Stream Traffic</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Open the <strong>Live Simulation</strong> tab and stream 10–15 sessions. Observe random action exploration ($50\%$ accuracy).
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 3: Initial Predictions</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Point to the <strong>Detection Table</strong>: show initial inaccurate classifications and low policy confidence.
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 4: Consequence Feedback</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Demonstrate negative reward penalties ($-15$ for missed attack, $-5$ for false alarm) resulting in negative cumulative scores.
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 5: Train RL Agent</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Navigate to <strong>RL Training</strong> and execute 20–25 episodes. Point to the rising cumulative reward and loss convergence curves.
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 6: Re-test Traffic</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Stream more traffic: demonstrate accuracy jumping above $92\%+$ and positive cumulative rewards climbing steadily.
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 7: Updated Predictions</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Show calibrated Q-values in the <strong>Inspection Card</strong>, confirming the agent learned discriminating feature splits.
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 8: Shifting Distribution</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Transition the stream to <strong>Stage 2 (HTTP/Slowloris)</strong> and <strong>Stage 3 (Low-and-Slow)</strong> novel distributions.
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 9: Adaptive Penalty Tuning</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Show how the <strong>Adaptive Reward Engine</strong> detects elevated FNR and dynamically increases the penalty from $-15$ down to $-25$, forcing faster policy adaptation.
            </p>
          </div>

          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="font-mono text-cyan-400 font-bold block mb-1">Step 10: Comparative Verification</span>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Open <strong>Model Experiments</strong> to show the final side-by-side empirical benchmark verifying the research hypothesis.
            </p>
          </div>
        </div>
      </div>

      {/* Mathematical Architecture Overview */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>Deep Q-Network Mathematical Architecture</span>
          </h2>

          <div className="space-y-3 text-xs font-mono text-slate-400 leading-relaxed">
            <div className="p-3 bg-slate-950 rounded border border-slate-800">
              <span className="text-slate-200 block mb-1 font-bold">Bellman Target Equation:</span>
              <div className="text-cyan-400">
                y_i = r_i + γ · max_{'{a\'}'} Q(s&apos;_i, a&apos;; θ^-)
              </div>
            </div>

            <div className="p-3 bg-slate-950 rounded border border-slate-800">
              <span className="text-slate-200 block mb-1 font-bold">Mean Squared Bellman Error Loss:</span>
              <div className="text-cyan-400">
                L(θ) = (1 / |B|) · Σ (y_i - Q(s_i, a_i; θ))^2
              </div>
            </div>

            <div className="p-3 bg-slate-950 rounded border border-slate-800">
              <span className="text-slate-200 block mb-1 font-bold">Epsilon Decay Schedule:</span>
              <div className="text-cyan-400">
                ε_{'{t+1}'} = max(ε_{'{min}'}, ε_t · d)
              </div>
            </div>
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            <span>Reward Formulation & Consequence Calculus</span>
          </h2>

          <div className="space-y-3 text-xs font-mono text-slate-400 leading-relaxed">
            <div className="p-3 bg-slate-950 rounded border border-slate-800">
              <span className="text-slate-200 block mb-1 font-bold">Payoff Matrix:</span>
              <div className="text-emerald-400">R(True Positive - DDoS) = +10</div>
              <div className="text-emerald-400">R(True Negative - Normal) = +5</div>
              <div className="text-rose-400">P(False Positive - False Alarm) = -5</div>
              <div className="text-rose-400">P(False Negative - Missed DDoS) = -15</div>
            </div>

            <div className="p-3 bg-slate-950 rounded border border-slate-800">
              <span className="text-slate-200 block mb-1 font-bold">Adaptive Feedback Rule:</span>
              <div className="text-slate-300">
                If FNR_{'{recent}'} &gt; 12% → P_FN = max(P_{'{min}'}, P_FN - 2.0)
              </div>
              <div className="text-slate-300">
                If FPR_{'{recent}'} &gt; 12% → P_FP = max(P_{'{min}'}, P_FP - 1.0)
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
