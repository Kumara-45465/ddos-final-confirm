import React from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Activity,
  RotateCcw,
  Lock,
  LogOut,
  KeyRound,
  UserCheck,
} from 'lucide-react';
import { AuthStatusResponse, OperatingMode } from '../ml/types.ts';

interface HeaderProps {
  systemStatus: 'MONITORING' | 'ATTACK_DETECTED' | 'NORMAL_TRAFFIC';
  operatingMode: OperatingMode;
  firewallMode: string;
  cumulativeReward: number;
  activeModel: string;
  isSimulating: boolean;
  /** Omitted for roles that may not reset telemetry. */
  onReset?: () => void;
  authStatus?: AuthStatusResponse | null;
  onOpenLogin?: () => void;
  onLogout?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  systemStatus,
  operatingMode,
  firewallMode,
  cumulativeReward,
  activeModel,
  isSimulating,
  onReset,
  authStatus,
  onOpenLogin,
  onLogout,
}) => {
  const getStatusDisplay = () => {
    if (systemStatus === 'ATTACK_DETECTED') {
      return (
        <div className="flex items-center gap-2 attack-alarm px-3 py-1.5 bg-rose-950/70 border border-rose-500/40 text-rose-300 rounded-md">
          <ShieldAlert className="w-4 h-4 text-rose-400 animate-pulse" />
          <span className="text-xs font-semibold uppercase tracking-wider">
            Attack Detected
          </span>
        </div>
      );
    }
    if (systemStatus === 'NORMAL_TRAFFIC') {
      return (
        <div className="flex items-center gap-2 px-3 py-1.5 bg-emerald-950/60 border border-emerald-500/30 text-emerald-300 rounded-md">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          <span className="text-xs font-semibold uppercase tracking-wider">
            Normal Baseline
          </span>
        </div>
      );
    }
    return (
      <div className="flex items-center gap-2 px-3 py-1.5 bg-slate-800/80 border border-slate-700 text-cyan-300 rounded-md">
        <Activity className="w-4 h-4 text-cyan-400" />
        <span className="text-xs font-semibold uppercase tracking-wider">
          {operatingMode === 'SIMULATION' || isSimulating ? 'Replay Simulation' : 'Monitor Mode'}
        </span>
      </div>
    );
  };

  return (
    <header className="app-header h-16 px-6 bg-slate-900/80 backdrop-blur-xl border-b border-slate-800 flex items-center justify-between sticky top-0 z-30">
      {/* Zone 1: Wordmark & Operating/Firewall posture */}
      <div className="flex items-center gap-3">
        <div className="brand-mark w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
          <ShieldAlert className="w-4 h-4 text-cyan-400" />
        </div>
        <div>
          <div className="text-sm font-bold tracking-tight text-white">
            Adaptive DDoS Sentinel
          </div>
          <div className="text-[11px] text-slate-400 font-mono">
            Mode: <span className={operatingMode === 'SIMULATION' ? 'text-amber-300' : 'text-emerald-400'}>{operatingMode}</span>
            {' · '}FW: <span className={firewallMode === 'OS_ENFORCED' ? 'text-rose-400' : 'text-cyan-400'}>{firewallMode}</span>
          </div>
        </div>
      </div>

      {/* Zone 2: Status & Cumulative Reward */}
      <div className="flex items-center gap-3">
        {getStatusDisplay()}

        <div className="hidden md:flex items-center gap-2 px-3 py-1.5 bg-slate-950/80 border border-slate-800 rounded-md">
          <span className="text-xs text-slate-400">RL Reward</span>
          <span
            className={`font-mono text-xs font-bold tabular-nums ${
              cumulativeReward >= 0 ? 'text-emerald-400' : 'text-rose-400'
            }`}
          >
            {cumulativeReward > 0 ? `+${cumulativeReward.toFixed(1)}` : cumulativeReward.toFixed(1)}
          </span>
        </div>
      </div>

      {/* Zone 3: Active Model, Reset & Admin Session */}
      <div className="flex items-center gap-2.5">
        <div className="hidden xl:flex items-center gap-1.5 text-xs text-slate-400 font-mono mr-1">
          <span>Model:</span>
          <span className="text-cyan-400 font-semibold">{activeModel}</span>
        </div>

        {onReset && <button
          onClick={onReset}
          title="Reset telemetry counters"
          className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors"
        >
          <RotateCcw className="reset-icon w-3.5 h-3.5" />
          <span className="hidden sm:inline">Reset</span>
        </button>}

        {authStatus?.isAuthenticated ? (
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1.5 px-2.5 py-1.5 bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 rounded-md">
              <UserCheck className="w-3.5 h-3.5 text-emerald-400" />
              <span className="text-xs font-semibold font-mono">
                {authStatus.user?.username}
              </span>
              {authStatus.user && authStatus.user.role !== 'SUPER_ADMIN' && (
                <span className="text-[10px] font-mono text-slate-300 border-l border-emerald-500/30 pl-1.5">
                  {authStatus.user.role.replace(/_/g, ' ')}
                </span>
              )}
            </div>
            <button
              onClick={onLogout}
              className="flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-rose-300 hover:text-white bg-rose-950/60 hover:bg-rose-900 border border-rose-500/40 rounded-md transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Logout</span>
            </button>
          </div>
        ) : (
          <button
            onClick={onOpenLogin}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors cursor-pointer"
          >
            {authStatus?.setupRequired ? <KeyRound className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
            <span>{authStatus?.setupRequired ? 'Setup Admin' : 'Admin Login'}</span>
          </button>
        )}
      </div>
    </header>
  );
};
