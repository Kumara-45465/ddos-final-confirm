import React from 'react';
import { AnimatedNumber } from './AnimatedNumber.tsx';

interface StatCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon?: React.ReactNode;
  trend?: {
    label: string;
    isPositive?: boolean;
    neutral?: boolean;
  };
  accent?: 'cyan' | 'emerald' | 'rose' | 'amber' | 'blue';
}

export const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  subtitle,
  icon,
  trend,
  accent = 'cyan',
}) => {
  const accentText = {
    cyan: 'text-cyan-400',
    emerald: 'text-emerald-400',
    rose: 'text-rose-400',
    amber: 'text-amber-400',
    blue: 'text-blue-400',
  };

  return (
    <div
      className="stat-card bg-slate-900/75 border border-slate-800 rounded-lg p-4 flex flex-col justify-between"
      onPointerMove={(e) => {
        const box = e.currentTarget.getBoundingClientRect();
        e.currentTarget.style.setProperty('--mx', `${e.clientX - box.left}px`);
        e.currentTarget.style.setProperty('--my', `${e.clientY - box.top}px`);
      }}
    >
      <div className="flex items-start justify-between">
        <span className="text-xs font-medium text-slate-400">{title}</span>
        {icon && <span className={accentText[accent]}>{icon}</span>}
      </div>

      <div className="mt-2.5">
        <div className="text-2xl font-bold font-mono tracking-tight text-white tabular-nums">
          <AnimatedNumber value={value} />
        </div>
        {subtitle && (
          <div className="text-xs text-slate-500 mt-1 font-mono truncate">{subtitle}</div>
        )}
      </div>

      {trend && (
        <div className="mt-3 pt-2.5 border-t border-slate-800/80 flex items-center justify-between text-xs">
          <span className="text-slate-500">Status</span>
          <span
            className={`font-mono font-medium tabular-nums ${
              trend.neutral
                ? 'text-slate-400'
                : trend.isPositive
                ? 'text-emerald-400'
                : 'text-rose-400'
            }`}
          >
            {trend.label}
          </span>
        </div>
      )}
    </div>
  );
};
