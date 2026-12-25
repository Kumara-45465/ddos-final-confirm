import React from 'react';
import {
  LayoutDashboard,
  Activity,
  Crosshair,
  Database,
  Cpu,
  GitCompare,
  ShieldAlert,
  History,
  Bell,
  FileSpreadsheet,
  Sliders,
  ClipboardList,
  EyeOff,
  Fingerprint,
  Link2,
  Ban,
  GitBranch,
  ClipboardCheck,
  Users,
} from 'lucide-react';
import { motion } from 'motion/react';

export type NavTab =
  | 'dashboard'
  | 'monitoring'
  | 'distributed-rl'
  | 'detection'
  | 'dataset'
  | 'training'
  | 'comparison'
  | 'malicious-ips'
  | 'ip-masking'
  | 'ip-spoofing'
  | 'phishing'
  | 'firewall-defense'
  | 'logs'
  | 'alerts'
  | 'reports'
  | 'settings'
  | 'audit-logs'
  | 'incidents'
  | 'employees'
  // Employee console
  | 'blocked-ips'
  | 'history'
  | 'profile'
  | 'logout';

export interface NavGroup {
  title: string;
  items: { id: NavTab; label: string; icon: React.ReactNode; count?: string }[];
}

interface SidebarProps {
  currentTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  isSimulating: boolean;
  killedIpsCount?: number;
  /** Replaces the administrator navigation (used by the employee console). */
  groups?: NavGroup[];
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentTab,
  onSelectTab,
  isSimulating,
  killedIpsCount = 0,
  groups,
}) => {
  const adminGroups: NavGroup[] = [
    {
      title: 'DDoS & Traffic Detection',
      items: [
        { id: 'dashboard', label: 'Overview Dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
        {
          id: 'monitoring',
          label: 'Live Network Monitor',
          icon: <Activity className="w-4 h-4" />,
          count: isSimulating ? 'SIM' : undefined,
        },
        {
          id: 'distributed-rl',
          label: 'Adaptive Distributed RL',
          icon: <GitBranch className="w-4 h-4" />,
          count: 'DDQN',
        },
        { id: 'detection', label: 'DDoS Detection', icon: <Crosshair className="w-4 h-4" /> },
      ],
    },
    {
      title: 'Datasets & AI Models',
      items: [
        { id: 'dataset', label: 'Dataset Management', icon: <Database className="w-4 h-4" /> },
        { id: 'training', label: 'Model Training', icon: <Cpu className="w-4 h-4" /> },
        { id: 'comparison', label: 'AI Model Performance', icon: <GitCompare className="w-4 h-4" /> },
      ],
    },
    {
      title: 'Advanced Threat Modules',
      items: [
        { id: 'malicious-ips', label: 'Malicious IP Detection', icon: <Ban className="w-4 h-4" /> },
        { id: 'ip-masking', label: 'IP Masking & Privacy', icon: <EyeOff className="w-4 h-4" /> },
        { id: 'ip-spoofing', label: 'IP Spoofing Detection', icon: <Fingerprint className="w-4 h-4" /> },
        { id: 'phishing', label: 'Phishing URL Analysis', icon: <Link2 className="w-4 h-4" /> },
      ],
    },
    {
      title: 'Prevention & Intelligence',
      items: [
        {
          id: 'firewall-defense',
          label: 'Firewall Prevention',
          icon: <ShieldAlert className="w-4 h-4" />,
          count: killedIpsCount > 0 ? String(killedIpsCount) : undefined,
        },
        { id: 'logs', label: 'Prevention History', icon: <History className="w-4 h-4" /> },
      ],
    },
    {
      title: 'SOC Operations',
      items: [
        { id: 'alerts', label: 'Alerts & Investigation', icon: <Bell className="w-4 h-4" /> },
        { id: 'incidents', label: 'Incident Management', icon: <ClipboardCheck className="w-4 h-4" /> },
        { id: 'employees', label: 'Employee Management', icon: <Users className="w-4 h-4" /> },
        { id: 'reports', label: 'Reports (PDF & CSV)', icon: <FileSpreadsheet className="w-4 h-4" /> },
        { id: 'settings', label: 'System & Env Settings', icon: <Sliders className="w-4 h-4" /> },
        { id: 'audit-logs', label: 'Audit Logs', icon: <ClipboardList className="w-4 h-4" /> },
      ],
    },
  ];

  return (
    <aside className="w-64 bg-slate-900/75 border-r border-slate-800 flex flex-col justify-between shrink-0 h-[calc(100vh-4rem)] sticky top-16 select-none overflow-y-auto">
      <div className="p-3 space-y-4">
        {(groups || adminGroups).map((group) => (
          <div key={group.title} className="space-y-1">
            <div className="px-3 py-1 text-[10px] font-semibold text-slate-500 uppercase tracking-wider font-mono">
              {group.title}
            </div>
            {group.items.map((item) => {
              const isActive = currentTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onSelectTab(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={`nav-item relative w-full flex items-center justify-between px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                    isActive
                      ? 'text-cyan-200 border border-transparent font-semibold'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent'
                  }`}
                >
                  {isActive && (
                    <motion.span
                      layoutId="nav-active"
                      className="nav-active"
                      transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                    />
                  )}
                  <div className="relative flex items-center gap-2.5 truncate">
                    <span className={isActive ? 'text-cyan-400' : 'text-slate-500'}>
                      {item.icon}
                    </span>
                    <span className="truncate">{item.label}</span>
                  </div>
                  {item.count && (
                    <span className="relative px-1.5 py-0.5 text-[10px] font-mono font-bold bg-slate-800 text-slate-200 border border-slate-700 rounded">
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </div>

      <div className="p-3 border-t border-slate-800 bg-slate-950/60 text-[11px] text-slate-500">
        <div className="font-mono text-slate-400 font-semibold mb-0.5">Orion 2026 &amp; TSD-DDoS 2026</div>
        <div>18-feat Distributed DDQN + 21-feat RL/RF</div>
      </div>
    </aside>
  );
};
