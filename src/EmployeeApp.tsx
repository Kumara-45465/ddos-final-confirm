/** Restricted console for SECURITY_OPERATOR and ANALYST accounts. It only calls read and incident APIs. */
import React, { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Activity, Ban, Bell, ClipboardCheck, Crosshair, FileSpreadsheet, History,
  LayoutDashboard, LogOut, ShieldAlert, UserCircle, X,
} from 'lucide-react';
import { api } from './api.ts';
import { AmbientBackground } from './components/AmbientBackground.tsx';
import { Header } from './components/Header.tsx';
import { PasswordForm } from './components/PasswordForm.tsx';
import { Sidebar, NavGroup, NavTab } from './components/Sidebar.tsx';
import { AlertsView } from './pages/AlertsView.tsx';
import { DashboardView } from './pages/DashboardView.tsx';
import { DetectionView } from './pages/DetectionView.tsx';
import { IncidentsView } from './pages/IncidentsView.tsx';
import { MonitoringView } from './pages/MonitoringView.tsx';
import { ProfileView } from './pages/ProfileView.tsx';
import { ReportsView } from './pages/ReportsView.tsx';
import { AttackHistoryView, BlockedIpsView, MaliciousSourcesView } from './pages/ThreatReadOnlyViews.tsx';
import { AuthStatusResponse, Incident } from './ml/types.ts';

const icon = (Icon: typeof Activity) => <Icon className="w-4 h-4" />;

const EmployeeConsole: React.FC<{ authStatus: AuthStatusResponse; onLogout: () => void }> = ({ authStatus, onLogout }) => {
  const [tab, setTab] = useState<NavTab>('dashboard');
  const [live, setLive] = useState<any>(null);
  const [summary, setSummary] = useState<any>(null);
  const [newCount, setNewCount] = useState(0);
  const [toast, setToast] = useState<Incident | null>(null);
  const [incidentId, setIncidentId] = useState<string | null>(null);
  const seen = useRef<Set<string> | null>(null);

  useEffect(() => {
    const poll = (url: string, set: (d: any) => void, ms: number) => {
      const load = () => api(url).then(set).catch(() => {});
      load();
      return setInterval(load, ms);
    };
    const timers = [
      poll('/api/simulation/status', setLive, 1000),
      poll('/api/dashboard/stats', setSummary, 3000),
      poll('/api/incidents?status=NEW&limit=100', (d: { incidents: Incident[] }) => {
        const fresh = seen.current ? d.incidents.filter((i) => !seen.current!.has(i.id)) : [];
        if (!seen.current) seen.current = new Set();
        d.incidents.forEach((i) => seen.current!.add(i.id));
        setNewCount(d.incidents.length);
        if (fresh.length) setToast(fresh[0]);
      }, 3000),
    ];
    return () => timers.forEach(clearInterval);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const id = setTimeout(() => setToast(null), 8000);
    return () => clearTimeout(id);
  }, [toast]);

  const openIncident = (id: string) => {
    setIncidentId(id);
    setTab('incidents');
    setToast(null);
  };

  const detections = live?.recentDetections || [];
  const operatingMode = live?.operatingMode || summary?.operatingMode || 'MONITOR';
  const activeModel = live?.activeModelType || 'DQN_ADAPTIVE';
  const isSimulating = Boolean(live?.isRunning);

  const t = live?.isRunning ? live.trafficStats : null;
  const ratio = (a: number, b: number) => (b > 0 ? a / b : 0);
  const stats = {
    totalTraffic: t?.total ?? summary?.totalTraffic ?? 0,
    totalNormal: t?.normal ?? summary?.totalNormal ?? 0,
    totalDDoS: t?.ddos ?? summary?.totalDDoS ?? 0,
    accuracy: t ? ratio(t.tp + t.tn, t.total) : summary?.accuracy ?? 0,
    precision: t ? ratio(t.tp, t.tp + t.fp) : summary?.precision ?? 0,
    recall: t ? ratio(t.tp, t.tp + t.fn) : summary?.recall ?? 0,
    f1Score: summary?.f1Score ?? 0,
    fpr: t ? ratio(t.fp, t.fp + t.tn) : summary?.fpr ?? 0,
    fnr: t ? ratio(t.fn, t.tp + t.fn) : summary?.fnr ?? 0,
    cumulativeReward: live?.cumulativeReward ?? summary?.cumulativeReward ?? 0,
  };

  const groups: NavGroup[] = [
    {
      title: 'Monitoring',
      items: [
        { id: 'dashboard', label: 'Security Overview', icon: icon(LayoutDashboard) },
        { id: 'monitoring', label: 'Live Network Monitor', icon: icon(Activity), count: isSimulating ? 'SIM' : undefined },
        { id: 'detection', label: 'DDoS Detection', icon: icon(Crosshair) },
        { id: 'malicious-ips', label: 'Malicious IPs', icon: icon(Ban) },
        { id: 'blocked-ips', label: 'Blocked IPs', icon: icon(ShieldAlert) },
      ],
    },
    {
      title: 'Response',
      items: [
        { id: 'alerts', label: 'Security Alerts', icon: icon(Bell), count: newCount ? String(newCount) : undefined },
        { id: 'incidents', label: 'Incident Management', icon: icon(ClipboardCheck) },
        { id: 'history', label: 'Attack History', icon: icon(History) },
        { id: 'reports', label: 'Security Reports', icon: icon(FileSpreadsheet) },
      ],
    },
    {
      title: 'Account',
      items: [
        { id: 'profile', label: 'My Profile', icon: icon(UserCircle) },
        { id: 'logout', label: 'Logout', icon: icon(LogOut) },
      ],
    },
  ];

  const noop = () => {};

  return (
    <div className="min-h-screen text-slate-100 flex flex-col font-sans">
      <AmbientBackground />
      <Header
        systemStatus={live?.lastStatus || 'MONITORING'}
        operatingMode={operatingMode}
        firewallMode={live?.firewallMode || 'MONITOR'}
        cumulativeReward={stats.cumulativeReward}
        activeModel={activeModel}
        isSimulating={isSimulating}
        authStatus={authStatus}
        onLogout={onLogout}
      />
      <div className="flex-1 flex max-w-[1720px] w-full mx-auto">
        <Sidebar
          groups={groups}
          currentTab={tab}
          onSelectTab={(next) => {
            if (next === 'logout') return onLogout();
            setIncidentId(null);
            setTab(next);
          }}
          isSimulating={isSimulating}
        />
        <main className="flex-1 min-w-0 p-6 overflow-y-auto overflow-x-hidden max-h-[calc(100vh-4rem)]">
          <AnimatePresence mode="wait">
            <motion.div
              key={tab}
              className="page-enter"
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10, transition: { duration: 0.14 } }}
              transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
            >
              {tab === 'dashboard' && (
                <DashboardView readOnly stats={stats} dashboardExtra={summary} operatingMode={operatingMode} isSimulating={isSimulating} activeModel={activeModel} recentDetections={detections} />
              )}
              {tab === 'monitoring' && (
                <MonitoringView readOnly operatingMode={operatingMode} isSimulating={isSimulating} speedMs={live?.speedMs || 400} activeModel={activeModel} recentDetections={detections} />
              )}
              {tab === 'detection' && <DetectionView readOnly detections={detections} activeModel={activeModel} />}
              {tab === 'malicious-ips' && <MaliciousSourcesView />}
              {tab === 'blocked-ips' && <BlockedIpsView />}
              {tab === 'alerts' && <AlertsView employeeMode onInvestigate={openIncident} onRequireAdmin={noop} />}
              {tab === 'incidents' && <IncidentsView selectedId={incidentId} />}
              {tab === 'history' && <AttackHistoryView />}
              {tab === 'reports' && <ReportsView employeeMode />}
              {tab === 'profile' && <ProfileView user={authStatus.user!} />}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <AnimatePresence>
        {toast && (
          <motion.div
            role="alert"
            initial={{ opacity: 0, x: 80 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: 80 }}
            className="fixed bottom-5 right-5 z-40 w-80 p-4 rounded-lg bg-slate-900 border border-rose-500/50 shadow-2xl text-xs"
          >
            <div className="flex items-start justify-between gap-2">
              <span className="font-bold text-rose-300">New security alert · {toast.severity}</span>
              <button onClick={() => setToast(null)} aria-label="Dismiss"><X className="w-4 h-4 text-slate-400" /></button>
            </div>
            <p className="mt-1 text-slate-200">{toast.title}</p>
            <button onClick={() => openIncident(toast.id)} className="mt-2 text-cyan-300 font-semibold">Open incident →</button>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
};

export const EmployeeApp: React.FC<{ authStatus: AuthStatusResponse; onLogout: () => void }> = (props) => {
  if (!props.authStatus.mustChangePassword) return <EmployeeConsole {...props} />;
  return (
    <div className="min-h-screen text-slate-100 font-sans flex items-center justify-center p-4">
      <AmbientBackground />
      <motion.div
        initial={{ opacity: 0, y: 30, scale: 0.96 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        className="login-card relative w-full max-w-md bg-slate-900/90 backdrop-blur-xl border border-slate-700 rounded-xl shadow-2xl p-6"
      >
        <h1 className="text-base font-bold text-white">Set your own password</h1>
        <p className="text-xs text-slate-400 mt-1 mb-4">
          Welcome, {props.authStatus.user?.displayName}. Replace your temporary password to continue, then sign in again.
        </p>
        <PasswordForm currentLabel="Temporary password" />
        <button onClick={props.onLogout} className="mt-4 text-xs text-slate-400 hover:text-slate-200">Sign out</button>
      </motion.div>
    </div>
  );
};
