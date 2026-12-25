import React, { useState, useEffect, useCallback } from 'react';
import { AnimatePresence, MotionConfig, motion } from 'motion/react';
import { AmbientBackground } from './components/AmbientBackground.tsx';
import { Header } from './components/Header.tsx';
import { Sidebar, NavTab } from './components/Sidebar.tsx';
import { AdminLoginModal } from './components/AdminLoginModal.tsx';
import { DashboardView } from './pages/DashboardView.tsx';
import { MonitoringView } from './pages/MonitoringView.tsx';
import { DetectionView } from './pages/DetectionView.tsx';
import { DatasetView } from './pages/DatasetView.tsx';
import { TrainingView } from './pages/TrainingView.tsx';
import { ComparisonView } from './pages/ComparisonView.tsx';
import { FirewallDefenseView } from './pages/FirewallDefenseView.tsx';
import { LogsView } from './pages/LogsView.tsx';
import { AlertsView } from './pages/AlertsView.tsx';
import { ReportsView } from './pages/ReportsView.tsx';
import { SettingsView } from './pages/SettingsView.tsx';
import { AuditLogsView } from './pages/AuditLogsView.tsx';
import { MaliciousIpView } from './pages/MaliciousIpView.tsx';
import { IpMaskingView } from './pages/IpMaskingView.tsx';
import { IpSpoofingView } from './pages/IpSpoofingView.tsx';
import { PhishingView } from './pages/PhishingView.tsx';
import { DistributedRLView } from './pages/DistributedRLView.tsx';
import { IncidentsView } from './pages/IncidentsView.tsx';
import { EmployeeManagementView } from './pages/EmployeeManagementView.tsx';
import { EmployeeApp } from './EmployeeApp.tsx';
import {
  PredictionResult,
  TrainingEpisodeMetric,
  ModelComparisonResult,
  RewardConfig,
  DQNConfig,
  AuthStatusResponse,
  OperatingMode,
} from './ml/types.ts';

export default function App() {
  const [currentTab, setCurrentTab] = useState<NavTab>('dashboard');

  const [systemStatus, setSystemStatus] = useState<'MONITORING' | 'ATTACK_DETECTED' | 'NORMAL_TRAFFIC'>('MONITORING');
  const [operatingMode, setOperatingMode] = useState<OperatingMode>('MONITOR');
  const [firewallMode, setFirewallMode] = useState<string>('MONITOR');
  const [cumulativeReward, setCumulativeReward] = useState<number>(0);
  const [activeModel, setActiveModel] = useState<'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE'>('DQN_ADAPTIVE');
  const [isSimulating, setIsSimulating] = useState(false);
  const [speedMs, setSpeedMs] = useState(400);

  const [stats, setStats] = useState({
    totalTraffic: 0,
    totalNormal: 0,
    totalDDoS: 0,
    accuracy: 0,
    precision: 0,
    recall: 0,
    f1Score: 0,
    fpr: 0,
    fnr: 0,
    cumulativeReward: 0,
  });

  const [dashboardExtra, setDashboardExtra] = useState<any>(null);
  const [recentDetections, setRecentDetections] = useState<PredictionResult[]>([]);
  const [trainingEpisodes, setTrainingEpisodes] = useState<TrainingEpisodeMetric[]>([]);
  const [comparisons, setComparisons] = useState<ModelComparisonResult[]>([]);
  const [isRunningComparison, setIsRunningComparison] = useState(false);
  const [datasetInfo, setDatasetInfo] = useState<any>(null);
  const [adaptiveTelemetry, setAdaptiveTelemetry] = useState<any>(null);
  const [modelStatus, setModelStatus] = useState<any>(null);
  const [killedIpsCount, setKilledIpsCount] = useState<number>(0);

  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [isLoginModalOpen, setIsLoginModalOpen] = useState(false);

  const fetchAuthStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status', { credentials: 'include' });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data || data.error) {
        const msg = data?.error || `SOC server returned HTTP ${res.status} (${res.statusText || 'unexpected response'}).`;
        setConnectionError(msg);
        return;
      }
      setConnectionError(null);
      setAuthStatus(data);
    } catch (err: any) {
      setConnectionError(err?.message || 'Unable to reach SOC backend (/api/auth/status).');
    }
  }, []);

  useEffect(() => {
    fetchAuthStatus();
    const authInterval = setInterval(fetchAuthStatus, 10000);
    // Re-check immediately when a request reports an ended session or the password was changed.
    window.addEventListener('sentinel:session-changed', fetchAuthStatus);
    window.addEventListener('sentinel:password-changed', fetchAuthStatus);
    return () => {
      clearInterval(authInterval);
      window.removeEventListener('sentinel:session-changed', fetchAuthStatus);
      window.removeEventListener('sentinel:password-changed', fetchAuthStatus);
    };
  }, [fetchAuthStatus]);

  const handleLoginSuccess = () => {
    fetchAuthStatus();
  };

  const handleLogout = async () => {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
      });
      await fetchAuthStatus();
    } catch {}
  };

  const [rewardConfig, setRewardConfig] = useState<RewardConfig>({
    rewardTP: 10,
    rewardTN: 5,
    penaltyFP: -5,
    penaltyFN: -15,
    adaptiveEnabled: true,
    adaptiveWindowSize: 40,
    fnThreshold: 0.12,
    fpThreshold: 0.12,
    fnPenaltyStep: 2.0,
    fpPenaltyStep: 1.0,
    minPenaltyFN: -30,
    maxPenaltyFN: -10,
    minPenaltyFP: -20,
    maxPenaltyFP: -3,
  });

  const [dqnConfig, setDqnConfig] = useState<DQNConfig>({
    stateDim: 21,
    actionDim: 5,
    hiddenDim1: 64,
    hiddenDim2: 32,
    learningRate: 0.001,
    gamma: 0.95,
    epsilon: 1.0,
    epsilonMin: 0.05,
    epsilonDecay: 0.995,
    replayBufferSize: 5000,
    batchSize: 32,
    targetUpdateFreq: 40,
  });

  const fetchAllData = useCallback(async () => {
    try {
      const [dsRes, dashRes, rewRes, statusRes, modelRes, blRes] = await Promise.all([
        fetch('/api/dataset/info').then((r) => r.json()).catch(() => null),
        fetch('/api/dashboard/stats').then((r) => r.json()).catch(() => null),
        fetch('/api/rewards').then((r) => r.json()).catch(() => null),
        fetch('/api/simulation/status').then((r) => r.json()).catch(() => null),
        fetch('/api/model/status').then((r) => r.json()).catch(() => null),
        fetch('/api/ips/blacklist').then((r) => r.json()).catch(() => null),
      ]);

      if (blRes && blRes.records) setKilledIpsCount(blRes.records.length);
      if (dsRes && !dsRes.error) setDatasetInfo(dsRes);

      if (dashRes && !dashRes.error) {
        setDashboardExtra(dashRes);
        setOperatingMode(dashRes.operatingMode || 'MONITOR');
        setFirewallMode(dashRes.firewallMode || 'MONITOR');
        setStats({
          totalTraffic: dashRes.totalTraffic || 0,
          totalNormal: dashRes.totalNormal || 0,
          totalDDoS: dashRes.totalDDoS || 0,
          accuracy: dashRes.accuracy || 0,
          precision: dashRes.precision || 0,
          recall: dashRes.recall || 0,
          f1Score: dashRes.f1Score || 0,
          fpr: dashRes.fpr || 0,
          fnr: dashRes.fnr || 0,
          cumulativeReward: dashRes.cumulativeReward || 0,
        });
      }

      if (rewRes && !rewRes.error) {
        if (rewRes.episodes) setTrainingEpisodes(rewRes.episodes);
        if (rewRes.telemetry) setAdaptiveTelemetry(rewRes.telemetry);
        setCumulativeReward(rewRes.cumulativeReward || 0);
      }

      if (statusRes && !statusRes.error) {
        setIsSimulating(Boolean(statusRes.isRunning));
        setOperatingMode(statusRes.operatingMode || 'MONITOR');
        setFirewallMode(statusRes.firewallMode || 'MONITOR');
        setSystemStatus(statusRes.lastStatus || 'MONITORING');
        setActiveModel(statusRes.activeModelType || 'DQN_ADAPTIVE');
        setSpeedMs(statusRes.speedMs || 400);
        if (statusRes.recentDetections) setRecentDetections(statusRes.recentDetections);
        if (statusRes.adaptiveTelemetry) setAdaptiveTelemetry(statusRes.adaptiveTelemetry);
      }

      if (modelRes && !modelRes.error) setModelStatus(modelRes);
    } catch {}
  }, []);

  // Administrator data is only requested for administrator sessions.
  const isAuthenticated = Boolean(authStatus?.isAuthenticated && authStatus.role === 'SUPER_ADMIN');
  useEffect(() => {
    // Data endpoints require a session, so load once the administrator is signed in.
    if (isAuthenticated) fetchAllData();
  }, [isAuthenticated, fetchAllData]);

  useEffect(() => {
    if (!isSimulating || !isAuthenticated) return;
    const interval = setInterval(async () => {
      try {
        const res = await fetch('/api/simulation/status');
        const data = await res.json();
        if (data && !data.error) {
          setIsSimulating(Boolean(data.isRunning));
          setOperatingMode(data.operatingMode || 'SIMULATION');
          setFirewallMode(data.firewallMode || 'MONITOR');
          setSystemStatus(data.lastStatus || 'MONITORING');
          setCumulativeReward(data.cumulativeReward || 0);
          if (data.recentDetections) setRecentDetections(data.recentDetections);
          if (data.adaptiveTelemetry) setAdaptiveTelemetry(data.adaptiveTelemetry);

          if (data.trafficStats) {
            const ts = data.trafficStats;
            const total = ts.total;
            const accuracy = total > 0 ? (ts.tp + ts.tn) / total : 0;
            const precision = ts.tp + ts.fp > 0 ? ts.tp / (ts.tp + ts.fp) : 0;
            const recall = ts.tp + ts.fn > 0 ? ts.tp / (ts.tp + ts.fn) : 0;
            const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
            const fpr = ts.fp + ts.tn > 0 ? ts.fp / (ts.fp + ts.tn) : 0;
            const fnr = ts.tp + ts.fn > 0 ? ts.fn / (ts.tp + ts.fn) : 0;

            setStats({
              totalTraffic: total,
              totalNormal: ts.normal,
              totalDDoS: ts.ddos,
              accuracy,
              precision,
              recall,
              f1Score: f1,
              fpr,
              fnr,
              cumulativeReward: data.cumulativeReward || 0,
            });
          }
        }
      } catch {}
    }, 500);
    return () => clearInterval(interval);
  }, [isSimulating, isAuthenticated]);

  const handleSetOperatingMode = async (mode: OperatingMode) => {
    const res = await fetch('/api/mode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatingMode: mode }),
    });
    if (res.ok) {
      const data = await res.json();
      setOperatingMode(data.operatingMode);
      setIsSimulating(Boolean(data.isRunning));
      await fetchAllData();
    }
  };

  const handleStartSimulation = async (customSpeed?: number) => {
    const res = await fetch('/api/simulation/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ speedMs: customSpeed || speedMs, modelType: activeModel }),
    });
    if (res.ok) {
      setOperatingMode('SIMULATION');
      setIsSimulating(true);
    }
  };

  const handleStopSimulation = async () => {
    await fetch('/api/simulation/stop', { method: 'POST' });
    setIsSimulating(false);
    setSystemStatus('MONITORING');
  };

  const handleSetModel = async (model: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE') => {
    setActiveModel(model);
    try {
      await fetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ activeModelType: model }),
      });
    } catch {}
  };

  const handleStepSample = async (): Promise<PredictionResult> => {
    const res = await fetch('/api/predict', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ modelType: activeModel, onlineLearn: true }),
    });
    const data: PredictionResult = await res.json();
    if (!(data as any).error) {
      setRecentDetections((prev) => [data, ...prev.slice(0, 49)]);
      setSystemStatus(data.prediction === 1 ? 'ATTACK_DETECTED' : 'NORMAL_TRAFFIC');
      setCumulativeReward((prev) => prev + data.reward);
    }
    return data;
  };

  const handlePredict = async (customSample?: any): Promise<PredictionResult> => {
    const res = await fetch('/api/predict', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ modelType: activeModel, sample: customSample, onlineLearn: true }),
    });
    const data: PredictionResult = await res.json();
    setRecentDetections((prev) => [data, ...prev.slice(0, 49)]);
    setSystemStatus(data.prediction === 1 ? 'ATTACK_DETECTED' : 'NORMAL_TRAFFIC');
    return data;
  };

  const handleReset = async (clearDb = false) => {
    try {
      const res = await fetch('/api/model/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ clearDb }),
      });
      if (res.status === 401) {
        setIsLoginModalOpen(true);
        return;
      }
      setIsSimulating(false);
      setSystemStatus('MONITORING');
      setCumulativeReward(0);
      setRecentDetections([]);
      await fetchAllData();
    } catch {}
  };

  const handleUploadDataset = async (file: File, datasetSource: 'ORION-2026' | 'TSD-DDoS-2026') => {
    const formData = new FormData();
    formData.append('datasetSource', datasetSource);
    formData.append('dataset', file);
    const res = await fetch('/api/datasets/upload', {
      method: 'POST',
      body: formData,
    });
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'Upload failed.');
    await fetchAllData();
    return data;
  };

  const handleImportLocalOrion = async (inputDir: string) => {
    const res = await fetch('/api/datasets/import-orion-local', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inputDir, perClassCap: 2000 }),
    });
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'Local ORION import failed.');
    await fetchAllData();
    return data;
  };

  const handleSelectDataset = async (datasetId: string) => {
    const res = await fetch('/api/datasets/select', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ datasetId }),
    });
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'Dataset selection failed.');
    await fetchAllData();
  };

  const handleRunComparison = async () => {
    try {
      setIsRunningComparison(true);
      const res = await fetch('/api/experiments/comparison');
      const data = await res.json();
      if (data?.results) {
        setComparisons(data.results);
      }
    } finally {
      setIsRunningComparison(false);
    }
  };

  const handleSaveSettings = async (newSettings: any) => {
    const res = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify(newSettings),
    });
    if (res.status === 401) {
      const err: any = new Error('Administrator authentication required to save settings.');
      err.status = 401;
      throw err;
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to save settings.');
    if (newSettings.rewardConfig) setRewardConfig((prev) => ({ ...prev, ...newSettings.rewardConfig }));
    if (newSettings.dqnConfig) setDqnConfig((prev) => ({ ...prev, ...newSettings.dqnConfig }));
    if (newSettings.simulationSpeedMs) setSpeedMs(newSettings.simulationSpeedMs);
  };

  const handleResetDefaults = async () => {
    await handleSaveSettings({
      rewardConfig: {
        rewardTP: 10,
        rewardTN: 5,
        penaltyFP: -5,
        penaltyFN: -15,
        adaptiveEnabled: true,
        adaptiveWindowSize: 40,
        fnThreshold: 0.12,
        fpThreshold: 0.12,
        fnPenaltyStep: 2.0,
        fpPenaltyStep: 1.0,
        minPenaltyFN: -30,
        maxPenaltyFN: -10,
        minPenaltyFP: -20,
        maxPenaltyFP: -3,
      },
      dqnConfig: {
        stateDim: 21,
        actionDim: 5,
        hiddenDim1: 64,
        hiddenDim2: 32,
        learningRate: 0.001,
        gamma: 0.95,
        epsilon: 1.0,
        epsilonMin: 0.05,
        epsilonDecay: 0.995,
        replayBufferSize: 5000,
        batchSize: 32,
        targetUpdateFreq: 40,
      },
      simulationSpeedMs: 400,
    });
  };

  // First interface: Administrator sign-in page. Nothing else is shown until an admin is authenticated.
  if (!authStatus || !authStatus.isAuthenticated) {
    return (
      <MotionConfig reducedMotion="user">
        <div className="min-h-screen text-slate-100 font-sans">
          <AmbientBackground />
          {authStatus ? (
            <AdminLoginModal
              isOpen
              fullPage
              onClose={() => {}}
              onLoginSuccess={handleLoginSuccess}
              authStatus={authStatus}
            />
          ) : (
            <div className="min-h-screen flex flex-col items-center justify-center gap-4 px-4 text-center text-sm text-slate-400" role="status">
              <div className="radar" />
              <div>Connecting to SOC server...</div>
              {connectionError && (
                <div className="max-w-md space-y-3 rounded-lg border border-red-500/30 bg-red-950/30 p-4 text-xs text-red-200">
                  <p>{connectionError}</p>
                  <button
                    type="button"
                    onClick={() => {
                      setConnectionError(null);
                      fetchAuthStatus();
                    }}
                    className="rounded border border-red-400/40 bg-red-500/20 px-3 py-1.5 font-medium text-red-100 hover:bg-red-500/30"
                  >
                    Retry Connection
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </MotionConfig>
    );
  }

  if (authStatus.role !== 'SUPER_ADMIN') {
    return (
      <MotionConfig reducedMotion="user">
        <EmployeeApp key={authStatus.user?.id} authStatus={authStatus} onLogout={handleLogout} />
      </MotionConfig>
    );
  }

  return (
    <MotionConfig reducedMotion="user">
    <div className="min-h-screen text-slate-100 flex flex-col font-sans">
      <AmbientBackground />
      <Header
        systemStatus={systemStatus}
        operatingMode={operatingMode}
        firewallMode={firewallMode}
        cumulativeReward={cumulativeReward}
        activeModel={activeModel}
        isSimulating={isSimulating}
        onReset={() => handleReset(false)}
        authStatus={authStatus}
        onOpenLogin={() => setIsLoginModalOpen(true)}
        onLogout={handleLogout}
      />

      <div className="flex-1 flex max-w-[1720px] w-full mx-auto">
        <Sidebar
          currentTab={currentTab}
          onSelectTab={setCurrentTab}
          isSimulating={isSimulating}
          killedIpsCount={killedIpsCount}
        />

        <main className="flex-1 min-w-0 p-6 overflow-y-auto overflow-x-hidden max-h-[calc(100vh-4rem)]">
          <AnimatePresence mode="wait" initial={true}>
          <motion.div
            key={currentTab}
            className="page-enter"
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10, transition: { duration: 0.14 } }}
            transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
          >
          {currentTab === 'dashboard' && (
            <DashboardView
              stats={stats}
              dashboardExtra={dashboardExtra}
              operatingMode={operatingMode}
              isSimulating={isSimulating}
              activeModel={activeModel}
              recentDetections={recentDetections}
              onStartSimulation={() => handleStartSimulation()}
              onStopSimulation={handleStopSimulation}
              onNavigate={setCurrentTab}
              onReset={() => handleReset(false)}
              onQuickTest={handleStepSample}
            />
          )}

          {currentTab === 'monitoring' && (
            <MonitoringView
              operatingMode={operatingMode}
              isSimulating={isSimulating}
              speedMs={speedMs}
              activeModel={activeModel}
              recentDetections={recentDetections}
              onSetOperatingMode={handleSetOperatingMode}
              onStartSimulation={handleStartSimulation}
              onStopSimulation={handleStopSimulation}
              onSetModel={handleSetModel}
              onStepSample={handleStepSample}
            />
          )}

          {currentTab === 'distributed-rl' && (
            <DistributedRLView onRequireAdmin={() => setIsLoginModalOpen(true)} />
          )}

          {currentTab === 'detection' && (
            <DetectionView
              detections={recentDetections}
              activeModel={activeModel}
              onPredict={handlePredict}
              onSetModel={handleSetModel}
            />
          )}

          {currentTab === 'dataset' && (
            <DatasetView
              datasetInfo={datasetInfo}
              onUploadDataset={handleUploadDataset}
              onSelectDataset={handleSelectDataset}
              onImportLocalOrion={handleImportLocalOrion}
            />
          )}

          {currentTab === 'training' && (
            <TrainingView
              trainingEpisodes={trainingEpisodes}
              datasetInfo={datasetInfo}
              modelStatus={modelStatus}
              onTrainingCompleted={fetchAllData}
              onResetModel={() => handleReset(false)}
            />
          )}

          {currentTab === 'comparison' && (
            <ComparisonView
              comparisons={comparisons}
              isRunningComparison={isRunningComparison}
              onRunComparison={handleRunComparison}
              onRequireAdmin={() => setIsLoginModalOpen(true)}
            />
          )}

          {currentTab === 'malicious-ips' && (
            <MaliciousIpView onRequireAdmin={() => setIsLoginModalOpen(true)} />
          )}

          {currentTab === 'ip-masking' && (
            <IpMaskingView onRequireAdmin={() => setIsLoginModalOpen(true)} />
          )}

          {currentTab === 'ip-spoofing' && <IpSpoofingView />}

          {currentTab === 'phishing' && <PhishingView />}

          {currentTab === 'firewall-defense' && (
            <FirewallDefenseView onRequireAdmin={() => setIsLoginModalOpen(true)} />
          )}

          {currentTab === 'logs' && <LogsView />}

          {currentTab === 'alerts' && (
            <AlertsView onRequireAdmin={() => setIsLoginModalOpen(true)} />
          )}

          {currentTab === 'reports' && <ReportsView />}

          {currentTab === 'settings' && (
            <SettingsView
              rewardConfig={rewardConfig}
              dqnConfig={dqnConfig}
              speedMs={speedMs}
              adaptiveTelemetry={adaptiveTelemetry}
              onSaveSettings={handleSaveSettings}
              onResetDefaults={handleResetDefaults}
              onRequireAdmin={() => setIsLoginModalOpen(true)}
            />
          )}

          {currentTab === 'audit-logs' && <AuditLogsView />}

          {currentTab === 'incidents' && <IncidentsView />}

          {currentTab === 'employees' && <EmployeeManagementView />}

          </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <AdminLoginModal
        isOpen={isLoginModalOpen}
        onClose={() => setIsLoginModalOpen(false)}
        onLoginSuccess={handleLoginSuccess}
        authStatus={authStatus}
      />
    </div>
    </MotionConfig>
  );
}
