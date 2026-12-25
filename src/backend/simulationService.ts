import os from 'os';
import crypto from 'crypto';
import { EventEmitter } from 'events';
import {
  NetworkFlowRecord,
  PredictionResult,
  ModelComparisonResult,
  BlacklistedIpRecord,
  SystemAlert,
  OperatingMode,
  ModelVersionRecord,
  TrainingJobStatus,
  PerformanceMetrics,
  DefenseResponseAction,
  DDoSAttackCategory,
  GeoIpLookupResult,
  AttackSeverityLevel,
  AttackOriginCategory,
  AttackMapClusterTelemetry,
  IdsEvent,
  DistributedTrafficEvent,
  DistributedDecisionRecord,
  DistributedScenarioId,
  DistributedTrainingEpisode,
  DistributedRewardWeights,
  DistributedApproachBenchmark,
  FirewallRule,
} from '../ml/types.ts';
import { DataPreprocessor } from '../ml/preprocessor.ts';
import { RandomForestBaseline } from '../ml/randomForest.ts';
import { DQNAgent } from '../ml/dqnAgent.ts';
import { RewardEngine } from '../ml/adaptiveReward.ts';
import { NetworkFlowEnv } from '../ml/environment.ts';
import { IpForensicsEngine } from '../ml/ipForensics.ts';
import { withSimulatedEndpoints, simulatedGeoForIp } from '../ml/simulatedEndpoints.ts';
import { DistributedBehavioralCorrelator } from '../ml/distributedCorrelator.ts';
import { DistributedDoubleDQNAgent } from '../ml/distributedRL.ts';
import { DISTRIBUTED_SCENARIOS, DistributedAttackSimulator } from '../ml/distributedSimulator.ts';
import { DistributedEvaluator } from '../ml/distributedEvaluator.ts';
import { SQLiteService } from './db.ts';
import { DatasetManager } from './datasetManager.ts';
import { GeoIpService } from './geoIpService.ts';
import { ThreatIntelService } from './threatIntelService.ts';
import { FirewallService, PreventionExecutionMode } from './firewallService.ts';
import { IpMaskingService } from './ipMaskingService.ts';
import { ThreatAnalysisService } from './threatAnalysisService.ts';

export interface SimulationState {
  isRunning: boolean;
  operatingMode: OperatingMode;
  activeDatasetId: string;
  activeModelType: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE';
  currentStage: number;
  totalProcessed: number;
  lastStatus: 'MONITORING' | 'ATTACK_DETECTED' | 'NORMAL_TRAFFIC';
  lastDetection: PredictionResult | null;
  speedMs: number;
  cumulativeReward: number;
  recentDetections: PredictionResult[];
  autoMitigate: boolean;
  activeKilledIpsCount: number;
  totalPacketsKilled: number;
  totalBytesSaved: number;
  firewallMode: PreventionExecutionMode;
  trafficStats: {
    total: number;
    normal: number;
    ddos: number;
    tp: number;
    tn: number;
    fp: number;
    fn: number;
  };
}

export class SimulationService {
  public preprocessor = new DataPreprocessor();
  public baselineRF = new RandomForestBaseline(15, 7);
  public dqnStandard = new DQNAgent({ stateDim: 21, actionDim: 5 });
  public dqnAdaptive = new DQNAgent({ stateDim: 21, actionDim: 5 });

  public rewardEngineStandard = new RewardEngine({ adaptiveEnabled: false });
  public rewardEngineAdaptive = new RewardEngine({ adaptiveEnabled: true });

  public datasetManager: DatasetManager;
  public geoIpService: GeoIpService;
  public threatIntel: ThreatIntelService;
  public firewallService: FirewallService;
  public ipMasking: IpMaskingService;
  public threatAnalysis: ThreatAnalysisService;

  // Upgraded Distributed Multi-IP Behavioral Double-DQN Subsystem
  public distributedCorrelator = new DistributedBehavioralCorrelator();
  public distributedAgent = new DistributedDoubleDQNAgent();
  public distributedSimulator = new DistributedAttackSimulator();
  public distributedEvaluator = new DistributedEvaluator();
  public liveDistributedWindow: DistributedTrafficEvent[] = [];
  public latestDistributedDecision: DistributedDecisionRecord | null = null;

  public dataset: NetworkFlowRecord[] = [];
  public trainSet: NetworkFlowRecord[] = [];
  public valSet: NetworkFlowRecord[] = [];
  public testSet: NetworkFlowRecord[] = [];

  private timer: NodeJS.Timeout | null = null;
  private currentStreamIdx = 0;
  private killedIpsMap: Map<string, BlacklistedIpRecord> = new Map();
  private trainingJobs: Map<string, TrainingJobStatus> = new Map();
  private lastEvaluatedMetrics: Map<string, ModelVersionRecord> = new Map();

  // Real live host request counter for MONITOR telemetry
  private liveRequestWindow: { ts: number; bytes: number; ip: string }[] = [];
  public readonly mapEventBus = new EventEmitter();
  public lastLiveTelemetryAt = 0;
  public activeMapStreamClients = 0;
  private lastLiveTelemetryBroadcastAt = 0;
  private lastLiveDistributedEvalAt = 0;
  private lastLiveAlertByIp: Map<string, number> = new Map();

  public confidenceThresholds = {
    monitorMax: 0.50,
    rateLimitMax: 0.80,
    tempBlockMax: 0.95,
  };

  public state: SimulationState = {
    isRunning: false,
    operatingMode: 'MONITOR',
    activeDatasetId: 'tsd-ddos-2026-detection-train',
    activeModelType: 'DQN_ADAPTIVE',
    currentStage: 1,
    totalProcessed: 0,
    lastStatus: 'MONITORING',
    lastDetection: null,
    speedMs: 500,
    cumulativeReward: 0,
    recentDetections: [],
    autoMitigate: false,
    activeKilledIpsCount: 0,
    totalPacketsKilled: 0,
    totalBytesSaved: 0,
    firewallMode: 'MONITOR',
    trafficStats: {
      total: 0,
      normal: 0,
      ddos: 0,
      tp: 0,
      tn: 0,
      fp: 0,
      fn: 0,
    },
  };

  constructor(public db: SQLiteService) {
    this.datasetManager = new DatasetManager(db);
    this.geoIpService = new GeoIpService(db);
    this.threatIntel = new ThreatIntelService(db, this.geoIpService);
    this.firewallService = new FirewallService(db, this.threatIntel);
    this.ipMasking = new IpMaskingService(db);
    this.threatAnalysis = new ThreatAnalysisService(db, this.geoIpService, this.threatIntel);
    this.mapEventBus.setMaxListeners(50);

    // Load persisted blacklisted IPs
    const existingKilled = this.db.getBlacklistedIps();
    existingKilled.forEach((b) => {
      this.killedIpsMap.set(b.ip, b);
      if (b.unmaskedRealIp) this.killedIpsMap.set(b.unmaskedRealIp, b);
    });
    this.state.activeKilledIpsCount = existingKilled.length;

    // Initialize TSD-DDoS 2026 assets & Orion 2026 upload slot
    this.datasetManager.initializeDatasets();
    this.selectActiveDataset('tsd-ddos-2026-detection-train');

    // Restore persisted active model versions if any exist in SQLite
    this.restoreActiveModelsFromDb();

    // Restore persisted Distributed Double-DQN checkpoint if present
    try {
      const activeDist = this.db.getActiveDistributedCheckpoint();
      if (activeDist) {
        this.distributedAgent.loadCheckpoint(JSON.parse(activeDist.checkpointJson));
      }
      const recentDist = this.db.getDistributedDecisions(1);
      if (recentDist.length > 0) {
        this.latestDistributedDecision = recentDist[0];
      }
    } catch (err) {
      console.warn('Could not restore distributed RL checkpoint:', err);
    }

    // Hydrate recent persisted predictions
    const recent = this.db.getRecentPredictions(50);
    if (recent.length > 0) {
      this.state.recentDetections = recent;
      this.state.lastDetection = recent[0];
    }
  }

  private restoreActiveModelsFromDb(): void {
    const types: ('RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE')[] = [
      'RANDOM_FOREST',
      'DQN_STANDARD',
      'DQN_ADAPTIVE',
    ];

    for (const mType of types) {
      try {
        const active = this.db.getActiveModelWithWeights(mType);
        if (!active) continue;
        this.lastEvaluatedMetrics.set(mType, active.version);
        const weights = JSON.parse(active.weightsJson || '{}');
        if (mType === 'RANDOM_FOREST') {
          this.baselineRF = RandomForestBaseline.fromJSON(weights);
        } else if (mType === 'DQN_STANDARD') {
          this.dqnStandard.loadCheckpoint(weights);
        } else {
          this.dqnAdaptive.loadCheckpoint(weights);
        }
        if (active.scalerJson) {
          const scaler = JSON.parse(active.scalerJson);
          if (scaler && scaler.featureDim === 21) {
            this.preprocessor.setScaler(scaler);
          }
        }
      } catch (err) {
        console.warn(`Could not restore persisted ${mType} model version:`, err);
      }
    }
  }

  public selectActiveDataset(datasetId: string): void {
    try {
      const split = this.datasetManager.resolveTrainValTestSplits(datasetId);
      this.activeDatasetIdCheck(datasetId);
      this.trainSet = split.train;
      this.valSet = split.val;
      this.testSet = split.test;
      this.dataset = [...split.train, ...split.val, ...split.test];
      this.preprocessor.fit(this.trainSet);
      this.currentStreamIdx = 0;
    } catch (err) {
      // Fallback safely if requested dataset is empty or pending
      const entry = this.datasetManager.getDataset(datasetId);
      if (entry && entry.records.length > 0) {
        this.state.activeDatasetId = datasetId;
        this.dataset = entry.records;
        this.trainSet = entry.records;
        this.valSet = [];
        this.testSet = entry.records;
      }
    }
  }

  private activeDatasetIdCheck(id: string): void {
    this.state.activeDatasetId = id;
  }

  public setOperatingMode(mode: OperatingMode): void {
    this.state.operatingMode = mode;
    if (mode === 'MONITOR' && this.state.isRunning) {
      this.stopSimulation();
    }
  }

  public syncBlacklistFromDb(): void {
    const active = this.db.getBlacklistedIps();
    this.killedIpsMap.clear();
    const now = Date.now();
    for (const b of active) {
      if (b.expiresAt && b.expiresAt <= now) continue;
      this.killedIpsMap.set(b.ip, b);
      if (b.unmaskedRealIp) this.killedIpsMap.set(b.unmaskedRealIp, b);
    }
    this.state.activeKilledIpsCount = this.killedIpsMap.size;
  }

  public isIpKilled(ip: string): boolean {
    const rec = this.killedIpsMap.get(ip);
    if (rec) {
      if (rec.expiresAt && rec.expiresAt <= Date.now()) {
        this.killedIpsMap.delete(ip);
        return false;
      }
      return true;
    }
    const dbMatch = this.db.getBlacklistedIps().find(
      (b) => (b.ip === ip || b.unmaskedRealIp === ip) && (!b.expiresAt || b.expiresAt > Date.now())
    );
    if (dbMatch) {
      this.killedIpsMap.set(ip, dbMatch);
      return true;
    }
    return false;
  }

  public getNetworkInterfacesSummary() {
    const ifaces = os.networkInterfaces();
    const list: { name: string; address: string; family: string; internal: boolean; mac: string }[] = [];
    for (const [name, entries] of Object.entries(ifaces)) {
      if (!entries) continue;
      for (const e of entries) {
        list.push({
          name,
          address: e.address,
          family: e.family,
          internal: e.internal,
          mac: e.mac || 'N/A',
        });
      }
    }
    const now = Date.now();
    this.liveRequestWindow = this.liveRequestWindow.filter((r) => now - r.ts <= 10_000);
    const totalBytes10s = this.liveRequestWindow.reduce((acc, r) => acc + r.bytes, 0);
    return {
      operatingMode: this.state.operatingMode,
      firewallMode: this.firewallService.executionMode,
      hostname: os.hostname(),
      platform: os.platform(),
      uptimeSec: Math.round(os.uptime()),
      interfaces: list,
      liveHttpMetrics10s: {
        requestsPerSec: Number((this.liveRequestWindow.length / 10).toFixed(2)),
        totalRequests10s: this.liveRequestWindow.length,
        bytesPerSec: Number((totalBytes10s / 10).toFixed(1)),
      },
    };
  }

  public classifyOriginCategory(params: {
    modelVersion?: string | null;
    datasetSource?: string | null;
    operatingMode?: string | null;
  }): AttackOriginCategory {
    if (params.modelVersion === 'GEOIP-PROBE' || params.datasetSource === 'MANUAL_PROBE') {
      return 'MANUAL_PROBE';
    }
    if (params.operatingMode === 'SIMULATION' || params.operatingMode === 'CONTROLLED_SIMULATION') {
      return 'CONTROLLED_SIMULATION';
    }
    if (params.datasetSource === 'ORION-2026' || params.datasetSource === 'TSD-DDoS-2026') {
      return 'DATASET_RECORD';
    }
    return 'LIVE_DETECTION';
  }

  public getLiveTelemetryStatus() {
    const now = Date.now();
    this.liveRequestWindow = this.liveRequestWindow.filter((r) => now - r.ts <= 15_000);
    return {
      isReceivingLiveTelemetry: this.lastLiveTelemetryAt > 0 && now - this.lastLiveTelemetryAt <= 15_000,
      lastLiveTelemetryAt: this.lastLiveTelemetryAt,
      liveRequests15s: this.liveRequestWindow.length,
      activeStreamClients: this.activeMapStreamClients,
      geoHealth: this.geoIpService.getHealthStats(),
    };
  }

  /**
   * Records real incoming HTTP telemetry when running in MONITOR mode.
   * Map UI housekeeping polls pass markLiveTelemetry=false so an idle open map never fakes LIVE status.
   */
  public observeLiveHttpRequest(
    srcIp: string,
    method: string,
    url: string,
    bytes = 256,
    markLiveTelemetry = true
  ): void {
    if (!markLiveTelemetry) return;

    const now = Date.now();
    this.lastLiveTelemetryAt = now;
    this.liveRequestWindow.push({ ts: now, bytes, ip: srcIp });
    if (this.liveRequestWindow.length > 2000) this.liveRequestWindow.shift();

    this.liveDistributedWindow.push({
      timestamp: now,
      srcIp,
      dstIp: 'Host-Port-3000',
      dstPort: Number(process.env.PORT || 3000),
      protocol: 6,
      bytes,
      packets: 1,
      synFlag: false,
      ackFlag: true,
      rstFlag: false,
      httpRequest: true,
      failedConn: false,
      endpoint: url.split('?')[0],
    });
    if (this.liveDistributedWindow.length > 3000) this.liveDistributedWindow.shift();

    if (now - this.lastLiveTelemetryBroadcastAt >= 1200) {
      this.lastLiveTelemetryBroadcastAt = now;
      this.mapEventBus.emit('map:telemetry', {
        type: 'telemetry',
        liveStatus: this.getLiveTelemetryStatus(),
      });
    }

    // Only emit live per-IP alert predictions when packet rate spikes unusually on a non-protected request
    const recentSameIp = this.liveRequestWindow.filter((r) => r.ip === srcIp && now - r.ts <= 5000);
    const lastAlertTs = this.lastLiveAlertByIp.get(srcIp) || 0;
    if (recentSameIp.length >= 45 && !this.threatIntel.isProtectedIp(srcIp) && now - lastAlertTs >= 2500) {
      this.lastLiveAlertByIp.set(srcIp, now);
      const syntheticFlow: NetworkFlowRecord = {
        id: `live-${now}-${Math.floor(Math.random() * 1000)}`,
        timestamp: now,
        flowDuration: 5_000_000,
        totalFwdPackets: recentSameIp.length,
        totalBwdPackets: recentSameIp.length,
        totalFwdBytes: recentSameIp.reduce((s, r) => s + r.bytes, 0),
        totalBwdBytes: 0,
        packetsPerSec: recentSameIp.length / 5,
        bytesPerSec: recentSameIp.reduce((s, r) => s + r.bytes, 0) / 5,
        avgPacketSize: bytes,
        protocol: 6,
        tcpFlags: { syn: 1, ack: 1, fin: 0, rst: 0, psh: 1, urg: 0 },
        actualLabel: 1,
        attackType: url.includes('443') ? 'HTTPS_METADATA_ANOMALY' : 'HTTP_FLOOD',
        severityLevel: recentSameIp.length >= 90 ? 'High' : 'Moderate',
        datasetSource: 'LIVE_MONITOR',
        granularity: 'FLOW',
        srcIp,
        dstIp: 'Host-Port-3000',
        dstPort: Number(process.env.PORT || 3000),
        httpsMetadataOnly: false,
      };
      this.processSingleSample(syntheticFlow, this.state.activeModelType, false, 'MONITOR');
    }

    // Periodic distributed RL behavioral window evaluation on live traffic (throttled to every 3s)
    if (now - this.lastLiveDistributedEvalAt >= 3000 && this.liveDistributedWindow.length >= 12) {
      this.lastLiveDistributedEvalAt = now;
      this.evaluateLiveDistributedWindow();
    }
  }

  private evaluateLiveDistributedWindow(): void {
    const now = Date.now();
    this.liveDistributedWindow = this.liveDistributedWindow.filter((e) => now - e.timestamp <= 10_000);
    if (this.liveDistributedWindow.length < 8) return;

    const t0 = performance.now();
    const telemetry = this.distributedCorrelator.analyzeWindow(this.liveDistributedWindow, 10.0, true);
    const sel = this.distributedAgent.selectAction(telemetry.normalizedState18, true);
    const detEnd = performance.now();

    const detectedAttack =
      telemetry.inferredPattern !== 'BENIGN_BASELINE' &&
      telemetry.inferredPattern !== 'LEGITIMATE_FLASH_CROWD';

    if (!detectedAttack && telemetry.clusters.length === 0) return;

    const rec: DistributedDecisionRecord = {
      id: `LDDEC-${now.toString(36).toUpperCase()}-${Math.floor(Math.random() * 900 + 100)}`,
      timestamp: now,
      evaluationContext: 'LIVE_MONITOR',
      telemetry,
      selectedAction: sel.action,
      actionIndex: sel.actionIndex,
      qValues: sel.qValues.map((q) => Number(q.toFixed(3))),
      confidence: Number(sel.confidence.toFixed(3)),
      rawReward: 0,
      normalizedReward: 0,
      mitigationEffectiveness: detectedAttack && sel.action !== 'ALLOW_TRAFFIC' ? 0.88 : 1,
      legitimateTrafficPreserved: sel.action === 'GLOBAL_RATE_LIMIT' ? 0.85 : 0.96,
      falsePositiveRateWindow: 0,
      detectionLatencyMs: Number(Math.max(0.1, detEnd - t0).toFixed(3)),
      mitigationResponseMs: 0.2,
      detectedAttack,
      explanation: [
        `Live HTTP window evaluated: ${telemetry.inferredPattern} (${telemetry.uniqueSourceIps} unique IPs, rotation=${(telemetry.ipRotationVelocity * 100).toFixed(0)}%)`,
      ],
      checkpointVersion: this.distributedAgent.versionTag,
    };
    this.db.insertDistributedDecision(rec);
    this.latestDistributedDecision = rec;

    this.emitDistributedClustersToMap(rec);
  }

  public emitManualProbeToMap(marker: any): void {
    this.mapEventBus.emit('map:attack', {
      type: 'attack',
      marker: {
        ...marker,
        originCategory: 'MANUAL_PROBE',
        datasetSource: 'MANUAL_PROBE',
      },
      liveStatus: this.getLiveTelemetryStatus(),
    });
  }

  public emitIdsEventToMap(ev: IdsEvent, originCategory: AttackOriginCategory = 'LIVE_DETECTION'): void {
    if (originCategory === 'LIVE_DETECTION') {
      this.lastLiveTelemetryAt = Date.now();
    }
    const ip = (ev.srcIp || '').trim();
    if (!ip || ip.startsWith('Unavailable') || this.geoIpService.isPrivateOrReservedIp(ip)) {
      this.mapEventBus.emit('map:telemetry', {
        type: 'telemetry',
        liveStatus: this.getLiveTelemetryStatus(),
      });
      return;
    }
    this.geoIpService
      .lookupIp(ip)
      .then((geo) => {
        if (geo.status === 'RESOLVED' && geo.latitude !== null && geo.longitude !== null) {
          this.mapEventBus.emit('map:attack', {
            type: 'attack',
            marker: {
              trafficId: ev.id,
              srcIp: ip,
              country: geo.country,
              countryCode: geo.countryCode,
              city: geo.city,
              latitude: geo.latitude,
              longitude: geo.longitude,
              isp: geo.isp,
              asn: geo.asn,
              attackType: ev.category,
              severity: ev.severity,
              timestamp: ev.timestamp,
              confidence: ev.confidence,
              operatingMode: 'IDS_DETECTION',
              originCategory,
              datasetSource: originCategory === 'CONTROLLED_SIMULATION' ? 'DISTRIBUTED_RL' : 'LIVE_MONITOR',
            },
            liveStatus: this.getLiveTelemetryStatus(),
          });
        } else {
          this.mapEventBus.emit('map:telemetry', {
            type: 'telemetry',
            liveStatus: this.getLiveTelemetryStatus(),
          });
        }
      })
      .catch(() => {});
  }

  private async emitMapEventForPrediction(result: PredictionResult, originCategory: AttackOriginCategory): Promise<void> {
    const ip = (result.srcIp || '').trim();
    if (!ip || ip.startsWith('Unavailable') || this.geoIpService.isPrivateOrReservedIp(ip)) {
      this.mapEventBus.emit('map:telemetry', {
        type: 'telemetry',
        liveStatus: this.getLiveTelemetryStatus(),
      });
      return;
    }

    try {
      let geo = result.geo;
      if (!geo || geo.status !== 'RESOLVED') {
        geo = await this.geoIpService.lookupIp(ip);
      }
      if (geo.status === 'RESOLVED' && geo.latitude !== null && geo.longitude !== null) {
        this.mapEventBus.emit('map:attack', {
          type: 'attack',
          marker: {
            trafficId: result.trafficId,
            srcIp: ip,
            country: geo.country,
            countryCode: geo.countryCode,
            city: geo.city,
            latitude: geo.latitude,
            longitude: geo.longitude,
            isp: geo.isp,
            asn: geo.asn,
            attackType: String(result.attackType || 'UNKNOWN_ATTACK'),
            severity: String(result.severityLevel || 'High'),
            timestamp: result.timestamp,
            confidence: result.confidence,
            operatingMode: result.operatingMode || 'MONITOR',
            originCategory,
            datasetSource: result.datasetSource || 'LIVE_MONITOR',
          },
          liveStatus: this.getLiveTelemetryStatus(),
        });
      } else {
        this.mapEventBus.emit('map:telemetry', {
          type: 'telemetry',
          liveStatus: this.getLiveTelemetryStatus(),
        });
      }
    } catch {
      // Non-fatal
    }
  }

  private emitDistributedClustersToMap(rec: DistributedDecisionRecord): void {
    const originCategory: AttackOriginCategory =
      rec.evaluationContext === 'CONTROLLED_SIMULATION' ? 'CONTROLLED_SIMULATION' : 'LIVE_DETECTION';
    const clusterPayload: AttackMapClusterTelemetry = {
      clusterId: rec.telemetry.clusters[0]?.clusterId
        ? `${rec.id}-${rec.telemetry.clusters[0].clusterId}`
        : rec.id,
      timestamp: rec.timestamp,
      evaluationContext: rec.evaluationContext,
      originCategory,
      pattern: rec.telemetry.inferredPattern,
      uniqueSourceIps: rec.telemetry.uniqueSourceIps,
      uniqueSubnets: rec.telemetry.sharedSubnetsObserved.length,
      topSubnet: rec.telemetry.clusters[0]?.topSubnet || rec.telemetry.sharedSubnetsObserved[0]?.subnet || 'mixed/24',
      combinedRps: rec.telemetry.globalRequestsPerSec,
      ipRotationVelocity: rec.telemetry.ipRotationVelocity,
      newIpArrivalRate: rec.telemetry.newIpArrivalRate,
      selectedAction: rec.selectedAction,
      confidence: rec.confidence,
      topCandidateIps: rec.telemetry.clusters[0]?.topCandidateIps || [],
      evidence: rec.explanation,
    };

    this.mapEventBus.emit('map:cluster', {
      type: 'cluster',
      cluster: clusterPayload,
      liveStatus: this.getLiveTelemetryStatus(),
    });
  }

  public async killIp(
    ip: string,
    reason = 'DDoS attack detected',
    unmaskedRealIp?: string,
    maskingType = 'DIRECT',
    threatScore = 90,
    durationMinutes = 15
  ): Promise<BlacklistedIpRecord> {
    const clean = this.firewallService.validateTargetIpForPrevention(ip);
    const { rule, error } = await this.firewallService.applyPreventionAction({
      ip: clean,
      action: 'DROP',
      reason,
      confidence: Math.min(1, Math.max(0.5, threatScore / 100)),
      durationMinutes,
      attackType: reason,
      isManualAdminRequest: true,
    });

    if (error && this.firewallService.executionMode === 'OS_ENFORCED') {
      throw new Error(error);
    }

    const record: BlacklistedIpRecord = {
      ip: clean,
      unmaskedRealIp: unmaskedRealIp || clean,
      maskingType,
      reason,
      threatScore,
      packetsDropped: 0,
      bytesDropped: 0,
      addedAt: Date.now(),
      expiresAt: durationMinutes > 0 ? Date.now() + durationMinutes * 60_000 : undefined,
      status: rule.executionMode === 'OS_ENFORCED' ? 'ACTIVE_BLOCK' : 'SIMULATED_BLOCK',
      firewallRule: rule.command,
      lastSeenAttack: new Date().toISOString(),
    };

    if (rule.status === 'ACTIVE') {
      this.killedIpsMap.set(clean, record);
      this.db.insertOrUpdateBlacklist(record);
    }
    this.state.activeKilledIpsCount = this.db.getBlacklistedIps().length;
    return record;
  }

  public async releaseIp(ip?: string, ruleId?: string): Promise<{ released: boolean; error?: string }> {
    const res = await this.firewallService.releaseOrRollbackRule(ip, ruleId);
    this.syncBlacklistFromDb();
    return res;
  }

  public getBlacklistedIps(): BlacklistedIpRecord[] {
    return this.db.getBlacklistedIps();
  }

  public toggleAutoMitigate(enable?: boolean): boolean {
    this.state.autoMitigate = enable !== undefined ? enable : !this.state.autoMitigate;
    return this.state.autoMitigate;
  }

  public setUploadedDataset(records: NetworkFlowRecord[], datasetId?: string): void {
    this.dataset = records;
    const split = this.preprocessor.splitChronologicalTrainValTest(records, 0.7, 0.15);
    this.trainSet = split.train;
    this.valSet = split.val;
    this.testSet = split.test;
    this.preprocessor.fit(this.trainSet);
    if (datasetId) this.state.activeDatasetId = datasetId;
    this.db.insertTrafficRecords(records.slice(0, 500));
  }

  /**
   * Evaluate any model on an independent dataset split cleanly with real confusion matrix.
   */
  public evaluateOnSplit(
    modelType: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE',
    records: NetworkFlowRecord[],
    prep: DataPreprocessor,
    rfModel: RandomForestBaseline,
    dqnModel: DQNAgent
  ): PerformanceMetrics {
    const preds: { prediction: 0 | 1; actual: 0 | 1; reward: number }[] = [];
    const rewEng = modelType === 'DQN_ADAPTIVE' ? this.rewardEngineAdaptive : this.rewardEngineStandard;

    for (const r of records) {
      const x = prep.transform(r);
      const pred: 0 | 1 =
        modelType === 'RANDOM_FOREST' ? rfModel.predict(x).prediction : dqnModel.selectAction(x, true).action;
      const evalRes = rewEng.evaluate(pred, r.actualLabel);
      preds.push({ prediction: pred, actual: r.actualLabel, reward: evalRes.reward });
    }

    return NetworkFlowEnv.calculateMetrics(preds);
  }

  /**
   * Synchronous RF training on active split (persists version & checks rollback).
   */
  public trainBaseline(datasetId?: string) {
    const targetId = datasetId || this.state.activeDatasetId;
    const split = this.datasetManager.resolveTrainValTestSplits(targetId);
    const prep = new DataPreprocessor();
    prep.fit(split.train);

    const t0 = Date.now();
    const X_train = split.train.map((r) => prep.transform(r));
    const y_train = split.train.map((r) => r.actualLabel);
    const y_labels = split.train.map((r) => String(r.attackType || 'SYN_FLOOD'));

    const candidateRf = new RandomForestBaseline(this.baselineRF.numTrees, this.baselineRF.maxDepth);
    candidateRf.train(X_train, y_train, y_labels, true);
    const trainTimeMs = Date.now() - t0;

    const trainMetrics = this.evaluateOnSplit('RANDOM_FOREST', split.train.slice(0, 5000), prep, candidateRf, this.dqnStandard);
    const valMetrics = this.evaluateOnSplit('RANDOM_FOREST', split.val.length > 0 ? split.val : split.test, prep, candidateRf, this.dqnStandard);
    const testMetrics = this.evaluateOnSplit('RANDOM_FOREST', split.test.length > 0 ? split.test : split.val, prep, candidateRf, this.dqnStandard);

    const versionRes = this.persistVersionWithRollbackCheck({
      modelType: 'RANDOM_FOREST',
      datasetSource: split.datasetSource,
      trainingTimeMs: trainTimeMs,
      trainSamples: split.train.length,
      valSamples: split.val.length,
      testSamples: split.test.length,
      trainMetrics,
      valMetrics,
      testMetrics,
      weightsJson: JSON.stringify(candidateRf.toJSON()),
      scalerJson: JSON.stringify(prep.getScaler()),
      onPromote: () => {
        this.baselineRF = candidateRf;
        this.preprocessor = prep;
        this.trainSet = split.train;
        this.valSet = split.val;
        this.testSet = split.test;
        this.state.activeDatasetId = targetId;
      },
    });

    return {
      trainTimeMs,
      trainAccuracy: trainMetrics.accuracy,
      valAccuracy: valMetrics.accuracy,
      testAccuracy: testMetrics.accuracy,
      testPrecision: testMetrics.precision,
      testRecall: testMetrics.recall,
      testF1: testMetrics.f1Score,
      testFpr: testMetrics.fpr,
      confusionMatrix: testMetrics.confusionMatrix,
      trainSamples: split.train.length,
      valSamples: split.val.length,
      testSamples: split.test.length,
      version: versionRes.version,
      rolledBack: versionRes.rolledBack,
    };
  }

  /**
   * Synchronous RL training (also used internally by background jobs)
   */
  public trainRLAgent(
    modelType: 'DQN_STANDARD' | 'DQN_ADAPTIVE' = 'DQN_ADAPTIVE',
    episodes = 25,
    stepsPerEpisode = 80,
    datasetId?: string
  ) {
    const targetId = datasetId || this.state.activeDatasetId;
    const split = this.datasetManager.resolveTrainValTestSplits(targetId);
    const prep = new DataPreprocessor();
    prep.fit(split.train);

    const candidateAgent = new DQNAgent({ stateDim: 21, actionDim: 5 });
    const rewardEng =
      modelType === 'DQN_ADAPTIVE'
        ? new RewardEngine({ ...this.rewardEngineAdaptive.config, adaptiveEnabled: true })
        : new RewardEngine({ ...this.rewardEngineStandard.config, adaptiveEnabled: false });

    const env = new NetworkFlowEnv(split.train, prep, rewardEng, stepsPerEpisode);
    const history: any[] = [];
    const t0 = Date.now();

    for (let ep = 1; ep <= episodes; ep++) {
      let state = env.reset(true);
      let epReward = 0;
      let epLossSum = 0;
      let lossSteps = 0;
      let correctCount = 0;

      for (let s = 0; s < stepsPerEpisode; s++) {
        const sel = candidateAgent.selectAction(state, false);
        const res = env.step(sel.action, sel.recommendedResponse);
        epReward += res.reward;
        if (res.isCorrect) correctCount++;

        candidateAgent.remember(state, sel.actionIndex, res.reward, res.nextState, res.done);
        const loss = candidateAgent.replay();
        if (loss > 0) {
          epLossSum += loss;
          lossSteps++;
        }
        state = res.nextState;
        if (res.done) break;
      }

      const avgLoss = lossSteps > 0 ? epLossSum / lossSteps : 0;
      const accuracy = correctCount / stepsPerEpisode;
      const epMetric = {
        episode: ep,
        totalReward: epReward,
        avgLoss,
        accuracy,
        epsilon: candidateAgent.config.epsilon,
        stepCount: candidateAgent.getStepCount(),
        timestamp: Date.now(),
      };
      this.db.insertTrainingEpisode(epMetric, modelType);
      history.push(epMetric);
    }

    const trainingTimeMs = Date.now() - t0;
    const trainMetrics = this.evaluateOnSplit(modelType, split.train.slice(0, 4000), prep, this.baselineRF, candidateAgent);
    const valMetrics = this.evaluateOnSplit(modelType, split.val.length > 0 ? split.val : split.test, prep, this.baselineRF, candidateAgent);
    const testMetrics = this.evaluateOnSplit(modelType, split.test.length > 0 ? split.test : split.val, prep, this.baselineRF, candidateAgent);

    const versionRes = this.persistVersionWithRollbackCheck({
      modelType,
      datasetSource: split.datasetSource,
      trainingTimeMs,
      trainSamples: split.train.length,
      valSamples: split.val.length,
      testSamples: split.test.length,
      trainMetrics,
      valMetrics,
      testMetrics,
      weightsJson: JSON.stringify(candidateAgent.checkpoint()),
      scalerJson: JSON.stringify(prep.getScaler()),
      onPromote: () => {
        if (modelType === 'DQN_ADAPTIVE') {
          this.dqnAdaptive = candidateAgent;
          this.rewardEngineAdaptive = rewardEng;
        } else {
          this.dqnStandard = candidateAgent;
          this.rewardEngineStandard = rewardEng;
        }
        this.preprocessor = prep;
        this.trainSet = split.train;
        this.valSet = split.val;
        this.testSet = split.test;
        this.state.activeDatasetId = targetId;
      },
    });

    const lastEp = history[history.length - 1] || { accuracy: testMetrics.accuracy, totalReward: 0 };
    return {
      episodesTrained: episodes,
      trainingTimeMs,
      history,
      finalAccuracy: lastEp.accuracy,
      finalAvgReward: lastEp.totalReward / stepsPerEpisode,
      trainMetrics,
      valMetrics,
      testMetrics,
      version: versionRes.version,
      rolledBack: versionRes.rolledBack,
    };
  }

  private persistVersionWithRollbackCheck(params: {
    modelType: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE';
    datasetSource: string;
    trainingTimeMs: number;
    trainSamples: number;
    valSamples: number;
    testSamples: number;
    trainMetrics: PerformanceMetrics;
    valMetrics: PerformanceMetrics;
    testMetrics: PerformanceMetrics;
    weightsJson: string;
    scalerJson: string;
    onPromote: () => void;
  }): { version: ModelVersionRecord; rolledBack: boolean } {
    const existingVersions = this.db.getModelVersions(params.modelType);
    const nextNum = existingVersions.length + 1;
    const versionTag = `v1.${nextNum}.0`;
    const versionId = `${params.modelType.toLowerCase()}-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;

    const prevActive = existingVersions.find((v) => v.isActive);
    let rolledBack = false;
    let rollbackReason: string | undefined;

    // Automatic regression rollback guard: if a previously active trained model performs strictly better
    if (prevActive && prevActive.testMetrics && prevActive.testMetrics.totalCount > 0) {
      // Select models on the validation split only; the test split stays untouched for final reporting.
      const useVal = (prevActive.valMetrics?.totalCount ?? 0) > 0 && params.valMetrics.totalCount > 0;
      const prevM = useVal ? prevActive.valMetrics : prevActive.testMetrics;
      const newM = useVal ? params.valMetrics : params.testMetrics;
      const prevScore = prevM.f1Score || prevM.accuracy;
      const newScore = newM.f1Score || newM.accuracy;
      const prevFpr = prevM.fpr ?? 0;
      const newFpr = newM.fpr ?? 0;

      if (newScore < prevScore - 0.03 || newFpr > prevFpr + 0.08) {
        rolledBack = true;
        rollbackReason = `Auto-rollback triggered: new validation F1 (${(newScore * 100).toFixed(1)}%) / FPR (${(newFpr * 100).toFixed(1)}%) underperformed active ${prevActive.versionTag} (F1 ${(prevScore * 100).toFixed(1)}%, FPR ${(prevFpr * 100).toFixed(1)}%).`;
      }
    }

    const version: ModelVersionRecord = {
      versionId,
      versionTag,
      modelType: params.modelType,
      datasetSource: params.datasetSource,
      createdAt: Date.now(),
      isActive: !rolledBack,
      rolledBackFrom: rolledBack && prevActive ? prevActive.versionTag : undefined,
      rollbackReason,
      trainingTimeMs: params.trainingTimeMs,
      trainSamples: params.trainSamples,
      valSamples: params.valSamples,
      testSamples: params.testSamples,
      trainMetrics: params.trainMetrics,
      valMetrics: params.valMetrics,
      testMetrics: params.testMetrics,
      featureCount: 21,
    };

    this.db.saveModelVersion(version, params.weightsJson, params.scalerJson);

    if (!rolledBack) {
      params.onPromote();
      this.lastEvaluatedMetrics.set(params.modelType, version);
    }

    return { version, rolledBack };
  }

  /**
   * Launch non-blocking background training job with progress polling
   */
  public startTrainingJob(
    modelType: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE' | 'ALL',
    datasetId?: string,
    episodes = 25,
    stepsPerEpisode = 80
  ): TrainingJobStatus {
    const jobId = `JOB-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    const targetDatasetId = datasetId || this.state.activeDatasetId;
    const job: TrainingJobStatus = {
      jobId,
      modelType,
      datasetId: targetDatasetId,
      status: 'RUNNING',
      progressPct: 5,
      message: `Preparing chronological Train/Val/Test split for ${targetDatasetId}...`,
      startedAt: Date.now(),
    };
    this.trainingJobs.set(jobId, job);

    setImmediate(async () => {
      try {
        if (modelType === 'RANDOM_FOREST') {
          job.progressPct = 35;
          job.message = 'Training class-balanced Random Forest classifier on 21 features...';
          const res = this.trainBaseline(targetDatasetId);
          job.progressPct = 100;
          job.status = res.rolledBack ? 'ROLLED_BACK' : 'COMPLETED';
          job.completedAt = Date.now();
          job.resultVersion = res.version;
          job.message = res.rolledBack
            ? res.version.rollbackReason || 'Model rolled back to preserve accuracy.'
            : `Random Forest ${res.version.versionTag} trained & verified (Test Accuracy ${(res.testAccuracy * 100).toFixed(2)}%).`;
        } else if (modelType === 'ALL') {
          job.progressPct = 20;
          job.message = 'Training Random Forest classifier...';
          this.trainBaseline(targetDatasetId);
          await new Promise((r) => setImmediate(r));

          job.progressPct = 55;
          job.message = `Training Standard DQN (${episodes} episodes)...`;
          this.trainRLAgent('DQN_STANDARD', episodes, stepsPerEpisode, targetDatasetId);
          await new Promise((r) => setImmediate(r));

          job.progressPct = 85;
          job.message = `Training Adaptive DQN (${episodes} episodes)...`;
          const res = this.trainRLAgent('DQN_ADAPTIVE', episodes, stepsPerEpisode, targetDatasetId);
          job.progressPct = 100;
          job.status = res.rolledBack ? 'ROLLED_BACK' : 'COMPLETED';
          job.completedAt = Date.now();
          job.resultVersion = res.version;
          job.message = `All 3 models trained on ${res.version.datasetSource}.`;
        } else {
          job.progressPct = 35;
          job.message = `Training ${modelType} reinforcement agent (${episodes} episodes)...`;
          const res = this.trainRLAgent(modelType, episodes, stepsPerEpisode, targetDatasetId);
          job.progressPct = 100;
          job.status = res.rolledBack ? 'ROLLED_BACK' : 'COMPLETED';
          job.completedAt = Date.now();
          job.resultVersion = res.version;
          job.message = res.rolledBack
            ? res.version.rollbackReason || 'Model rolled back.'
            : `${modelType} ${res.version.versionTag} completed (Test Accuracy ${(res.testMetrics.accuracy * 100).toFixed(2)}%, F1 ${(res.testMetrics.f1Score * 100).toFixed(2)}%).`;
        }
      } catch (err: any) {
        job.status = 'FAILED';
        job.progressPct = 100;
        job.completedAt = Date.now();
        job.error = err?.message || 'Training failed';
        job.message = `Training error: ${job.error}`;
      }
    });

    return job;
  }

  public getTrainingJob(jobId: string): TrainingJobStatus | null {
    return this.trainingJobs.get(jobId) || null;
  }

  public rollbackToModelVersion(versionId: string): ModelVersionRecord {
    const activated = this.db.activateModelVersion(versionId);
    if (!activated) {
      throw new Error(`Model version '${versionId}' not found.`);
    }

    const weights = JSON.parse(activated.weightsJson || '{}');
    if (activated.version.modelType === 'RANDOM_FOREST') {
      this.baselineRF = RandomForestBaseline.fromJSON(weights);
    } else if (activated.version.modelType === 'DQN_STANDARD') {
      this.dqnStandard.loadCheckpoint(weights);
    } else {
      this.dqnAdaptive.loadCheckpoint(weights);
    }

    if (activated.scalerJson) {
      const scaler = JSON.parse(activated.scalerJson);
      if (scaler && scaler.featureDim === 21) {
        this.preprocessor.setScaler(scaler);
      }
    }

    this.lastEvaluatedMetrics.set(activated.version.modelType, activated.version);
    return activated.version;
  }

  public processSingleSample(
    record: NetworkFlowRecord,
    modelType?: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE',
    onlineLearn = true,
    operatingModeOverride?: OperatingMode
  ): PredictionResult {
    // Dataset rows (ORION / TSD-DDoS) have no IP columns: attach labelled simulated endpoints on a copy.
    record = withSimulatedEndpoints(record);
    const activeModel = modelType || this.state.activeModelType;
    const opMode = operatingModeOverride || this.state.operatingMode;
    const state = this.preprocessor.transform(record);

    let prediction: 0 | 1 = 0;
    let confidence = 0.5;
    let qVals: number[] | undefined;
    let recommendedResponse: DefenseResponseAction = 'MONITOR';

    const forensic = IpForensicsEngine.analyzeFlow(record);
    const hasRealIp =
      Boolean(record.srcIp) &&
      !forensic.srcIp.startsWith('Unavailable') &&
      !this.threatIntel.isProtectedIp(forensic.srcIp);

    const isAlreadyKilled = hasRealIp && (this.isIpKilled(forensic.srcIp) || this.isIpKilled(forensic.unmaskedRealIp));

    if (activeModel === 'RANDOM_FOREST') {
      const rfRes = this.baselineRF.predict(state);
      prediction = rfRes.prediction;
      confidence = rfRes.confidence;
      recommendedResponse =
        prediction === 0
          ? 'MONITOR'
          : confidence > 0.9
            ? 'ESCALATE_FOR_APPROVAL'
            : confidence > 0.75
              ? 'TEMPORARY_BLOCK'
              : 'RATE_LIMIT';
    } else {
      const agent = activeModel === 'DQN_ADAPTIVE' ? this.dqnAdaptive : this.dqnStandard;
      const dqnRes = agent.selectAction(state, !onlineLearn);
      prediction = dqnRes.action;
      confidence = dqnRes.confidence;
      qVals = dqnRes.qValues;
      recommendedResponse = dqnRes.recommendedResponse;
    }

    const rewardEng =
      activeModel === 'DQN_ADAPTIVE' ? this.rewardEngineAdaptive : this.rewardEngineStandard;
    const evalRes = rewardEng.evaluate(prediction, record.actualLabel);
    let finalReward = evalRes.reward;

    if (prediction === 1 && record.actualLabel === 1) {
      if (recommendedResponse !== 'MONITOR') finalReward += 2;
      else finalReward -= 2;
    } else if (prediction === 1 && record.actualLabel === 0) {
      finalReward -= 3;
    }

    if (onlineLearn && (activeModel === 'DQN_STANDARD' || activeModel === 'DQN_ADAPTIVE')) {
      const agent = activeModel === 'DQN_ADAPTIVE' ? this.dqnAdaptive : this.dqnStandard;
      const actIdx = prediction === 0 ? 0 : 3;
      agent.remember(state, actIdx, finalReward, state, false);
      agent.replay();
    }

    let mitigationStatus: PredictionResult['mitigationStatus'] = 'MONITORED';
    let firewallAction: PredictionResult['firewallAction'] = recommendedResponse;

    if (isAlreadyKilled) {
      mitigationStatus = 'KILLED_FIREWALL_DROP';
      const droppedPkts = record.totalFwdPackets || 1;
      const droppedBytes = record.totalFwdBytes || 0;
      this.db.incrementDroppedStats(forensic.srcIp, droppedPkts, droppedBytes);
      this.state.totalPacketsKilled += droppedPkts;
      this.state.totalBytesSaved += droppedBytes;
    } else if (prediction === 1) {
      mitigationStatus = 'ATTACK_IDENTIFIED_ALERT';
      if (hasRealIp && this.state.autoMitigate && confidence >= this.confidenceThresholds.rateLimitMax) {
        // Respect FirewallService mode gate cleanly (MONITOR never enforces OS block!)
        const actToRun =
          this.firewallService.executionMode === 'MONITOR'
            ? 'ESCALATE_FOR_APPROVAL'
            : recommendedResponse === 'TEMPORARY_BLOCK' || confidence >= this.confidenceThresholds.tempBlockMax
              ? 'TEMPORARY_BLOCK'
              : 'RATE_LIMIT';

        this.firewallService
          .applyPreventionAction({
            ip: forensic.srcIp,
            action: actToRun,
            reason: `Auto-Defense (${activeModel}): ${forensic.attackClassification}`,
            confidence,
            attackType: forensic.attackClassification,
          })
          .then(({ rule }) => {
            if (rule.status === 'ACTIVE' && rule.executionMode !== 'MONITOR') {
              this.state.activeKilledIpsCount = this.db.getBlacklistedIps().length;
            }
          })
          .catch(() => {});

        mitigationStatus =
          this.firewallService.executionMode === 'MONITOR' ? 'ESCALATED' : 'KILLED_FIREWALL_DROP';
      }

      const severity: SystemAlert['severity'] =
        confidence > 0.94 ? 'CRITICAL' : confidence > 0.82 ? 'HIGH' : confidence > 0.65 ? 'MEDIUM' : 'LOW';

      this.db.insertAlert({
        id: `alert-${Date.now()}-${Math.floor(Math.random() * 999)}`,
        timestamp: Date.now(),
        severity,
        title: `${severity}: ${forensic.attackClassification}`,
        message: `${Math.round(confidence * 100)}% confidence from ${forensic.srcIp}. Response: ${recommendedResponse}.`,
        srcIp: forensic.srcIp,
        attackType: forensic.attackClassification,
        recommendedAction: recommendedResponse,
        acknowledged: false,
      });

      this.db.insertIdsEvent({
        id: `IDS-DDOS-${Date.now().toString(36).toUpperCase()}-${Math.floor(Math.random() * 900 + 100)}`,
        timestamp: Date.now(),
        category: 'DDOS_DOS',
        srcIp: forensic.srcIp,
        dstIp: forensic.dstIp,
        severity,
        confidence,
        title: `${forensic.attackClassification} (${activeModel})`,
        evidence: forensic.explainabilityReasons,
        recommendedAction: recommendedResponse,
        preventionApplied: mitigationStatus === 'KILLED_FIREWALL_DROP',
        investigationStatus: 'OPEN',
      });
    }

    // Attach cached GeoIP synchronously if present; queue async lookup if eligible public IP
    let geo: GeoIpLookupResult | undefined;
    if (record.srcIp) {
      if (this.geoIpService.isPrivateOrReservedIp(record.srcIp) && (record.endpointsSimulated || opMode === 'SIMULATION')) {
        // Replayed dataset rows have no real origin: give each source a labelled, simulated location.
        geo = simulatedGeoForIp(record.srcIp);
      } else if (this.geoIpService.isPrivateOrReservedIp(record.srcIp)) {
        geo = {
          ip: record.srcIp,
          eligible: false,
          isPrivateOrReserved: true,
          status: 'PRIVATE_OR_RESERVED',
          country: 'Private / Reserved Network',
          countryCode: 'PRIV',
          city: 'Location unavailable',
          latitude: null,
          longitude: null,
          isp: 'Local / Reserved / Non-routable',
          asn: 'N/A',
          cachedAt: Date.now(),
          disclaimer: 'IP geolocation is approximate and does not identify an exact physical attacker location.',
        };
      } else {
        const cached = this.db.getCachedGeo(record.srcIp);
        if (cached) {
          geo = cached;
        } else {
          // Non-blocking background lookup for map enrichment
          this.geoIpService.lookupIp(record.srcIp).catch(() => {});
        }
      }
    }

    const protoName = record.protocol === 6 ? 'TCP' : record.protocol === 17 ? 'UDP' : 'ICMP';
    const activeVer = this.lastEvaluatedMetrics.get(activeModel)?.versionTag || 'untrained';
    const packetCount = (record.totalFwdPackets || 0) + (record.totalBwdPackets || 0);
    const byteCount = (record.totalFwdBytes || 0) + (record.totalBwdBytes || 0);

    const result: PredictionResult = {
      trafficId: record.id,
      timestamp: Date.now(),
      modelType: activeModel,
      modelVersion: activeVer,
      prediction,
      confidence,
      actualLabel: record.actualLabel,
      isCorrect: evalRes.isCorrect,
      reward: finalReward,
      qValues: qVals,
      recommendedResponse,
      attackType: forensic.attackClassification,
      severityLevel: record.severityLevel || (prediction === 1 ? 'High' : 'Normal'),
      stage: record.stage || 0,
      datasetSource: record.datasetSource || 'TSD-DDoS-2026',
      operatingMode: opMode,
      srcIp: forensic.srcIp,
      dstIp: forensic.dstIp,
      srcPort: record.srcPort,
      dstPort: record.dstPort,
      endpointsSimulated: record.endpointsSimulated,
      packetCount,
      byteCount,
      flowDuration: record.flowDuration,
      packetRate: Math.round(record.packetsPerSec),
      protocolName: protoName,
      httpsMetadataOnly: forensic.httpsMetadataOnly,
      geo,
      isMaskedOrSpoofed: forensic.isMaskedOrSpoofed,
      maskingType: forensic.maskingType,
      unmaskedRealIp: forensic.unmaskedRealIp,
      mitigationStatus,
      fingerprintId: forensic.fingerprint.id,
      firewallAction,
      reasons: forensic.explainabilityReasons,
      featureImportance: [
        { name: 'Packets/s', score: Math.min(1.0, record.packetsPerSec / 1000) },
        { name: 'SYN-ACK Imbalance', score: Math.min(1.0, (record.tcpFlags?.syn || 0) / Math.max(1, record.totalFwdPackets || 1)) },
        { name: 'Handshake Ratio', score: Math.min(1.0, (record.tcpFlags?.ack || 0) / Math.max(1, record.totalFwdPackets || 1)) },
        { name: 'RST Surge', score: Math.min(1.0, (record.tcpFlags?.rst || 0) / Math.max(1, record.totalFwdPackets || 1)) },
      ],
    };

    this.state.totalProcessed++;
    this.state.cumulativeReward += finalReward;
    this.state.currentStage = record.stage || 0;
    this.state.lastDetection = result;
    this.state.lastStatus = prediction === 1 ? 'ATTACK_DETECTED' : 'NORMAL_TRAFFIC';

    const ts = this.state.trafficStats;
    ts.total++;
    if (record.actualLabel === 0) ts.normal++;
    else ts.ddos++;
    if (prediction === 1 && record.actualLabel === 1) ts.tp++;
    else if (prediction === 0 && record.actualLabel === 0) ts.tn++;
    else if (prediction === 1 && record.actualLabel === 0) ts.fp++;
    else ts.fn++;

    this.state.recentDetections.unshift(result);
    if (this.state.recentDetections.length > 50) this.state.recentDetections.pop();

    this.db.insertPrediction(result);

    if (prediction === 1) {
      const originCat = this.classifyOriginCategory(result);
      void this.emitMapEventForPrediction(result, originCat);
    }

    return result;
  }

  public startSimulation(speedMs?: number): void {
    if (this.state.isRunning) return;
    if (speedMs) this.state.speedMs = speedMs;
    this.state.operatingMode = 'SIMULATION';
    this.state.isRunning = true;
    this.state.lastStatus = 'MONITORING';

    const pool = this.testSet.length > 0 ? this.testSet : this.dataset;

    this.timer = setInterval(() => {
      if (pool.length === 0) return;
      const record = pool[this.currentStreamIdx];
      this.currentStreamIdx = (this.currentStreamIdx + 1) % pool.length;
      this.processSingleSample(record, this.state.activeModelType, true, 'SIMULATION');
    }, this.state.speedMs);
  }

  public stopSimulation(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.state.isRunning = false;
    this.state.lastStatus = 'MONITORING';
  }

  public setModelType(type: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE'): void {
    this.state.activeModelType = type;
  }

  public resetSimulation(resetWeights = false): void {
    this.stopSimulation();
    this.currentStreamIdx = 0;
    this.state.totalProcessed = 0;
    this.state.cumulativeReward = 0;
    this.state.lastStatus = 'MONITORING';
    this.state.lastDetection = null;
    this.state.recentDetections = [];
    this.state.trafficStats = {
      total: 0,
      normal: 0,
      ddos: 0,
      tp: 0,
      tn: 0,
      fp: 0,
      fn: 0,
    };

    if (resetWeights) {
      this.dqnStandard.reset();
      this.dqnAdaptive.reset();
      this.rewardEngineStandard.reset();
      this.rewardEngineAdaptive.reset();
    }
  }

  public runModelComparison(): ModelComparisonResult[] {
    const pool = this.testSet.length > 0 ? this.testSet : this.dataset;
    const stages = [0, 1, 2, 3, 4];
    const stageNames: Record<number, string> = {
      0: 'Baseline Normal Traffic',
      1: 'Low-Severity / Early Flood',
      2: 'Moderate / App-Layer & Window Surge',
      3: 'High-Severity Volumetric SYN Flood',
      4: 'Held-Out / Unseen Campaign',
    };

    const models: ('RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE')[] = [
      'RANDOM_FOREST',
      'DQN_STANDARD',
      'DQN_ADAPTIVE',
    ];

    const results: ModelComparisonResult[] = [];

    for (const mType of models) {
      const t0 = Date.now();
      const allPreds: { prediction: 0 | 1; actual: 0 | 1; reward: number; stage: number }[] = [];

      for (const record of pool) {
        const x = this.preprocessor.transform(record);
        let pred: 0 | 1 = 0;

        if (mType === 'RANDOM_FOREST') {
          pred = this.baselineRF.predict(x).prediction;
        } else if (mType === 'DQN_STANDARD') {
          pred = this.dqnStandard.selectAction(x, true).action;
        } else {
          pred = this.dqnAdaptive.selectAction(x, true).action;
        }

        const rewEng = mType === 'DQN_ADAPTIVE' ? this.rewardEngineAdaptive : this.rewardEngineStandard;
        const evalRes = rewEng.evaluate(pred, record.actualLabel);

        allPreds.push({
          prediction: pred,
          actual: record.actualLabel,
          reward: evalRes.reward,
          stage: record.stage !== undefined ? record.stage : 1,
        });
      }

      const overallMetrics = NetworkFlowEnv.calculateMetrics(allPreds);
      const stageBreakdown = stages.map((stg) => {
        const stgPreds = allPreds.filter((p) => p.stage === stg);
        const m = NetworkFlowEnv.calculateMetrics(stgPreds);
        return {
          stage: stg,
          stageName: stageNames[stg],
          accuracy: m.accuracy,
          recall: m.recall,
          avgReward: m.avgReward,
        };
      });

      const modelNames: Record<string, string> = {
        RANDOM_FOREST: 'Random Forest Classifier (Balanced)',
        DQN_STANDARD: 'Standard DQN (Static Reward)',
        DQN_ADAPTIVE: 'Adaptive DQN (Consequence-Tuned)',
      };

      const activeVer = this.lastEvaluatedMetrics.get(mType);
      const isTrained =
        mType === 'RANDOM_FOREST'
          ? this.baselineRF.isTrained
          : mType === 'DQN_STANDARD'
            ? this.dqnStandard.isTrained
            : this.dqnAdaptive.isTrained;

      results.push({
        modelType: mType,
        modelName: modelNames[mType],
        isTrained,
        versionTag: activeVer?.versionTag,
        metrics: overallMetrics,
        stageBreakdown,
        trainingTimeMs: Date.now() - t0,
      });

      this.db.insertModelMetrics(mType, 0, overallMetrics);
    }

    return results;
  }

  /**
   * Resolves attack events, source clusters, and live telemetry state for the interactive
   * Leaflet Global Attack Intelligence Map. Never fabricates lat/lng or disguises simulated/manual data as live.
   */
  public async getAttackMapData(filters?: {
    attackType?: string;
    country?: string;
    severity?: string;
    hoursBack?: number;
    minutesBack?: number;
    originCategory?: string;
  }) {
    const preds = this.db.getRecentPredictions(500);
    const idsEvents = this.db.getIdsEvents(250);
    const distDecisions = this.db.getDistributedDecisions(40);
    const windowMs = filters?.minutesBack
      ? filters.minutesBack * 60 * 1000
      : filters?.hoursBack
        ? filters.hoursBack * 3600 * 1000
        : 0;
    const cutoff = windowMs > 0 ? Date.now() - windowMs : 0;
    const filterType = (filters?.attackType || 'ALL').toUpperCase();
    const filterSev = (filters?.severity || 'ALL').toLowerCase();
    const filterOrigin = (filters?.originCategory || 'ALL').toUpperCase();

    interface CandidateEvent {
      trafficId: string;
      srcIp: string;
      attackType: string;
      severity: string;
      timestamp: number;
      confidence: number;
      operatingMode: string;
      datasetSource: string;
      originCategory: AttackOriginCategory;
      geo?: GeoIpLookupResult;
    }

    const candidates: CandidateEvent[] = [];

    for (const p of preds) {
      if (p.prediction !== 1) continue;
      if (cutoff && p.timestamp < cutoff) continue;
      const aType = String(p.attackType || 'UNKNOWN_ATTACK');
      const sev = String(p.severityLevel || 'High');
      const originCat = this.classifyOriginCategory(p);
      if (filterType !== 'ALL' && aType.toUpperCase() !== filterType) continue;
      if (filterSev !== 'all' && sev.toLowerCase() !== filterSev) continue;
      if (filterOrigin !== 'ALL' && originCat !== filterOrigin) continue;
      candidates.push({
        trafficId: p.trafficId,
        srcIp: (p.srcIp || '').trim(),
        attackType: aType,
        severity: sev,
        timestamp: p.timestamp,
        confidence: p.confidence,
        operatingMode: p.operatingMode || 'MONITOR',
        datasetSource: p.datasetSource || 'LIVE_MONITOR',
        originCategory: originCat,
        geo: p.geo,
      });
    }

    for (const ev of idsEvents) {
      if (cutoff && ev.timestamp < cutoff) continue;
      if (ev.category === 'DDOS_DOS') continue; // Already represented in predictions
      const aType = String(ev.category);
      const sev = String(ev.severity || 'HIGH');
      const originCat: AttackOriginCategory = 'LIVE_DETECTION';
      if (filterType !== 'ALL' && aType.toUpperCase() !== filterType) continue;
      if (filterSev !== 'all' && sev.toLowerCase() !== filterSev) continue;
      if (filterOrigin !== 'ALL' && originCat !== filterOrigin) continue;
      candidates.push({
        trafficId: ev.id,
        srcIp: (ev.srcIp || '').trim(),
        attackType: aType,
        severity: sev,
        timestamp: ev.timestamp,
        confidence: ev.confidence,
        operatingMode: 'IDS_DETECTION',
        datasetSource: 'LIVE_MONITOR',
        originCategory: originCat,
      });
    }

    const distributedClusters: AttackMapClusterTelemetry[] = [];
    for (const d of distDecisions) {
      if (cutoff && d.timestamp < cutoff) continue;
      if (!d.detectedAttack && d.telemetry.clusters.length === 0) continue;
      const originCat: AttackOriginCategory =
        d.evaluationContext === 'CONTROLLED_SIMULATION' ? 'CONTROLLED_SIMULATION' : 'LIVE_DETECTION';
      if (filterOrigin !== 'ALL' && originCat !== filterOrigin) continue;

      const c0 = d.telemetry.clusters[0];
      distributedClusters.push({
        clusterId: c0?.clusterId ? `${d.id}-${c0.clusterId}` : d.id,
        timestamp: d.timestamp,
        evaluationContext: d.evaluationContext,
        originCategory: originCat,
        pattern: d.telemetry.inferredPattern,
        uniqueSourceIps: d.telemetry.uniqueSourceIps,
        uniqueSubnets: d.telemetry.sharedSubnetsObserved.length,
        topSubnet: c0?.topSubnet || d.telemetry.sharedSubnetsObserved[0]?.subnet || 'mixed/24',
        combinedRps: d.telemetry.globalRequestsPerSec,
        ipRotationVelocity: d.telemetry.ipRotationVelocity,
        newIpArrivalRate: d.telemetry.newIpArrivalRate,
        selectedAction: d.selectedAction,
        confidence: d.confidence,
        topCandidateIps: c0?.topCandidateIps || [],
        evidence: d.explanation,
      });

      // Also inspect any public candidate IPs in distributed cluster
      for (const candIp of (c0?.topCandidateIps || []).slice(0, 4)) {
        const cleanIp = (candIp || '').trim();
        if (!cleanIp) continue;
        const alreadyPresent = candidates.some((c) => c.srcIp === cleanIp && Math.abs(c.timestamp - d.timestamp) < 2000);
        if (!alreadyPresent) {
          candidates.push({
            trafficId: `${d.id}-${cleanIp}`,
            srcIp: cleanIp,
            attackType: d.telemetry.inferredPattern,
            severity: d.telemetry.severity || 'High',
            timestamp: d.timestamp,
            confidence: d.confidence,
            operatingMode: d.evaluationContext,
            datasetSource: 'DISTRIBUTED_RL',
            originCategory: originCat,
          });
        }
      }
    }

    const markers: any[] = [];
    const countryCounts: Record<string, number> = {};
    const originCounts: Record<AttackOriginCategory, number> = {
      LIVE_DETECTION: 0,
      CONTROLLED_SIMULATION: 0,
      DATASET_RECORD: 0,
      MANUAL_PROBE: 0,
    };
    const severityCounts: Record<string, number> = {
      Critical: 0,
      High: 0,
      Moderate: 0,
      Low: 0,
    };
    const uniqueIps = new Set<string>();

    let privateExcludedCount = 0;
    let unavailableGeoCount = 0;

    // Resolve unique eligible public IPs cleanly in parallel batches
    const publicIpsToResolve = Array.from(
      new Set(
        candidates
          .map((c) => c.srcIp)
          .filter((ip) => Boolean(ip && !ip.startsWith('Unavailable') && !this.geoIpService.isPrivateOrReservedIp(ip)))
      )
    ).slice(0, 40);

    const resolvedMap = new Map<string, GeoIpLookupResult>();
    await Promise.all(
      publicIpsToResolve.map(async (ip) => {
        const geo = await this.geoIpService.lookupIp(ip);
        resolvedMap.set(ip, geo);
      })
    );

    for (const a of candidates) {
      originCounts[a.originCategory] = (originCounts[a.originCategory] || 0) + 1;
      const normSev =
        a.severity.toLowerCase() === 'critical'
          ? 'Critical'
          : a.severity.toLowerCase() === 'high'
            ? 'High'
            : a.severity.toLowerCase() === 'low'
              ? 'Low'
              : 'Moderate';
      severityCounts[normSev] = (severityCounts[normSev] || 0) + 1;

      const ip = a.srcIp;
      if (!ip || ip.startsWith('Unavailable') || this.geoIpService.isPrivateOrReservedIp(ip)) {
        privateExcludedCount++;
        continue;
      }

      uniqueIps.add(ip);

      let geo = a.geo && a.geo.status === 'RESOLVED' ? a.geo : resolvedMap.get(ip);
      if (!geo || geo.status === 'UNAVAILABLE') {
        geo = await this.geoIpService.lookupIp(ip);
      }

      if (geo.status !== 'RESOLVED' || geo.latitude === null || geo.longitude === null) {
        unavailableGeoCount++;
        continue;
      }

      if (filters?.country && filters.country !== 'ALL' && geo.country !== filters.country) {
        continue;
      }

      countryCounts[geo.country] = (countryCounts[geo.country] || 0) + 1;
      markers.push({
        trafficId: a.trafficId,
        srcIp: ip,
        country: geo.country,
        countryCode: geo.countryCode,
        city: geo.city,
        latitude: geo.latitude,
        longitude: geo.longitude,
        isp: geo.isp,
        asn: geo.asn,
        attackType: a.attackType,
        severity: a.severity,
        timestamp: a.timestamp,
        confidence: a.confidence,
        operatingMode: a.operatingMode,
        originCategory: a.originCategory,
        datasetSource: a.datasetSource,
      });
    }

    return {
      markers,
      totalAttacksMatched: candidates.length,
      mappedMarkersCount: markers.length,
      uniqueSourceIpsCount: uniqueIps.size,
      privateExcludedCount,
      unavailableGeoCount,
      originCounts,
      severityCounts,
      distributedClusters: distributedClusters.slice(0, 12),
      liveStatus: this.getLiveTelemetryStatus(),
      countryDistribution: Object.entries(countryCounts)
        .map(([country, count]) => ({ country, count }))
        .sort((a, b) => b.count - a.count),
      disclaimer:
        'IP geolocation is approximate and does not identify an exact physical attacker location. Private, loopback, and reserved IPs are excluded from the public map, and simulated/dataset/manual probes are strictly labeled.',
    };
  }

  public getReportData(filters?: {
    startDate?: number;
    endDate?: number;
    attackType?: string;
    severity?: string;
    country?: string;
  }) {
    // Give replayed rows with non-routable IPs (e.g. 10.0.0.x) a labelled simulated location,
    // including rows saved earlier. Real public-IP geo and live MONITOR rows are left untouched.
    const preds = this.db.getRecentPredictions(1000).map((p) => {
      const needsSimGeo =
        p.srcIp &&
        (!p.geo || p.geo.status !== 'RESOLVED') &&
        this.geoIpService.isPrivateOrReservedIp(p.srcIp) &&
        (p.operatingMode === 'SIMULATION' || p.datasetSource !== 'LIVE_MONITOR');
      return needsSimGeo ? { ...p, geo: simulatedGeoForIp(p.srcIp as string) } : p;
    });
    const filtered = preds.filter((p) => {
      if (filters?.startDate && p.timestamp < filters.startDate) return false;
      if (filters?.endDate && p.timestamp > filters.endDate) return false;
      if (filters?.attackType && filters.attackType !== 'ALL' && p.attackType !== filters.attackType) return false;
      if (filters?.severity && filters.severity !== 'ALL' && p.severityLevel !== filters.severity) return false;
      if (filters?.country && filters.country !== 'ALL' && p.geo?.country !== filters.country) return false;
      return true;
    });

    const attackSummary: Record<string, number> = {};
    let falsePositives = 0;
    for (const p of filtered) {
      if (p.prediction === 1) {
        const key = String(p.attackType || 'UNKNOWN_ATTACK');
        attackSummary[key] = (attackSummary[key] || 0) + 1;
      }
      if (p.prediction === 1 && p.actualLabel === 0) falsePositives++;
    }

    return {
      generatedAt: Date.now(),
      operatingMode: this.state.operatingMode,
      activeModelType: this.state.activeModelType,
      datasets: this.datasetManager.listDatasets().map((d) => ({
        id: d.id,
        datasetSource: d.datasetSource,
        fileName: d.fileName,
        status: d.status,
        recordCount: d.recordCount,
        sha256Verified: d.sha256Verified,
      })),
      modelVersions: this.db.getModelVersions(),
      firewallHistory: this.db.getFirewallLogs(200),
      falsePositivesCount: falsePositives,
      totalRecords: filtered.length,
      attackSummary,
      events: filtered.slice(0, 400),
    };
  }

  // =====================================================================
  // Upgraded Distributed Multi-IP Behavioral Double-DQN Operations
  // =====================================================================

  /**
   * Trains the 18-feature, 8-action Distributed Double-DQN agent using Prioritized Experience Replay,
   * Target Network sync, Welford reward normalization, and safe learning boundaries (never executes OS blocks).
   */
  public trainDistributedDoubleDQN(
    episodes = 24,
    stepsPerEpisode = 18
  ): {
    episodesTrained: number;
    trainingTimeMs: number;
    history: DistributedTrainingEpisode[];
    stability: ReturnType<DistributedDoubleDQNAgent['getStabilityMetrics']>;
    versionTag: string;
    finalAccuracy: number;
    finalFpr: number;
    legitPreservation: number;
  } {
    const safeEpisodes = Math.max(4, Math.min(120, Math.floor(episodes)));
    const safeSteps = Math.max(6, Math.min(40, Math.floor(stepsPerEpisode)));
    const scenarioCycle: DistributedScenarioId[] = [
      'SCENARIO_E_LEGITIMATE_SPIKE',
      'SCENARIO_A_SINGLE_IP_FLOOD',
      'SCENARIO_C_IP_ROTATION',
      'SCENARIO_D_LOW_RATE_1000_IPS',
      'SCENARIO_B_MULTI_IP_FLOOD',
      'SCENARIO_F_MIXED_TRAFFIC',
    ];

    this.distributedAgent.safeLearningMode = true;
    const sim = new DistributedAttackSimulator();
    const correlator = new DistributedBehavioralCorrelator();
    const history: DistributedTrainingEpisode[] = [];
    const t0 = Date.now();

    for (let ep = 1; ep <= safeEpisodes; ep++) {
      correlator.reset();
      let epRawReward = 0;
      let epNormReward = 0;
      let epLossSum = 0;
      let lossCnt = 0;
      let correct = 0;
      let fp = 0;
      let tn = 0;
      let legitSum = 0;
      let effSum = 0;
      const actionsHistogram: Record<string, number> = {};

      // Initial state
      const initWin = sim.generateScenarioWindow(scenarioCycle[ep % scenarioCycle.length], Date.now(), 0.9);
      let curTel = correlator.analyzeWindow(initWin.events, initWin.windowDurationSec, true);
      let curTruth = initWin.groundTruth;

      for (let step = 0; step < safeSteps; step++) {
        const sel = this.distributedAgent.selectAction(curTel.normalizedState18, false);
        const outcome = this.distributedAgent.rewardEngine.evaluateActionOutcome(curTel, sel.action, curTruth);
        const predAttack: 0 | 1 = outcome.detectedAttack ? 1 : 0;

        if (predAttack === curTruth) correct += 1;
        if (predAttack === 1 && curTruth === 0) fp += 1;
        if (predAttack === 0 && curTruth === 0) tn += 1;

        epRawReward += outcome.rawReward;
        epNormReward += outcome.normalizedReward;
        legitSum += outcome.legitimateTrafficPreserved;
        effSum += outcome.mitigationEffectiveness;
        actionsHistogram[sel.action] = (actionsHistogram[sel.action] || 0) + 1;

        // Next scenario step (interleaving normal spikes + rotating/distributed floods)
        const nextScenario = scenarioCycle[(ep + step + 1) % scenarioCycle.length];
        const nextWin = sim.generateScenarioWindow(nextScenario, Date.now() + (step + 1) * 5000, 0.85 + ((step % 4) * 0.1));
        const nextTel = correlator.analyzeWindow(nextWin.events, nextWin.windowDurationSec, true);
        const done = step === safeSteps - 1;

        this.distributedAgent.remember(
          curTel.normalizedState18,
          sel.actionIndex,
          outcome.normalizedReward,
          nextTel.normalizedState18,
          done
        );
        const tdLoss = this.distributedAgent.replay();
        if (tdLoss > 0) {
          epLossSum += tdLoss;
          lossCnt += 1;
        }

        curTel = nextTel;
        curTruth = nextWin.groundTruth;
      }

      this.distributedAgent.markEpisodeComplete();
      const stability = this.distributedAgent.getStabilityMetrics();
      const epRec: DistributedTrainingEpisode = {
        episode: ep,
        timestamp: Date.now(),
        totalReward: Number(epRawReward.toFixed(2)),
        avgNormalizedReward: Number((epNormReward / safeSteps).toFixed(3)),
        avgTdLoss: Number((lossCnt > 0 ? epLossSum / lossCnt : 0).toFixed(4)),
        meanQValue: stability.meanQValue,
        accuracy: Number((correct / safeSteps).toFixed(4)),
        falsePositiveRate: Number((fp + tn > 0 ? fp / (fp + tn) : 0).toFixed(4)),
        legitimatePreservationRate: Number((legitSum / safeSteps).toFixed(4)),
        mitigationEffectiveness: Number((effSum / safeSteps).toFixed(4)),
        epsilon: stability.epsilon,
        learningRate: stability.effectiveLearningRate,
        stepCount: stability.stepCount,
        actionsHistogram,
      };
      this.db.insertDistributedTrainingEpisode(epRec);
      history.push(epRec);
    }

    const existingCps = this.db.getDistributedCheckpoints(50);
    const versionTag = `v2.${existingCps.length + 1}.0-ddqn`;
    this.distributedAgent.versionTag = versionTag;

    const last = history[history.length - 1];
    this.db.saveDistributedCheckpoint({
      versionId: `DDQN-${Date.now().toString(36).toUpperCase()}`,
      versionTag,
      episodesTrained: safeEpisodes,
      finalAccuracy: last?.accuracy ?? 0,
      finalFpr: last?.falsePositiveRate ?? 0,
      legitPreservation: last?.legitimatePreservationRate ?? 1,
      checkpointJson: JSON.stringify(this.distributedAgent.checkpoint()),
    });

    return {
      episodesTrained: safeEpisodes,
      trainingTimeMs: Date.now() - t0,
      history,
      stability: this.distributedAgent.getStabilityMetrics(),
      versionTag,
      finalAccuracy: last?.accuracy ?? 0,
      finalFpr: last?.falsePositiveRate ?? 0,
      legitPreservation: last?.legitimatePreservationRate ?? 1,
    };
  }

  /**
   * Runs a controlled isolated distributed scenario simulation (A..F or full shifting adaptive sequence)
   * using synthetic non-routable IPs and evaluates the trained Double-DQN response step by step.
   */
  public async runDistributedScenarioSimulation(
    scenarioChoice: DistributedScenarioId | 'ALL_ADAPTIVE_SEQUENCE' = 'ALL_ADAPTIVE_SEQUENCE',
    steps = 6,
    stageMitigationRule = true
  ): Promise<{
    scenarioChoice: string;
    timeline: DistributedDecisionRecord[];
    summary: {
      avgAccuracy: number;
      avgEffectiveness: number;
      avgLegitPreservation: number;
      totalRawReward: number;
      actionTransitions: number;
    };
  }> {
    const safeSteps = Math.max(1, Math.min(18, Math.floor(steps)));
    const sequence: DistributedScenarioId[] =
      scenarioChoice === 'ALL_ADAPTIVE_SEQUENCE'
        ? [
            'SCENARIO_E_LEGITIMATE_SPIKE',
            'SCENARIO_A_SINGLE_IP_FLOOD',
            'SCENARIO_B_MULTI_IP_FLOOD',
            'SCENARIO_C_IP_ROTATION',
            'SCENARIO_D_LOW_RATE_1000_IPS',
            'SCENARIO_F_MIXED_TRAFFIC',
            'SCENARIO_E_LEGITIMATE_SPIKE',
          ]
        : Array.from({ length: safeSteps }, () => scenarioChoice);

    this.distributedCorrelator.reset();
    const timeline: DistributedDecisionRecord[] = [];
    let correct = 0;
    let effSum = 0;
    let legitSum = 0;
    let rawRewardSum = 0;
    let transitions = 0;
    let prevAction = '';

    for (let i = 0; i < sequence.length; i++) {
      const scId = sequence[i];
      const tStart = performance.now();
      const win = this.distributedSimulator.generateScenarioWindow(scId, Date.now() + i * 5000, 1.0);
      const telemetry = this.distributedCorrelator.analyzeWindow(win.events, win.windowDurationSec, true);
      const sel = this.distributedAgent.selectAction(telemetry.normalizedState18, true);
      const detEnd = performance.now();

      const outcome = this.distributedAgent.rewardEngine.evaluateActionOutcome(telemetry, sel.action, win.groundTruth);
      const pred: 0 | 1 = outcome.detectedAttack ? 1 : 0;
      if (pred === win.groundTruth) correct += 1;
      effSum += outcome.mitigationEffectiveness;
      legitSum += outcome.legitimateTrafficPreserved;
      rawRewardSum += outcome.rawReward;
      if (prevAction && prevAction !== sel.action) transitions += 1;
      prevAction = sel.action;

      if (stageMitigationRule && sel.action !== 'ALLOW_TRAFFIC' && sel.action !== 'INCREASE_MONITORING') {
        await this.applyDistributedProgressiveAction(sel.action, telemetry, sel.confidence);
      }

      const mitEnd = performance.now();
      const rec: DistributedDecisionRecord = {
        id: `DDEC-${Date.now().toString(36).toUpperCase()}-${i}-${Math.floor(Math.random() * 900 + 100)}`,
        timestamp: Date.now() + i,
        evaluationContext: 'CONTROLLED_SIMULATION',
        scenarioId: scId,
        telemetry,
        selectedAction: sel.action,
        actionIndex: sel.actionIndex,
        qValues: sel.qValues.map((q) => Number(q.toFixed(3))),
        confidence: Number(sel.confidence.toFixed(3)),
        rawReward: outcome.rawReward,
        normalizedReward: outcome.normalizedReward,
        mitigationEffectiveness: outcome.mitigationEffectiveness,
        legitimateTrafficPreserved: outcome.legitimateTrafficPreserved,
        falsePositiveRateWindow: win.groundTruth === 0 && pred === 1 ? 1 : 0,
        detectionLatencyMs: Number(Math.max(0.1, detEnd - tStart).toFixed(3)),
        mitigationResponseMs: Number(Math.max(0.1, mitEnd - detEnd).toFixed(3)),
        detectedAttack: outcome.detectedAttack,
        groundTruthAttack: win.groundTruth,
        explanation: outcome.explanation,
        checkpointVersion: this.distributedAgent.versionTag,
      };
      this.db.insertDistributedDecision(rec);
      this.latestDistributedDecision = rec;
      this.emitDistributedClustersToMap(rec);
      timeline.push(rec);
    }

    const n = Math.max(1, timeline.length);
    return {
      scenarioChoice,
      timeline,
      summary: {
        avgAccuracy: Number((correct / n).toFixed(4)),
        avgEffectiveness: Number((effSum / n).toFixed(4)),
        avgLegitPreservation: Number((legitSum / n).toFixed(4)),
        totalRawReward: Number(rawRewardSum.toFixed(2)),
        actionTransitions: transitions,
      },
    };
  }

  public async applyDistributedProgressiveAction(
    action: DistributedDecisionRecord['selectedAction'],
    telemetry: DistributedDecisionRecord['telemetry'],
    confidence: number
  ): Promise<{ rule?: FirewallRule; message: string }> {
    if (action === 'ALLOW_TRAFFIC' || action === 'INCREASE_MONITORING') {
      return { message: `Passive policy (${action}) requires no firewall modification.` };
    }

    let fwAction: FirewallRule['action'] = 'PER_IP_RATE_LIMIT';
    let target = 'GLOBAL_INGRESS';
    let ratePps = 250;

    const topCluster = telemetry.clusters[0];
    const candidateIp = topCluster?.topCandidateIps?.[0];
    const candidateSubnet = topCluster?.topSubnet || telemetry.sharedSubnetsObserved?.[0]?.subnet;

    if (action === 'PER_IP_RATE_LIMIT') {
      fwAction = 'PER_IP_RATE_LIMIT';
      target = candidateIp || '198.51.100.240';
      ratePps = 80;
    } else if (action === 'TEMP_BLOCK_VERIFIED_SOURCE') {
      fwAction = 'TEMPORARY_BLOCK';
      target = candidateIp || '198.51.100.240';
    } else if (action === 'SUBNET_RATE_LIMIT') {
      fwAction = 'SUBNET_RATE_LIMIT';
      target = candidateSubnet && candidateSubnet.includes('/') ? candidateSubnet : '198.51.100.0/24';
      ratePps = 350;
    } else if (action === 'GLOBAL_RATE_LIMIT') {
      fwAction = 'GLOBAL_RATE_LIMIT';
      target = 'GLOBAL_INGRESS';
      ratePps = 600;
    } else if (action === 'CHALLENGE_VERIFICATION') {
      fwAction = 'CHALLENGE_VERIFICATION';
      target = 'GLOBAL_INGRESS';
    } else if (action === 'ESCALATE_UPSTREAM') {
      fwAction = 'ESCALATE_UPSTREAM';
      target = 'GLOBAL_INGRESS';
    }

    try {
      const { rule } = await this.firewallService.applyPreventionAction({
        ip: target,
        action: fwAction,
        reason: `Adaptive Double-DQN (${telemetry.inferredPattern}) -> ${action}`,
        evidence: topCluster?.evidence || [
          `Global RPS=${telemetry.globalRequestsPerSec}, Unique IPs=${telemetry.uniqueSourceIps}, Rotation=${telemetry.ipRotationVelocity}`,
        ],
        confidence,
        durationMinutes: 10,
        rateLimitPps: ratePps,
        attackType: telemetry.inferredPattern,
        isManualAdminRequest: fwAction !== 'TEMPORARY_BLOCK',
      });
      return { rule, message: `Staged ${fwAction} rule ${rule.ruleId} for ${target} (${rule.executionMode}).` };
    } catch (err: any) {
      return { message: err?.message || 'Safeguard prevented rule application.' };
    }
  }

  public runDistributedFourWayBenchmark(windowsPerScenario = 6): DistributedApproachBenchmark[] {
    const untrained = [
      !this.baselineRF.isTrained && 'Random Forest',
      !this.dqnAdaptive.isTrained && 'Adaptive DQN (21-feature)',
      this.distributedAgent.getStabilityMetrics().stepCount === 0 && 'Distributed Double-DQN',
    ].filter(Boolean);
    if (untrained.length > 0) {
      throw new Error(`Train these models before running the benchmark: ${untrained.join(', ')}.`);
    }
    const results = this.distributedEvaluator.runFourWayBenchmark({
      adaptiveAgent: this.distributedAgent,
      existingDqn: this.dqnAdaptive,
      randomForest: this.baselineRF,
      preprocessor: this.preprocessor,
      windowsPerScenario,
    });
    this.db.saveDistributedBenchmark(results, 'CONTROLLED_SIMULATION');
    return results;
  }

  public updateDistributedRewardWeights(weights: Partial<DistributedRewardWeights>): DistributedRewardWeights {
    this.distributedAgent.rewardEngine.reset(weights);
    return this.distributedAgent.rewardEngine.weights;
  }

  public getDistributedRLStatus() {
    const now = Date.now();
    this.liveDistributedWindow = this.liveDistributedWindow.filter((e) => now - e.timestamp <= 10_000);
    const liveTelemetry = this.distributedCorrelator.analyzeWindow(this.liveDistributedWindow, 10.0, false);
    const recentDecisions = this.db.getDistributedDecisions(60);
    const episodes = this.db.getDistributedTrainingEpisodes(150);
    const checkpoints = this.db.getDistributedCheckpoints(20);
    const latestBench = this.db.getLatestDistributedBenchmark();
    const rules = this.db.getFirewallRules().slice(0, 30);

    return {
      isTrained: this.distributedAgent.isTrained,
      versionTag: this.distributedAgent.versionTag,
      safeLearningMode: this.distributedAgent.safeLearningMode,
      firewallExecutionMode: this.firewallService.executionMode,
      stability: this.distributedAgent.getStabilityMetrics(),
      rewardWeights: this.distributedAgent.rewardEngine.weights,
      liveTelemetry,
      latestDecision: this.latestDistributedDecision || recentDecisions[0] || null,
      recentDecisions,
      episodes,
      checkpoints,
      scenarios: DISTRIBUTED_SCENARIOS,
      latestBenchmark: latestBench,
      recentMitigationRules: rules,
    };
  }
}
