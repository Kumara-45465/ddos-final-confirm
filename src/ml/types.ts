/**
 * Core type definitions for AI-Enabled DDoS Detection & Prevention System
 * Datasets: Orion 2026 & TSD-DDoS 2026
 */

export type DatasetSourceName =
  | 'TSD-DDoS-2026'
  | 'ORION-2026'
  | 'LIVE_MONITOR'
  | 'MANUAL_PROBE'
  | 'DISTRIBUTED_RL';
export type AttackOriginCategory =
  | 'LIVE_DETECTION'
  | 'CONTROLLED_SIMULATION'
  | 'DATASET_RECORD'
  | 'MANUAL_PROBE';
export type RecordGranularity = 'TIME_WINDOW_5S' | 'FLOW';
export type AttackSeverityLevel = 'Normal' | 'Low' | 'Moderate' | 'High' | 'Critical';

export type DDoSAttackCategory =
  | 'BENIGN'
  | 'SYN_FLOOD'
  | 'UDP_FLOOD'
  | 'ICMP_FLOOD'
  | 'HTTP_FLOOD'
  | 'HTTPS_METADATA_ANOMALY'
  | 'DNS_AMPLIFICATION'
  | 'TCP_CONNECTION_EXHAUSTION'
  | 'VOLUMETRIC_ATTACK'
  | 'DISTRIBUTED_ATTACK'
  | 'LOW_RATE_ATTACK'
  | 'SUSPICIOUS_ANOMALY'
  | 'UNKNOWN_ATTACK';

export type DefenseResponseAction =
  | 'MONITOR'
  | 'ALERT'
  | 'RATE_LIMIT'
  | 'TEMPORARY_BLOCK'
  | 'ESCALATE_FOR_APPROVAL';

export type OperatingMode = 'MONITOR' | 'SIMULATION';

export interface NetworkFlowRecord {
  id: string;
  timestamp: number;
  // Core flow / time-window telemetry
  flowDuration: number;        // microseconds (5,000,000 for TSD-DDoS 5s window)
  totalFwdPackets: number;
  totalBwdPackets: number;
  totalFwdBytes: number;
  totalBwdBytes: number;
  packetsPerSec: number;
  bytesPerSec: number;
  avgPacketSize: number;
  protocol: number;            // 6=TCP, 17=UDP, 1=ICMP
  tcpFlags: {
    syn: number;
    ack: number;
    fin: number;
    rst: number;
    psh: number;
    urg: number;
    synAck?: number;
  };
  // Labels & provenance
  actualLabel: 0 | 1;          // 0 = NORMAL, 1 = DDOS
  attackType?: DDoSAttackCategory | string;
  severityLevel?: AttackSeverityLevel;
  stage?: number;
  datasetSource?: DatasetSourceName;
  sourceFile?: string;
  granularity?: RecordGranularity;
  timeWindowSerial?: number;
  rawFeatures?: Record<string, string | number>;
  featureMappingMask?: boolean[]; // Length 21: true if directly mapped/engineered, false if absent in source
  // Network & IP Intelligence metadata
  srcIp?: string;
  dstIp?: string;
  srcPort?: number;
  dstPort?: number;
  /** True when srcIp/dstIp were attached at replay time because the dataset has no IP columns. */
  endpointsSimulated?: boolean;
  isMaskedOrSpoofed?: boolean;
  maskingType?: 'DIRECT' | 'TOR_NODE' | 'RESIDENTIAL_PROXY' | 'SPOOFED_IP_TTL_ANOMALY' | 'FORWARDED_HEADER_CHAIN';
  unmaskedRealIp?: string;
  geoCountry?: string;
  geoCity?: string;
  geoLat?: number | null;
  geoLng?: number | null;
  isp?: string;
  asn?: string;
  ttl?: number;
  expectedTtl?: number;
  fingerprintId?: string;
  httpsMetadataOnly?: boolean; // True for TLS/443 metadata inspection (never decrypted)
}

export interface DatasetFeatureMappingEntry {
  targetFeatureIndex: number;
  targetFeatureName: string;
  sourceColumn: string | null;
  mappingStatus: 'DIRECT' | 'ENGINEERED' | 'UNMAPPED_NULL';
  notes: string;
}

export interface DatasetValidationReport {
  valid: boolean;
  errors: string[];
  warnings: string[];
  totalRowsRaw: number;
  validRowsParsed: number;
  missingValueCells: number;
  invalidRowsSkipped: number;
  duplicateRowsDetected: number;
  classDistribution: Record<string, number>;
  imbalanceRatio: number;
  granularity: RecordGranularity;
  featureMapping: DatasetFeatureMappingEntry[];
}

export interface DatasetDescriptor {
  id: string;
  datasetSource: DatasetSourceName;
  fileName: string;
  fileSizeBytes: number;
  sha256: string;
  sha256Verified?: boolean;
  uploadedAt: number;
  status: 'READY' | 'PENDING_UPLOAD' | 'UNLABELED_ARCHIVE' | 'ERROR';
  splitRole?: 'TRAIN' | 'TEST' | 'COMBINED' | 'UNLABELED';
  taskType?: 'DETECTION' | 'SEVERITY' | 'GENERAL';
  columns: string[];
  recordCount: number;
  attackCategories: string[];
  validation: DatasetValidationReport;
}

export interface AttackFingerprint {
  id: string;
  attackType: string;
  relatedSourcesCount: number;
  totalPackets: number;
  attackConfidence: number;
  status: 'ACTIVE' | 'MITIGATING' | 'RESOLVED';
  firstSeen: number;
  lastSeen: number;
  protocol: string;
  characteristics: string;
  sampleIps: string[];
}

export interface FirewallRule {
  ruleId: string;
  ip: string;
  firewallType: 'iptables' | 'nftables' | 'windows_netsh' | 'windows_powershell';
  action:
    | 'ALLOW'
    | 'RATE_LIMIT'
    | 'PER_IP_RATE_LIMIT'
    | 'SUBNET_RATE_LIMIT'
    | 'GLOBAL_RATE_LIMIT'
    | 'CHALLENGE_VERIFICATION'
    | 'TEMPORARY_BLOCK'
    | 'DROP'
    | 'ESCALATE_FOR_APPROVAL'
    | 'ESCALATE_UPSTREAM';
  executionMode: 'MONITOR' | 'SIMULATION' | 'OS_ENFORCED';
  status: 'ACTIVE' | 'EXPIRED' | 'RELEASED' | 'PENDING_APPROVAL' | 'FAILED' | 'ROLLED_BACK';
  createdAt: number;
  expiresAt?: number;
  durationMinutes?: number;
  reason: string;
  evidence?: string[];
  confidence: number;
  command: string;
  packetsDropped: number;
  bytesDropped: number;
  rateLimitLimit?: string;
  verifiedOnOs?: boolean;
  osError?: string;
}

export interface FirewallLogEntry {
  id: string;
  timestamp: number;
  srcIp: string;
  dstIp: string;
  protocol: string;
  port: number;
  attackType: string;
  confidence: number;
  firewallType: string;
  action: string;
  ruleId: string;
  packetsDropped: number;
  bytesDropped: number;
  duration: string;
  status: 'SIMULATED' | 'OS_APPLIED' | 'MONITOR_LOGGED' | 'FAILED' | 'ROLLED_BACK' | 'PENDING_APPROVAL';
  errorMessage?: string;
}

export interface SystemAlert {
  id: string;
  timestamp: number;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  title: string;
  message: string;
  srcIp?: string;
  attackType?: string;
  recommendedAction?: DefenseResponseAction;
  acknowledged: boolean;
}

export interface BlacklistedIpRecord {
  ip: string;
  unmaskedRealIp: string;
  maskingType: string;
  reason: string;
  threatScore: number;
  packetsDropped: number;
  bytesDropped: number;
  addedAt: number;
  expiresAt?: number;
  status: 'ACTIVE_BLOCK' | 'NULL_ROUTE' | 'QUARANTINE' | 'SIMULATED_BLOCK';
  firewallRule: string;
  lastSeenAttack: string;
}

export interface GeoIpLookupResult {
  ip: string;
  eligible: boolean;
  isPrivateOrReserved: boolean;
  status: 'RESOLVED' | 'UNAVAILABLE' | 'PRIVATE_OR_RESERVED';
  country: string;
  countryCode: string;
  city: string;
  latitude: number | null;
  longitude: number | null;
  isp: string;
  asn: string;
  cachedAt: number;
  disclaimer: string;
  provider?: string;
  cacheHit?: boolean;
  errorMessage?: string;
}

export interface IpReputationRecord {
  ip: string;
  listStatus: 'NONE' | 'WHITELIST' | 'BLACKLIST' | 'TRUSTED';
  protectedSystemIp: boolean;
  reputationScore: number; // 0 (clean) to 100 (malicious)
  abuseIpDbConfigured: boolean;
  abuseConfidenceScore: number | null;
  abuseTotalReports: number | null;
  geo: GeoIpLookupResult;
  historicalAttackCount: number;
  lastSeenAt: number | null;
  lastAttackType: string | null;
  notes: string;
}

export type ActionType = 0 | 1; // 0 = NORMAL/MONITOR, 1 = DDOS/ATTACK

export interface FeatureVector {
  values: number[];
  featureNames: string[];
}

export interface RewardConfig {
  rewardTP: number;
  rewardTN: number;
  penaltyFP: number;
  penaltyFN: number;
  adaptiveEnabled: boolean;
  adaptiveWindowSize: number;
  fnThreshold: number;
  fpThreshold: number;
  fnPenaltyStep: number;
  fpPenaltyStep: number;
  minPenaltyFN: number;
  maxPenaltyFN: number;
  minPenaltyFP: number;
  maxPenaltyFP: number;
}

export interface DQNConfig {
  stateDim: number;
  actionDim: number;
  hiddenDim1: number;
  hiddenDim2: number;
  learningRate: number;
  gamma: number;
  epsilon: number;
  epsilonMin: number;
  epsilonDecay: number;
  replayBufferSize: number;
  batchSize: number;
  targetUpdateFreq: number;
}

export interface PredictionResult {
  trafficId: string;
  timestamp: number;
  modelType: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE';
  modelVersion?: string;
  prediction: ActionType;
  confidence: number;
  actualLabel: ActionType;
  isCorrect: boolean;
  reward: number;
  qValues?: number[];
  recommendedResponse?: DefenseResponseAction;
  attackType?: DDoSAttackCategory | string;
  severityLevel?: AttackSeverityLevel;
  stage?: number;
  datasetSource?: DatasetSourceName;
  operatingMode?: OperatingMode;
  features?: Record<string, number>;
  // Flow & IP Telemetry
  srcIp?: string;
  dstIp?: string;
  srcPort?: number;
  dstPort?: number;
  endpointsSimulated?: boolean;
  packetCount?: number;
  byteCount?: number;
  flowDuration?: number;
  packetRate?: number;
  protocolName?: string;
  httpsMetadataOnly?: boolean;
  // Geolocation (real lookup or unavailable; never fake)
  geo?: GeoIpLookupResult;
  // Forensics & Mitigation
  isMaskedOrSpoofed?: boolean;
  maskingType?: string;
  unmaskedRealIp?: string;
  mitigationStatus?: 'MONITORED' | 'KILLED_FIREWALL_DROP' | 'NULL_ROUTED' | 'ATTACK_IDENTIFIED_ALERT' | 'RATE_LIMITED' | 'ESCALATED';
  fingerprintId?: string;
  firewallAction?: DefenseResponseAction | 'ALLOW' | 'DROP';
  reasons?: string[];
  featureImportance?: { name: string; score: number }[];
}

export interface ConfusionMatrix {
  tp: number;
  tn: number;
  fp: number;
  fn: number;
}

export interface PerformanceMetrics {
  totalCount: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  fpr: number;
  fnr: number;
  tp: number;
  tn: number;
  fp: number;
  fn: number;
  cumulativeReward: number;
  avgReward: number;
  confusionMatrix?: ConfusionMatrix;
}

export interface ModelVersionRecord {
  versionId: string;
  versionTag: string;
  modelType: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE';
  datasetSource: string;
  createdAt: number;
  isActive: boolean;
  rolledBackFrom?: string;
  rollbackReason?: string;
  trainingTimeMs: number;
  trainSamples: number;
  valSamples: number;
  testSamples: number;
  trainMetrics: PerformanceMetrics;
  valMetrics: PerformanceMetrics;
  testMetrics: PerformanceMetrics;
  featureCount: number;
}

export interface TrainingJobStatus {
  jobId: string;
  modelType: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE' | 'ALL';
  datasetId: string;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'ROLLED_BACK' | 'FAILED';
  progressPct: number;
  message: string;
  startedAt: number;
  completedAt?: number;
  resultVersion?: ModelVersionRecord;
  error?: string;
}

export interface TrainingEpisodeMetric {
  episode: number;
  totalReward: number;
  avgLoss: number;
  accuracy: number;
  precision?: number;
  recall?: number;
  epsilon: number;
  stepCount: number;
  timestamp: number;
  modelType?: string;
}

export interface ModelComparisonResult {
  modelType: 'RANDOM_FOREST' | 'DQN_STANDARD' | 'DQN_ADAPTIVE';
  modelName: string;
  isTrained?: boolean;
  versionTag?: string;
  metrics: PerformanceMetrics;
  stageBreakdown: {
    stage: number;
    stageName: string;
    accuracy: number;
    recall: number;
    avgReward: number;
  }[];
  trainingTimeMs: number;
}

// -------------------------------------------------------------
// Admin Authentication & Access Control Types
// -------------------------------------------------------------
export type AdminRole = 'SUPER_ADMIN' | 'SECURITY_OPERATOR' | 'ANALYST';

export interface AdminUser {
  id: string;
  username: string;
  displayName: string;
  role: AdminRole;
  email: string;
  avatarUrl?: string;
  mfaEnabled: boolean;
  createdAt: number;
  lastLoginAt: number;
  /** Set for employee accounts only. */
  employeeId?: string;
}

export type EmployeeRole = 'SECURITY_OPERATOR' | 'ANALYST';

/** Employee account as exposed by the API (never includes hash or salt). */
export interface EmployeeAccount {
  id: string;
  employeeId: string;
  username: string;
  displayName: string;
  email: string;
  role: EmployeeRole;
  active: boolean;
  mustChangePassword: boolean;
  createdAt: number;
  createdBy: string;
  updatedAt: number;
  lastLoginAt: number;
}

export interface EmployeeActivity {
  id: string;
  timestamp: number;
  userId: string;
  employeeId: string;
  username: string;
  action: string;
  details: string;
  ipAddress: string;
  status: 'SUCCESS' | 'FAILED' | 'WARNING';
}

export type IncidentStatus = 'NEW' | 'ACKNOWLEDGED' | 'INVESTIGATING' | 'RESOLVED';

export interface IncidentUpdate {
  id: string;
  alertId: string;
  timestamp: number;
  employeeId: string;
  username: string;
  actorRole: AdminRole;
  action: 'ACKNOWLEDGE' | 'STATUS_CHANGE' | 'NOTE';
  fromStatus: IncidentStatus;
  toStatus: IncidentStatus;
  note: string;
}

export interface Incident extends SystemAlert {
  status: IncidentStatus;
  updatedAt: number | null;
  updatedByEmployeeId: string | null;
  updatedByUsername: string | null;
  updateCount: number;
}

export interface AdminSession {
  token: string;
  user: AdminUser;
  expiresAt: number;
  issuedAt: number;
  mustChangePassword?: boolean;
}

export interface AuthAuditLog {
  id: string;
  timestamp: number;
  event:
    | 'LOGIN_SUCCESS'
    | 'LOGIN_FAILED'
    | 'LOGOUT'
    | 'PASSWORD_CHANGE'
    | 'ADMIN_SETUP'
    | 'ACCOUNT_LOCKOUT'
    | 'UNAUTHORIZED_ATTEMPT'
    | 'SYSTEM_ACTION'
    | 'MFA_VERIFIED';
  username: string;
  ipAddress: string;
  userAgent?: string;
  status: 'SUCCESS' | 'WARNING' | 'CRITICAL';
  details: string;
}

export interface AuthStatusResponse {
  isAuthenticated: boolean;
  setupRequired: boolean;
  user: AdminUser | null;
  role: AdminRole | 'GUEST';
  sessionRemainingMs?: number;
  failedAttempts: number;
  isLocked: boolean;
  lockoutRemainingSeconds?: number;
  /** True while an employee is still using a temporary password. */
  mustChangePassword?: boolean;
}

// -------------------------------------------------------------
// Anti-Virus, Malware Defense & Threat Intelligence Types
// -------------------------------------------------------------
export type ThreatCategory =
  | 'RANSOMWARE'
  | 'TROJAN'
  | 'WEBSHELL'
  | 'SPYWARE'
  | 'CRYPTOMINER'
  | 'EXPLOIT_PAYLOAD'
  | 'ROOTKIT'
  | 'EICAR_TEST'
  | 'SUSPICIOUS_OBFUSCATION';

export type ThreatSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type ThreatStatus = 'DETECTED' | 'QUARANTINED' | 'SHREDDED' | 'RESTORED' | 'CLEANED' | 'IGNORED';

export interface MalwareThreatRecord {
  id: string;
  fileName: string;
  fileSize: number;
  fileHashSha256: string;
  fileHashMd5: string;
  mimeType: string;
  threatName: string;
  threatCategory: ThreatCategory;
  severity: ThreatSeverity;
  status: ThreatStatus;
  detectionEngine: 'HASH_SIGNATURE' | 'HEURISTIC_BEHAVIOR' | 'ENTROPY_ANALYSIS' | 'YARA_RULE' | 'WAF_INSPECTOR';
  entropyScore: number;
  detectedAt: number;
  quarantinePath?: string;
  matchedPatterns: string[];
  remediationDetails: string;
  sourceIp?: string;
}

export interface QuarantineItem {
  id: string;
  threatId: string;
  originalFileName: string;
  originalSize: number;
  threatName: string;
  threatCategory: ThreatCategory;
  severity: ThreatSeverity;
  quarantinedAt: number;
  sha256: string;
  status: 'ISOLATED' | 'RESTORED' | 'SHREDDED';
  quarantineReason: string;
  isolationVaultFile: string;
}

export interface HackerDefenseEvent {
  id: string;
  timestamp: number;
  attackType:
    | 'SQL_INJECTION'
    | 'COMMAND_INJECTION'
    | 'XSS'
    | 'PATH_TRAVERSAL'
    | 'HONEYPOT_TRIGGER'
    | 'BRUTE_FORCE_AUTH'
    | 'REVERSE_SHELL'
    | 'DESERIALIZATION'
    | 'MEM_INJECTION';
  sourceIp: string;
  targetEndpoint: string;
  payloadSample: string;
  severity: ThreatSeverity;
  actionTaken: 'BLOCKED_AND_ISOLATED' | 'FIREWALL_DROP_ADDED' | 'HONEYPOT_TRAPPED' | 'SESSION_TERMINATED';
  firewallRuleGenerated?: string;
  threatConfidence: number;
  headers?: Record<string, string>;
}

export interface AntivirusScanResult {
  scanId: string;
  scanType: 'QUICK' | 'FULL_SYSTEM' | 'CUSTOM_FILE' | 'MEMORY_PROCESS';
  startTime: number;
  endTime: number;
  durationMs: number;
  filesScanned: number;
  infectedFilesFound: number;
  threatsNeutralized: number;
  status: 'COMPLETED' | 'THREATS_FOUND' | 'ERROR';
  findings: MalwareThreatRecord[];
  memoryIntegrityScore: number;
  rootkitDetected: boolean;
}

export interface AntivirusEngineStats {
  engineVersion: string;
  signaturesCount: number;
  signaturesLastUpdated: number;
  realtimeShieldActive: boolean;
  heuristicEngineActive: boolean;
  entropyAnalysisActive: boolean;
  wafShieldActive: boolean;
  honeypotActive: boolean;
  totalFilesScanned: number;
  totalThreatsDetected: number;
  totalQuarantined: number;
  totalShredded: number;
  activeHackerAttacksBlocked: number;
  memoryIntegrityScore: number;
}

export interface SecurityHardeningItem {
  id: string;
  name: string;
  category: 'NETWORK' | 'ACCESS' | 'MALWARE' | 'SYSTEM' | 'POLICY';
  passed: boolean;
  details: string;
  recommendation?: string;
  impactWeight: number;
}

export interface SecurityHardeningAudit {
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  items: SecurityHardeningItem[];
  lastAuditTimestamp: number;
}

// -------------------------------------------------------------
// Prompt 2: Advanced Cybersecurity Protection Types
// -------------------------------------------------------------
export interface IpMaskEntry {
  originalIp: string;
  pseudonymousId: string;
  maskedDisplay: string;
  ipVersion: 'IPv4' | 'IPv6' | 'INVALID';
}

export interface IpMaskAccessLog {
  id: string;
  timestamp: number;
  adminUsername: string;
  requesterIp: string;
  pseudonymousId: string;
  maskedDisplay: string;
  revealedIp: string | null;
  reason: string;
  status: 'REVEALED' | 'DENIED' | 'NOT_FOUND';
}

export interface SpoofingAnalysisResult {
  id: string;
  timestamp: number;
  srcIp: string;
  verdict: 'CLEAN' | 'SUSPECTED_SPOOFING' | 'CONFIRMED_SPOOFING' | 'INSUFFICIENT_PACKET_DATA';
  confidence: number;
  isBogonOrReserved: boolean;
  packetTtl?: number;
  expectedTtl?: number;
  interfaceContext?: 'EXTERNAL_WAN' | 'INTERNAL_LAN' | 'UNKNOWN';
  reasons: string[];
  recommendedAction: DefenseResponseAction;
}

export interface PhishingAnalysisRecord {
  id: string;
  timestamp: number;
  submittedInput: string;
  normalizedDomain: string;
  riskScore: number; // 0..100
  verdict: 'SAFE' | 'SUSPICIOUS' | 'HIGH_RISK_PHISHING';
  evidence: string[];
  matchedBrand?: string | null;
  hasPunycodeOrHomoglyph: boolean;
  isIpLiteral: boolean;
  externalIntelNotes: string;
  autoVisited: false; // Strictly never auto-visited
}

export interface PortScanEvent {
  id: string;
  timestamp: number;
  srcIp: string;
  scanType: 'VERTICAL_PORT_SCAN' | 'HORIZONTAL_HOST_SWEEP' | 'SYN_STEALTH_PROBE';
  distinctPortsCount: number;
  distinctHostsCount: number;
  samplePorts: number[];
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  recommendedAction: DefenseResponseAction;
  evidence: string;
}

export interface BruteForceConfig {
  maxFailedAttempts: number;
  windowSeconds: number;
  cooldownMinutes: number;
  protectLegitimateUsers: boolean;
}

export interface BruteForceEvent {
  id: string;
  timestamp: number;
  srcIp: string;
  targetUsername: string;
  failedAttempts: number;
  patternType: 'SINGLE_TARGET_BRUTE_FORCE' | 'CREDENTIAL_STUFFING' | 'RAPID_AUTH_BURST';
  cooldownActive: boolean;
  cooldownExpiresAt?: number;
  protectedUserBypassed: boolean;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  evidence: string;
}

export interface BotnetAnalysisResult {
  id: string;
  timestamp: number;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  patternType: 'PERIODIC_BEACONING' | 'COORDINATED_SWARM' | 'KNOWN_C2_PORT' | 'INSUFFICIENT_DATA' | 'NORMAL_TRAFFIC';
  meanIntervalSec: number | null;
  jitterCv: number | null;
  sampleCount: number;
  confidence: number;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  evidence: string[];
}

export interface IocRecord {
  id: string;
  indicator: string;
  indicatorType: 'IP' | 'DOMAIN';
  category: 'C2_SERVER' | 'MALWARE_HOST' | 'BOTNET_RELAY' | 'PHISHING_DOMAIN' | 'TOR_EXIT';
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
  source: string;
  description: string;
  active: boolean;
  createdAt: number;
}

export interface MalwareCommAnalysisResult {
  id: string;
  timestamp: number;
  srcIp: string;
  destination: string;
  destinationType: 'IP' | 'DOMAIN';
  dstPort?: number;
  verdict: 'CLEAN' | 'SUSPICIOUS_OUTBOUND' | 'KNOWN_MALICIOUS_C2';
  riskScore: number;
  matchedIocs: string[];
  dgaEntropyScore: number | null;
  abuseIpDbScore: number | null;
  evidence: string[];
  scopeDisclaimer: string;
}

export type IdsCategory =
  | 'DDOS_DOS'
  | 'PORT_SCAN'
  | 'BRUTE_FORCE'
  | 'IP_SPOOFING'
  | 'MALICIOUS_IP_COMM'
  | 'BOTNET_BEACON'
  | 'MALWARE_C2'
  | 'PHISHING_URL'
  | 'WAF_INTRUSION'
  | 'ANOMALY';

export interface IdsEvent {
  id: string;
  timestamp: number;
  category: IdsCategory;
  srcIp: string;
  dstIp?: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
  title: string;
  evidence: string[];
  recommendedAction: DefenseResponseAction;
  preventionApplied: boolean; // Clearly separates detection from prevention
  investigationStatus: 'OPEN' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';
}

export interface InvestigationRecord {
  id: string;
  timestamp: number;
  eventId: string;
  eventCategory: string;
  analystUsername: string;
  status: 'OPEN' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';
  notes: string;
  actionTaken?: string;
}

// =========================================================================
// Distributed Multi-IP Behavioral Correlation & 8-Action Double-DQN Types
// =========================================================================

export type DistributedMitigationAction =
  | 'ALLOW_TRAFFIC'
  | 'INCREASE_MONITORING'
  | 'PER_IP_RATE_LIMIT'
  | 'SUBNET_RATE_LIMIT'
  | 'GLOBAL_RATE_LIMIT'
  | 'TEMP_BLOCK_VERIFIED_SOURCE'
  | 'CHALLENGE_VERIFICATION'
  | 'ESCALATE_UPSTREAM';

export type DistributedAttackPattern =
  | 'BENIGN_BASELINE'
  | 'LEGITIMATE_FLASH_CROWD'
  | 'SINGLE_IP_FLOOD'
  | 'MULTI_IP_FLOOD'
  | 'IP_ROTATION_ATTACK'
  | 'LOW_RATE_DISTRIBUTED_SWARM'
  | 'DISTRIBUTED_SYN_FLOOD'
  | 'DISTRIBUTED_UDP_FLOOD'
  | 'DISTRIBUTED_HTTP_FLOOD'
  | 'COORDINATED_MIXED_ATTACK';

export type DistributedScenarioId =
  | 'SCENARIO_A_SINGLE_IP_FLOOD'
  | 'SCENARIO_B_MULTI_IP_FLOOD'
  | 'SCENARIO_C_IP_ROTATION'
  | 'SCENARIO_D_LOW_RATE_1000_IPS'
  | 'SCENARIO_E_LEGITIMATE_SPIKE'
  | 'SCENARIO_F_MIXED_TRAFFIC';

export interface DistributedTrafficEvent {
  timestamp: number;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  protocol: 6 | 17 | 1; // 6=TCP, 17=UDP, 1=ICMP
  bytes: number;
  packets: number;
  synFlag: boolean;
  ackFlag: boolean;
  rstFlag: boolean;
  httpRequest: boolean;
  failedConn: boolean;
  userAgentHash?: string;
  endpoint?: string;
  isAttackGroundTruth?: 0 | 1; // Only present in labeled datasets or controlled simulations
  scenarioTag?: DistributedScenarioId;
}

export interface BehavioralClusterSummary {
  clusterId: string;
  pattern: DistributedAttackPattern;
  uniqueSourceIps: number;
  uniqueSubnets: number;
  topSubnet: string;
  avgPerIpRps: number;
  combinedRps: number;
  behavioralSimilarity: number; // 0..1
  destinationConcentration: number; // 0..1
  ipRotationVelocity: number; // 0..1
  confidence: number;
  evidence: string[];
  topCandidateIps: string[];
  sharedSubnetBenignCaution: boolean;
}

export interface DistributedWindowTelemetry {
  windowId: string;
  timestamp: number;
  windowDurationSec: number;
  totalIncomingRequests: number;
  globalRequestsPerSec: number;
  bytesPerSec: number;
  uniqueSourceIps: number;
  suspiciousSourceCount: number;
  newIpArrivalRate: number; // new unseen IPs per sec
  meanPerIpRps: number;
  maxPerIpRps: number;
  synPacketRatio: number;
  udpTrafficRatio: number;
  httpRequestFrequency: number;
  failedConnectionRatio: number;
  packetSizeCv: number; // coefficient of variation of packet sizes
  trafficBurstIntensity: number; // peak 1s / mean RPS
  historicalAttackScore: number; // 0..1 EMA
  currentNetworkLoad: number; // 0..1
  ipRotationVelocity: number; // 0..1
  subnetDiversity: number; // 0..1 normalized entropy
  destinationConcentration: number; // 0..1
  behavioralSimilarity: number; // 0..1
  interArrivalSimilarity: number; // 0..1
  normalizedState18: number[]; // Privacy-conscious aggregated RL state vector
  inferredPattern: DistributedAttackPattern;
  severity: AttackSeverityLevel;
  clusters: BehavioralClusterSummary[];
  sharedSubnetsObserved: { subnet: string; uniqueIps: number; totalRequests: number; benignMixed: boolean }[];
}

export interface DistributedRewardWeights {
  attackDetectionWeight: number;
  mitigationEffectivenessWeight: number;
  legitimatePreservationWeight: number;
  fpPenaltyWeight: number;
  fnPenaltyWeight: number;
  overMitigationPenaltyWeight: number;
  ineffectiveRepeatPenaltyWeight: number;
  rewardNormalizationEnabled: boolean;
}

export interface DistributedStabilityMetrics {
  stepCount: number;
  episodesCompleted: number;
  replayBufferSize: number;
  perEnabled: boolean;
  epsilon: number;
  effectiveLearningRate: number;
  meanTdLoss: number;
  meanQValue: number;
  rewardRunningMean: number;
  rewardRunningStd: number;
  actionSwitchCount: number;
}

export interface DistributedDecisionRecord {
  id: string;
  timestamp: number;
  evaluationContext: 'TRAINING' | 'OFFLINE_TEST' | 'CONTROLLED_SIMULATION' | 'LIVE_MONITOR';
  scenarioId?: DistributedScenarioId;
  telemetry: DistributedWindowTelemetry;
  selectedAction: DistributedMitigationAction;
  actionIndex: number;
  qValues: number[];
  confidence: number;
  rawReward: number;
  normalizedReward: number;
  mitigationEffectiveness: number; // 0..1
  legitimateTrafficPreserved: number; // 0..1
  falsePositiveRateWindow: number; // 0..1
  detectionLatencyMs: number;
  mitigationResponseMs: number;
  detectedAttack: boolean;
  groundTruthAttack?: 0 | 1;
  explanation: string[];
  checkpointVersion?: string;
}

export interface DistributedTrainingEpisode {
  episode: number;
  timestamp: number;
  totalReward: number;
  avgNormalizedReward: number;
  avgTdLoss: number;
  meanQValue: number;
  accuracy: number;
  falsePositiveRate: number;
  legitimatePreservationRate: number;
  mitigationEffectiveness: number;
  epsilon: number;
  learningRate: number;
  stepCount: number;
  actionsHistogram: Record<string, number>;
}

export interface DistributedApproachBenchmark {
  approachId: 'THRESHOLD_BASELINE' | 'RANDOM_FOREST' | 'EXISTING_DQN' | 'ADAPTIVE_DOUBLE_DQN';
  approachName: string;
  evaluationContext: 'OFFLINE_TEST' | 'CONTROLLED_SIMULATION';
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  fpr: number;
  fnr: number;
  avgDetectionLatencyMs: number;
  legitimateTrafficPreservation: number; // 0..1
  mitigationEffectiveness: number; // 0..1
  cumulativeReward: number;
  scenarioBreakdown: {
    scenarioId: DistributedScenarioId;
    scenarioTitle: string;
    accuracy: number;
    recall: number;
    fpr: number;
    legitimatePreservation: number;
    dominantAction: string;
  }[];
}

export interface AttackMapClusterTelemetry {
  clusterId: string;
  timestamp: number;
  evaluationContext: 'TRAINING' | 'OFFLINE_TEST' | 'CONTROLLED_SIMULATION' | 'LIVE_MONITOR';
  originCategory: AttackOriginCategory;
  pattern: DistributedAttackPattern;
  uniqueSourceIps: number;
  uniqueSubnets: number;
  topSubnet: string;
  combinedRps: number;
  ipRotationVelocity: number;
  newIpArrivalRate: number;
  selectedAction: DistributedMitigationAction;
  confidence: number;
  topCandidateIps: string[];
  evidence: string[];
}


