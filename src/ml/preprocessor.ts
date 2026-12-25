import {
  NetworkFlowRecord,
  DatasetSourceName,
  RecordGranularity,
  AttackSeverityLevel,
  DDoSAttackCategory,
  DatasetValidationReport,
  DatasetFeatureMappingEntry,
} from './types.ts';

/**
 * Unified 21-Feature Canonical Input Schema
 * Directly maps observable features from Orion 2026 (flow-level) and TSD-DDoS 2026 (5-second time windows),
 * with explicit feature-engineering for TCP handshake ratios and zero fabrication for absent attributes.
 */
export const FEATURE_NAMES_21 = [
  'flowDuration',            // 0: Flow duration (us) or fixed 5,000,000 us window for TSD-DDoS
  'totalFwdPackets',         // 1: Forward packets or total TCP packets in window
  'totalBwdPackets',         // 2: Backward packets or SYN-ACK+ACK window responses
  'totalFwdBytes',           // 3: Forward byte volume (unmapped=0 when byte counters absent)
  'totalBwdBytes',           // 4: Backward byte volume (unmapped=0 when byte counters absent)
  'packetsPerSec',           // 5: Packet rate (exact #TCP / 5.0s for TSD-DDoS)
  'bytesPerSec',             // 6: Byte rate (unmapped=0 when byte counters absent)
  'avgPacketSize',           // 7: Mean packet size (unmapped=0 when byte counters absent)
  'protocol',                // 8: IP protocol number (6=TCP, 17=UDP, 1=ICMP)
  'synFlagCount',            // 9: SYN flag / #SYN-Packets count
  'synAckFlagCount',         // 10: SYN-ACK count (#SYN-ACK-Packets)
  'ackFlagCount',            // 11: ACK flag / #ACK-Packets count
  'rstFlagCount',            // 12: RST flag / #RST-Packets count
  'finFlagCount',            // 13: FIN flag count
  'pshFlagCount',            // 14: PSH flag count
  'urgFlagCount',            // 15: URG flag count
  'synToTcpRatio',           // 16: Engineered: SYN / max(1, TotalPackets)
  'handshakeImbalance',      // 17: Engineered: (SYN - SYN_ACK) / max(1, SYN + SYN_ACK)
  'ackCompletionRatio',      // 18: Engineered: ACK / max(1, TotalPackets)
  'rstRatio',                // 19: Engineered: RST / max(1, TotalPackets)
  'temporalOrByteAsymmetry', // 20: Engineered: Window-to-window delta (TSD-DDoS) or byte asymmetry (Orion)
] as const;

export const FEATURE_NAMES = FEATURE_NAMES_21;

export interface ScalerParams {
  mins: number[];
  maxs: number[];
  means: number[];
  stds: number[];
  featureDim: number;
}

export interface ParsedDatasetOutput {
  records: NetworkFlowRecord[];
  columns: string[];
  validation: DatasetValidationReport;
  attackCategories: string[];
}

export class DataPreprocessor {
  private scaler: ScalerParams | null = null;
  public readonly featureDim = FEATURE_NAMES_21.length;

  public sanitize(value: number): number {
    if (typeof value !== 'number' || Number.isNaN(value) || !Number.isFinite(value)) return 0;
    return value;
  }

  /**
   * Extract the canonical 21-dimensional feature vector from a NetworkFlowRecord
   */
  public extractRawFeatures(record: NetworkFlowRecord): number[] {
    const syn = this.sanitize(record.tcpFlags?.syn ?? 0);
    const synAck = this.sanitize(record.tcpFlags?.synAck ?? 0);
    const ack = this.sanitize(record.tcpFlags?.ack ?? 0);
    const rst = this.sanitize(record.tcpFlags?.rst ?? 0);
    const fin = this.sanitize(record.tcpFlags?.fin ?? 0);
    const psh = this.sanitize(record.tcpFlags?.psh ?? 0);
    const urg = this.sanitize(record.tcpFlags?.urg ?? 0);

    const fwdPkts = this.sanitize(record.totalFwdPackets);
    const bwdPkts = this.sanitize(record.totalBwdPackets);
    const totalPkts = Math.max(1, fwdPkts + bwdPkts);

    const fwdBytes = this.sanitize(record.totalFwdBytes);
    const bwdBytes = this.sanitize(record.totalBwdBytes);

    const synToTcpRatio = syn > 0 ? Math.min(1, syn / totalPkts) : 0;
    const handshakeImbalance =
      syn + synAck > 0 ? Math.max(-1, Math.min(1, (syn - synAck) / (syn + synAck))) : 0;
    const ackCompletionRatio = ack > 0 ? Math.min(1, ack / totalPkts) : 0;
    const rstRatio = rst > 0 ? Math.min(1, rst / totalPkts) : 0;

    let temporalOrByteAsymmetry = 0;
    if (record.rawFeatures && typeof record.rawFeatures['_windowDeltaRatio'] === 'number') {
      temporalOrByteAsymmetry = this.sanitize(record.rawFeatures['_windowDeltaRatio']);
    } else if (fwdBytes + bwdBytes > 0) {
      temporalOrByteAsymmetry = Math.abs(fwdBytes - bwdBytes) / (fwdBytes + bwdBytes);
    }

    return [
      this.sanitize(record.flowDuration),
      fwdPkts,
      bwdPkts,
      fwdBytes,
      bwdBytes,
      this.sanitize(record.packetsPerSec),
      this.sanitize(record.bytesPerSec),
      this.sanitize(record.avgPacketSize),
      this.sanitize(record.protocol),
      syn,
      synAck,
      ack,
      rst,
      fin,
      psh,
      urg,
      synToTcpRatio,
      handshakeImbalance,
      ackCompletionRatio,
      rstRatio,
      temporalOrByteAsymmetry,
    ];
  }

  /**
   * Fit Min-Max + Z-score parameters strictly on training records (prevents data leakage)
   */
  public fit(records: NetworkFlowRecord[]): void {
    if (records.length === 0) return;

    const numFeatures = this.featureDim;
    const mins = new Array(numFeatures).fill(Infinity);
    const maxs = new Array(numFeatures).fill(-Infinity);
    const sums = new Array(numFeatures).fill(0);

    for (const record of records) {
      const feats = this.extractRawFeatures(record);
      for (let i = 0; i < numFeatures; i++) {
        const val = feats[i];
        if (val < mins[i]) mins[i] = val;
        if (val > maxs[i]) maxs[i] = val;
        sums[i] += val;
      }
    }

    const means = sums.map((s) => s / records.length);
    const varianceSums = new Array(numFeatures).fill(0);

    for (const record of records) {
      const feats = this.extractRawFeatures(record);
      for (let i = 0; i < numFeatures; i++) {
        varianceSums[i] += Math.pow(feats[i] - means[i], 2);
      }
    }

    const stds = varianceSums.map((v) => Math.sqrt(v / records.length) || 1);
    this.scaler = { mins, maxs, means, stds, featureDim: numFeatures };
  }

  /**
   * Transform a record into normalized [0, 1] 21-dimensional vector
   */
  public transform(record: NetworkFlowRecord): number[] {
    const raw = this.extractRawFeatures(record);
    if (!this.scaler || this.scaler.mins.length !== raw.length) {
      return raw.map((v) => Math.max(0, Math.min(1, 0.5 + 0.5 * Math.tanh(v / 1000))));
    }

    const normalized = new Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      const min = this.scaler.mins[i];
      const max = this.scaler.maxs[i];
      if (max === min) {
        normalized[i] = 0;
      } else {
        const scaled = (raw[i] - min) / (max - min);
        normalized[i] = Math.max(0, Math.min(1, scaled));
      }
    }
    return normalized;
  }

  public getScaler(): ScalerParams | null {
    return this.scaler;
  }

  public setScaler(scaler: ScalerParams | null): void {
    this.scaler = scaler;
  }

  /**
   * Leakage-free chronological / campaign-aware split into Train, Validation, and Test.
   * For time-window datasets (TSD-DDoS), preserves strict sequential ordering so adjacent windows
   * are NEVER randomly shuffled between train/val/test.
   */
  public splitChronologicalTrainValTest(
    records: NetworkFlowRecord[],
    trainRatio = 0.7,
    valRatio = 0.15
  ): {
    train: NetworkFlowRecord[];
    val: NetworkFlowRecord[];
    test: NetworkFlowRecord[];
  } {
    if (records.length === 0) return { train: [], val: [], test: [] };

    const sorted = [...records].sort((a, b) => {
      if (a.timeWindowSerial !== undefined && b.timeWindowSerial !== undefined) {
        return a.timeWindowSerial - b.timeWindowSerial;
      }
      return a.timestamp - b.timestamp;
    });

    const trainEnd = Math.max(1, Math.floor(sorted.length * trainRatio));
    const valEnd = Math.max(trainEnd + 1, Math.floor(sorted.length * (trainRatio + valRatio)));

    return {
      train: sorted.slice(0, trainEnd),
      val: sorted.slice(trainEnd, Math.min(valEnd, sorted.length)),
      test: sorted.slice(Math.min(valEnd, sorted.length)),
    };
  }

  /**
   * Chronological 2-way split (for already-separated training files into train + validation)
   */
  public splitChronologicalTrainVal(
    records: NetworkFlowRecord[],
    trainRatio = 0.8
  ): { train: NetworkFlowRecord[]; val: NetworkFlowRecord[] } {
    if (records.length === 0) return { train: [], val: [] };
    const sorted = [...records].sort((a, b) => (a.timeWindowSerial ?? a.timestamp) - (b.timeWindowSerial ?? b.timestamp));
    const splitIdx = Math.max(1, Math.floor(sorted.length * trainRatio));
    return {
      train: sorted.slice(0, splitIdx),
      val: sorted.slice(splitIdx),
    };
  }

  /**
   * Legacy compatible stratified split (for flow-level non-windowed evaluation)
   */
  public splitTrainTest(
    records: NetworkFlowRecord[],
    testRatio = 0.25,
    shuffle = true
  ): { train: NetworkFlowRecord[]; test: NetworkFlowRecord[] } {
    const isWindowed = records.some((r) => r.granularity === 'TIME_WINDOW_5S');
    if (isWindowed) {
      const split = this.splitChronologicalTrainVal(records, 1 - testRatio);
      return { train: split.train, test: split.val };
    }

    const normal = records.filter((r) => r.actualLabel === 0);
    const ddos = records.filter((r) => r.actualLabel === 1);

    const shuffleArr = <T>(arr: T[]): T[] => {
      const copy = [...arr];
      for (let i = copy.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [copy[i], copy[j]] = [copy[j], copy[i]];
      }
      return copy;
    };

    const normList = shuffle ? shuffleArr(normal) : normal;
    const ddosList = shuffle ? shuffleArr(ddos) : ddos;

    const normSplit = Math.floor(normList.length * (1 - testRatio));
    const ddosSplit = Math.floor(ddosList.length * (1 - testRatio));

    const train = [...normList.slice(0, normSplit), ...ddosList.slice(0, ddosSplit)];
    const test = [...normList.slice(normSplit), ...ddosList.slice(ddosSplit)];

    return {
      train: shuffle ? shuffleArr(train) : train,
      test: shuffle ? shuffleArr(test) : test,
    };
  }

  /**
   * Normalize attack taxonomy strings from Orion 2026 & TSD-DDoS 2026
   */
  public classifyAttackLabel(rawLabel: string, protocol = 6, dstPort = 0): {
    isAttack: 0 | 1;
    attackType: DDoSAttackCategory;
    severityLevel: AttackSeverityLevel;
    httpsMetadataOnly: boolean;
  } {
    const norm = (rawLabel || '').trim().toLowerCase();

    if (
      norm === 'normal' ||
      norm === 'benign' ||
      norm === 'good' ||
      norm === '0' ||
      norm === 'legitimate'
    ) {
      return { isAttack: 0, attackType: 'BENIGN', severityLevel: 'Normal', httpsMetadataOnly: dstPort === 443 };
    }

    let severityLevel: AttackSeverityLevel = 'High';
    if (norm === 'low' || norm === 'fair') severityLevel = 'Low';
    else if (norm === 'moderate' || norm === 'serious') severityLevel = 'Moderate';
    else if (norm === 'high' || norm === 'critical') severityLevel = 'High';

    let attackType: DDoSAttackCategory = 'UNKNOWN_ATTACK';
    let httpsMetadataOnly = false;

    if (norm.includes('syn') || norm === 'low' || norm === 'moderate' || norm === 'high' || norm === 'dos attack') {
      attackType = 'SYN_FLOOD';
    } else if (norm.includes('udp')) {
      attackType = 'UDP_FLOOD';
    } else if (norm.includes('icmp') || norm.includes('ping')) {
      attackType = 'ICMP_FLOOD';
    } else if (norm.includes('https') || norm.includes('tls') || norm.includes('ssl') || dstPort === 443) {
      attackType = 'HTTPS_METADATA_ANOMALY';
      httpsMetadataOnly = true;
    } else if (norm.includes('http') || norm.includes('web')) {
      attackType = 'HTTP_FLOOD';
    } else if (norm.includes('dns') || norm.includes('amp') || norm.includes('ntp') || norm.includes('ssdp')) {
      attackType = 'DNS_AMPLIFICATION';
    } else if (norm.includes('slow') || norm.includes('exhaust')) {
      attackType = norm.includes('low') ? 'LOW_RATE_ATTACK' : 'TCP_CONNECTION_EXHAUSTION';
    } else if (norm.includes('volumetric')) {
      attackType = 'VOLUMETRIC_ATTACK';
    } else if (norm.includes('distributed')) {
      attackType = 'DISTRIBUTED_ATTACK';
    } else if (norm.includes('anomaly') || norm.includes('suspicious')) {
      attackType = 'SUSPICIOUS_ANOMALY';
    } else if (norm.includes('ddos') || norm.includes('dos') || norm.includes('attack') || norm === '1') {
      attackType = protocol === 17 ? 'UDP_FLOOD' : protocol === 1 ? 'ICMP_FLOOD' : 'SYN_FLOOD';
    } else {
      attackType = 'UNKNOWN_ATTACK';
    }

    return {
      isAttack: 1,
      attackType,
      severityLevel,
      httpsMetadataOnly,
    };
  }

  /**
   * Parse CSV content (auto-detects TSD-DDoS 2026 vs Orion 2026 flow schemas)
   * Validates missing values, duplicates, invalid rows, and produces transparent 21-feature mapping metadata.
   */
  public parseDatasetCSV(
    csvContent: string,
    fileName = 'uploaded.csv',
    explicitSource?: DatasetSourceName
  ): ParsedDatasetOutput {
    const rawLines = csvContent.split(/\r?\n/);
    const nonEmptyLines = rawLines.map((l) => l.trim()).filter((l) => l.length > 0);

    if (nonEmptyLines.length < 2) {
      return {
        records: [],
        columns: [],
        attackCategories: [],
        validation: {
          valid: false,
          errors: ['CSV file must contain a header row and at least one data row.'],
          warnings: [],
          totalRowsRaw: 0,
          validRowsParsed: 0,
          missingValueCells: 0,
          invalidRowsSkipped: 0,
          duplicateRowsDetected: 0,
          classDistribution: {},
          imbalanceRatio: 0,
          granularity: 'FLOW',
          featureMapping: [],
        },
      };
    }

    const originalColumns = this.splitCsvRow(nonEmptyLines[0]).map((c) => c.trim());
    const normHeaders = originalColumns.map((c) => c.toLowerCase().replace(/[^a-z0-9]/g, ''));

    const isTSD =
      explicitSource === 'TSD-DDoS-2026' ||
      (normHeaders.some((h) => h.includes('synpackets')) && normHeaders.some((h) => h.includes('tcppackets')));

    const datasetSource: DatasetSourceName = isTSD ? 'TSD-DDoS-2026' : (explicitSource || 'ORION-2026');
    const granularity: RecordGranularity = isTSD ? 'TIME_WINDOW_5S' : 'FLOW';

    return isTSD
      ? this.parseTSDDDoS(nonEmptyLines, originalColumns, normHeaders, fileName, datasetSource)
      : this.parseOrionFlow(nonEmptyLines, originalColumns, normHeaders, fileName, datasetSource, granularity);
  }

  private splitCsvRow(line: string): string[] {
    const out: string[] = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        inQuotes = !inQuotes;
      } else if (ch === ',' && !inQuotes) {
        out.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur);
    return out;
  }

  private parseTSDDDoS(
    lines: string[],
    originalColumns: string[],
    normHeaders: string[],
    fileName: string,
    datasetSource: DatasetSourceName
  ): ParsedDatasetOutput {
    const findIdx = (...patterns: string[]) =>
      normHeaders.findIndex((h) => patterns.some((p) => h === p || h.includes(p)));

    const serialIdx = findIdx('timeperiodserialnumber', 'serial');
    const synIdx = findIdx('synpackets');
    const synAckIdx = findIdx('synackpackets');
    const ackIdx = findIdx('ackpackets');
    const rstIdx = findIdx('rstpackets');
    const tcpIdx = findIdx('tcppackets');
    const labelIdx = findIdx('traffictype', 'label', 'class', 'severity');

    const seenRows = new Set<string>();
    const records: NetworkFlowRecord[] = [];
    const classDistribution: Record<string, number> = {};
    const errors: string[] = [];
    const warnings: string[] = [];

    let missingValueCells = 0;
    let invalidRowsSkipped = 0;
    let duplicateRowsDetected = 0;
    let prevTcpTotal: number | null = null;

    if (synIdx === -1 || tcpIdx === -1) {
      errors.push('TSD-DDoS schema mismatch: missing #SYN-Packets or #TCP-Packets columns.');
    }

    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      if (seenRows.has(line)) duplicateRowsDetected++;
      else seenRows.add(line);

      const parts = this.splitCsvRow(line).map((p) => p.trim());
      if (parts.length < Math.min(5, originalColumns.length)) {
        invalidRowsSkipped++;
        continue;
      }

      const parseNum = (idx: number): number | null => {
        if (idx === -1 || idx >= parts.length || parts[idx] === '' || parts[idx].toLowerCase() === 'nan') {
          missingValueCells++;
          return null;
        }
        const n = Number(parts[idx]);
        if (!Number.isFinite(n) || n < 0) return null;
        return n;
      };

      const serial = serialIdx !== -1 ? parseNum(serialIdx) ?? i : i;
      const syn = parseNum(synIdx);
      const synAck = parseNum(synAckIdx);
      const ack = parseNum(ackIdx);
      const rst = parseNum(rstIdx);
      const tcp = parseNum(tcpIdx);

      if (syn === null || synAck === null || ack === null || rst === null || tcp === null) {
        invalidRowsSkipped++;
        continue;
      }

      const rawLabel = labelIdx !== -1 && labelIdx < parts.length ? parts[labelIdx] : 'Unlabeled';
      classDistribution[rawLabel] = (classDistribution[rawLabel] || 0) + 1;

      const classified =
        labelIdx !== -1
          ? this.classifyAttackLabel(rawLabel, 6, 80)
          : {
              isAttack: 0 as 0 | 1,
              attackType: 'BENIGN' as DDoSAttackCategory,
              severityLevel: 'Normal' as AttackSeverityLevel,
              httpsMetadataOnly: false,
            };

      // Temporal delta ratio between consecutive 5-second windows (feature #20)
      const deltaRatio =
        prevTcpTotal !== null ? Math.min(10, Math.abs(tcp - prevTcpTotal) / Math.max(1, prevTcpTotal)) : 0;
      prevTcpTotal = tcp;

      const rawFeatures: Record<string, string | number> = {};
      originalColumns.forEach((col, cIdx) => {
        const val = parts[cIdx] ?? '';
        const asNum = Number(val);
        rawFeatures[col] = val !== '' && Number.isFinite(asNum) ? asNum : val;
      });
      rawFeatures['_windowDeltaRatio'] = deltaRatio;

      // Exact 5-second window rate (observed from README_TSD-DDoS.pdf: non-overlapping 5s intervals)
      const pps = tcp / 5.0;

      records.push({
        id: `tsd-${fileName.replace(/[^a-zA-Z0-9]/g, '').slice(0, 10)}-${serial}-${i}`,
        timestamp: Date.now() - (lines.length - i) * 5000,
        flowDuration: 5_000_000,
        totalFwdPackets: tcp,
        totalBwdPackets: synAck + ack,
        totalFwdBytes: 0, // Absent in TSD-DDoS (not fabricated)
        totalBwdBytes: 0, // Absent in TSD-DDoS (not fabricated)
        packetsPerSec: pps,
        bytesPerSec: 0,   // Absent in TSD-DDoS (not fabricated)
        avgPacketSize: 0, // Absent in TSD-DDoS (not fabricated)
        protocol: 6,      // TCP
        tcpFlags: {
          syn,
          synAck,
          ack,
          rst,
          fin: 0,
          psh: 0,
          urg: 0,
        },
        actualLabel: classified.isAttack,
        attackType: classified.isAttack === 1 ? 'SYN_FLOOD' : 'BENIGN',
        severityLevel: classified.severityLevel,
        stage: classified.severityLevel === 'High' ? 4 : classified.severityLevel === 'Moderate' ? 3 : classified.severityLevel === 'Low' ? 2 : 0,
        datasetSource,
        sourceFile: fileName,
        granularity: 'TIME_WINDOW_5S',
        timeWindowSerial: serial,
        rawFeatures,
        featureMappingMask: [
          true,  // 0: flowDuration (5s fixed window constant)
          true,  // 1: totalFwdPackets (#TCP-Packets)
          true,  // 2: totalBwdPackets (#SYN-ACK + #ACK)
          false, // 3: totalFwdBytes (unavailable in TSD-DDoS)
          false, // 4: totalBwdBytes (unavailable in TSD-DDoS)
          true,  // 5: packetsPerSec (#TCP-Packets / 5s)
          false, // 6: bytesPerSec (unavailable in TSD-DDoS)
          false, // 7: avgPacketSize (unavailable in TSD-DDoS)
          true,  // 8: protocol (TCP=6)
          true,  // 9: synFlagCount (#SYN-Packets)
          true,  // 10: synAckFlagCount (#SYN-ACK-Packets)
          true,  // 11: ackFlagCount (#ACK-Packets)
          true,  // 12: rstFlagCount (#RST-Packets)
          false, // 13: finFlagCount
          false, // 14: pshFlagCount
          false, // 15: urgFlagCount
          true,  // 16: synToTcpRatio (engineered)
          true,  // 17: handshakeImbalance (engineered)
          true,  // 18: ackCompletionRatio (engineered)
          true,  // 19: rstRatio (engineered)
          true,  // 20: temporal window delta (engineered)
        ],
      });
    }

    const normalCount = records.filter((r) => r.actualLabel === 0).length;
    const attackCount = records.filter((r) => r.actualLabel === 1).length;
    const imbalanceRatio =
      attackCount > 0 && normalCount > 0
        ? Math.max(normalCount / attackCount, attackCount / normalCount)
        : 0;

    if (imbalanceRatio >= 5) {
      warnings.push(
        `Severe class imbalance detected (${imbalanceRatio.toFixed(1)}:1). Balanced sampling is enabled during training.`
      );
    }
    if (labelIdx === -1) {
      warnings.push('This CSV has no Traffic-Type label column (unlabeled time-series traffic archive).');
    }
    if (duplicateRowsDetected > 0) {
      warnings.push(`${duplicateRowsDetected} duplicate rows detected across time-window records.`);
    }

    const featureMapping = this.buildTSDFeatureMapping(originalColumns);

    return {
      records,
      columns: originalColumns,
      attackCategories: Object.keys(classDistribution),
      validation: {
        valid: errors.length === 0 && records.length > 0,
        errors,
        warnings,
        totalRowsRaw: lines.length - 1,
        validRowsParsed: records.length,
        missingValueCells,
        invalidRowsSkipped,
        duplicateRowsDetected,
        classDistribution,
        imbalanceRatio,
        granularity: 'TIME_WINDOW_5S',
        featureMapping,
      },
    };
  }

  private parseOrionFlow(
    lines: string[],
    originalColumns: string[],
    normHeaders: string[],
    fileName: string,
    datasetSource: DatasetSourceName,
    granularity: RecordGranularity
  ): ParsedDatasetOutput {
    const findIdx = (...patterns: string[]) =>
      normHeaders.findIndex((h) => patterns.some((p) => h === p || h.includes(p)));

    const durationIdx = findIdx('flowduration', 'duration', 'dur');
    const fwdPktIdx = findIdx('totalfwdpackets', 'totfwdpkts', 'fwdpkttotal', 'fwdpkts', 'fwdpackets', 'spkts', 'packets', 'pktcount');
    const bwdPktIdx = findIdx('totalbwdpackets', 'totbwdpkts', 'bwdpkttotal', 'bwdpkts', 'bwdpackets', 'dpkts');
    const fwdBytesIdx = findIdx('totalfwdbytes', 'fwdpktlentotal', 'totlenfwdpkts', 'fwdbytes', 'sbytes', 'bytes', 'bytecount');
    const bwdBytesIdx = findIdx('totalbwdbytes', 'bwdpktlentotal', 'totlenbwdpkts', 'bwdbytes', 'dbytes');
    const ppsIdx = findIdx('packetspersec', 'flwpkts', 'flowpkts', 'pktss', 'pps', 'packetrate');
    const bpsIdx = findIdx('bytespersec', 'flwbytes', 'flowbytes', 'bytess', 'bps', 'byterate');
    const avgPktIdx = findIdx('avgpacketsize', 'pktsizeavg', 'packetlengthmean', 'pktlenmean', 'smean', 'avgpktsize');
    const protoIdx = findIdx('protocol', 'proto');
    const synIdx = findIdx('synflagcnt', 'synflag', 'syn');
    const synAckIdx = findIdx('synack');
    const ackIdx = findIdx('ackflagcnt', 'ackflag', 'ack');
    const rstIdx = findIdx('rstflagcnt', 'rstflag', 'rst');
    const finIdx = findIdx('finflagcnt', 'finflag', 'fin');
    const pshIdx = findIdx('pshflagcnt', 'pshflag', 'psh');
    const urgIdx = findIdx('urgflagcnt', 'urgflag', 'urg');
    const labelIdx = findIdx('strlabel', 'label', 'attackcat', 'attacktype', 'traffictype', 'class', 'target', 'category');
    const binaryLabelIdx = findIdx('binlabel', 'binarylabel', 'isattack', 'attackbinary');
    const srcIpIdx = findIdx('srcip', 'sourceip', 'ipsrc', 'srcaddr', 'src');
    const dstIpIdx = findIdx('dstip', 'destip', 'destinationip', 'dstaddr', 'dst');
    const srcPortIdx = findIdx('srcport', 'sourceport', 'sport');
    const dstPortIdx = findIdx('dstport', 'destport', 'destinationport', 'dport');

    const seenRows = new Set<string>();
    const records: NetworkFlowRecord[] = [];
    const classDistribution: Record<string, number> = {};
    const errors: string[] = [];
    const warnings: string[] = [];

    let missingValueCells = 0;
    let invalidRowsSkipped = 0;
    let duplicateRowsDetected = 0;

    if (labelIdx === -1) {
      warnings.push('No explicit label/class column found in CSV headers; inspect class mapping before training.');
    }

    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      if (seenRows.has(line)) duplicateRowsDetected++;
      else seenRows.add(line);

      const parts = this.splitCsvRow(line).map((p) => p.trim());
      if (parts.length < Math.max(2, Math.floor(originalColumns.length * 0.5))) {
        invalidRowsSkipped++;
        continue;
      }

      const getNum = (idx: number): number | null => {
        if (idx === -1 || idx >= parts.length) return null;
        const raw = parts[idx];
        if (!raw || raw.toLowerCase() === 'nan' || raw.toLowerCase() === 'inf' || raw === '-') {
          missingValueCells++;
          return null;
        }
        const n = Number(raw);
        if (!Number.isFinite(n)) {
          missingValueCells++;
          return null;
        }
        return n;
      };

      const parseProto = (idx: number): number => {
        if (idx === -1 || idx >= parts.length) return 6;
        const val = parts[idx].toLowerCase();
        if (val === 'tcp' || val === '6') return 6;
        if (val === 'udp' || val === '17') return 17;
        if (val === 'icmp' || val === '1') return 1;
        const n = Number(val);
        return Number.isFinite(n) ? n : 6;
      };

      const dur = getNum(durationIdx) ?? 0;
      const fwdPkts = getNum(fwdPktIdx) ?? 0;
      const bwdPkts = getNum(bwdPktIdx) ?? 0;
      const fwdBytes = getNum(fwdBytesIdx) ?? 0;
      const bwdBytes = getNum(bwdBytesIdx) ?? 0;
      const protocol = parseProto(protoIdx);
      const srcIp = srcIpIdx !== -1 && srcIpIdx < parts.length ? parts[srcIpIdx] : undefined;
      const dstIp = dstIpIdx !== -1 && dstIpIdx < parts.length ? parts[dstIpIdx] : undefined;
      const srcPort = getNum(srcPortIdx) ?? undefined;
      const dstPort = getNum(dstPortIdx) ?? undefined;

      const pps =
        getNum(ppsIdx) ??
        (dur > 0 && fwdPkts + bwdPkts > 0 ? ((fwdPkts + bwdPkts) / dur) * 1_000_000 : 0);
      const bps =
        getNum(bpsIdx) ??
        (dur > 0 && fwdBytes + bwdBytes > 0 ? ((fwdBytes + bwdBytes) / dur) * 1_000_000 : 0);
      const avgPkt =
        getNum(avgPktIdx) ??
        (fwdPkts + bwdPkts > 0 && fwdBytes + bwdBytes > 0
          ? (fwdBytes + bwdBytes) / (fwdPkts + bwdPkts)
          : 0);

      const syn = getNum(synIdx) ?? 0;
      const synAck = getNum(synAckIdx) ?? 0;
      const ack = getNum(ackIdx) ?? 0;
      const rst = getNum(rstIdx) ?? 0;
      const fin = getNum(finIdx) ?? 0;
      const psh = getNum(pshIdx) ?? 0;
      const urg = getNum(urgIdx) ?? 0;

      const rawLabel = labelIdx !== -1 && labelIdx < parts.length ? parts[labelIdx] : 'UNKNOWN';
      classDistribution[rawLabel] = (classDistribution[rawLabel] || 0) + 1;
      const classified = this.classifyAttackLabel(rawLabel, protocol, dstPort ?? 0);
      const binaryLabelRaw = binaryLabelIdx !== -1 && binaryLabelIdx < parts.length ? Number(parts[binaryLabelIdx]) : NaN;
      const actualLabel: 0 | 1 = binaryLabelRaw === 0 || binaryLabelRaw === 1 ? binaryLabelRaw : classified.isAttack;

      const rawFeatures: Record<string, string | number> = {};
      originalColumns.forEach((col, cIdx) => {
        const v = parts[cIdx] ?? '';
        const asN = Number(v);
        rawFeatures[col] = v !== '' && Number.isFinite(asN) ? asN : v;
      });

      records.push({
        id: `orion-${i}`,
        timestamp: Date.now() - (lines.length - i) * 100,
        flowDuration: dur,
        totalFwdPackets: fwdPkts,
        totalBwdPackets: bwdPkts,
        totalFwdBytes: fwdBytes,
        totalBwdBytes: bwdBytes,
        packetsPerSec: pps,
        bytesPerSec: bps,
        avgPacketSize: avgPkt,
        protocol,
        tcpFlags: { syn, synAck, ack, rst, fin, psh, urg },
        actualLabel,
        attackType: actualLabel === 0 ? 'BENIGN' : classified.attackType,
        severityLevel: classified.severityLevel,
        stage: classified.isAttack ? 1 : 0,
        datasetSource,
        sourceFile: fileName,
        granularity,
        srcIp,
        dstIp,
        srcPort,
        dstPort,
        httpsMetadataOnly: classified.httpsMetadataOnly,
        rawFeatures,
        featureMappingMask: [
          durationIdx !== -1,
          fwdPktIdx !== -1,
          bwdPktIdx !== -1,
          fwdBytesIdx !== -1,
          bwdBytesIdx !== -1,
          ppsIdx !== -1 || (durationIdx !== -1 && fwdPktIdx !== -1),
          bpsIdx !== -1 || (durationIdx !== -1 && fwdBytesIdx !== -1),
          avgPktIdx !== -1 || (fwdBytesIdx !== -1 && fwdPktIdx !== -1),
          protoIdx !== -1,
          synIdx !== -1,
          synAckIdx !== -1,
          ackIdx !== -1,
          rstIdx !== -1,
          finIdx !== -1,
          pshIdx !== -1,
          urgIdx !== -1,
          synIdx !== -1 && fwdPktIdx !== -1,
          synIdx !== -1,
          ackIdx !== -1,
          rstIdx !== -1,
          fwdBytesIdx !== -1 && bwdBytesIdx !== -1,
        ],
      });
    }

    const normalCount = records.filter((r) => r.actualLabel === 0).length;
    const attackCount = records.filter((r) => r.actualLabel === 1).length;
    const imbalanceRatio =
      attackCount > 0 && normalCount > 0
        ? Math.max(normalCount / attackCount, attackCount / normalCount)
        : 0;

    if (imbalanceRatio >= 5) {
      warnings.push(`Class imbalance detected (${imbalanceRatio.toFixed(1)}:1).`);
    }

    const featureMapping = this.buildOrionFeatureMapping(originalColumns, {
      durationIdx,
      fwdPktIdx,
      bwdPktIdx,
      fwdBytesIdx,
      bwdBytesIdx,
      ppsIdx,
      bpsIdx,
      avgPktIdx,
      protoIdx,
      synIdx,
      synAckIdx,
      ackIdx,
      rstIdx,
      finIdx,
      pshIdx,
      urgIdx,
    });

    return {
      records,
      columns: originalColumns,
      attackCategories: Object.keys(classDistribution),
      validation: {
        valid: errors.length === 0 && records.length > 0,
        errors,
        warnings,
        totalRowsRaw: lines.length - 1,
        validRowsParsed: records.length,
        missingValueCells,
        invalidRowsSkipped,
        duplicateRowsDetected,
        classDistribution,
        imbalanceRatio,
        granularity,
        featureMapping,
      },
    };
  }

  private buildTSDFeatureMapping(columns: string[]): DatasetFeatureMappingEntry[] {
    const colLookup = (substr: string) =>
      columns.find((c) => c.toLowerCase().replace(/[^a-z0-9]/g, '').includes(substr)) || null;

    return [
      { targetFeatureIndex: 0, targetFeatureName: 'flowDuration', sourceColumn: '5s Fixed Window', mappingStatus: 'ENGINEERED', notes: 'Derived from documented 5-second non-overlapping window interval (5,000,000 us).' },
      { targetFeatureIndex: 1, targetFeatureName: 'totalFwdPackets', sourceColumn: colLookup('tcppackets'), mappingStatus: 'DIRECT', notes: 'Mapped to observed #TCP-Packets in the 5s window.' },
      { targetFeatureIndex: 2, targetFeatureName: 'totalBwdPackets', sourceColumn: `${colLookup('synackpackets') || '#SYN-ACK'} + ${colLookup('ackpackets') || '#ACK'}`, mappingStatus: 'ENGINEERED', notes: 'Sum of TCP handshake response & acknowledgment packets.' },
      { targetFeatureIndex: 3, targetFeatureName: 'totalFwdBytes', sourceColumn: null, mappingStatus: 'UNMAPPED_NULL', notes: 'Byte counts are not present in TSD-DDoS 2026; left at 0 (never fabricated).' },
      { targetFeatureIndex: 4, targetFeatureName: 'totalBwdBytes', sourceColumn: null, mappingStatus: 'UNMAPPED_NULL', notes: 'Byte counts are not present in TSD-DDoS 2026; left at 0 (never fabricated).' },
      { targetFeatureIndex: 5, targetFeatureName: 'packetsPerSec', sourceColumn: colLookup('tcppackets'), mappingStatus: 'ENGINEERED', notes: 'Computed strictly as #TCP-Packets / 5.0 seconds.' },
      { targetFeatureIndex: 6, targetFeatureName: 'bytesPerSec', sourceColumn: null, mappingStatus: 'UNMAPPED_NULL', notes: 'Not present in TSD-DDoS 2026; left at 0.' },
      { targetFeatureIndex: 7, targetFeatureName: 'avgPacketSize', sourceColumn: null, mappingStatus: 'UNMAPPED_NULL', notes: 'Not present in TSD-DDoS 2026; left at 0.' },
      { targetFeatureIndex: 8, targetFeatureName: 'protocol', sourceColumn: 'TCP (6)', mappingStatus: 'ENGINEERED', notes: 'Dataset records TCP SYN-Flood window counters (IANA Protocol 6).' },
      { targetFeatureIndex: 9, targetFeatureName: 'synFlagCount', sourceColumn: colLookup('synpackets'), mappingStatus: 'DIRECT', notes: 'Direct #SYN-Packets counter.' },
      { targetFeatureIndex: 10, targetFeatureName: 'synAckFlagCount', sourceColumn: colLookup('synackpackets'), mappingStatus: 'DIRECT', notes: 'Direct #SYN-ACK-Packets counter.' },
      { targetFeatureIndex: 11, targetFeatureName: 'ackFlagCount', sourceColumn: colLookup('ackpackets'), mappingStatus: 'DIRECT', notes: 'Direct #ACK-Packets counter.' },
      { targetFeatureIndex: 12, targetFeatureName: 'rstFlagCount', sourceColumn: colLookup('rstpackets'), mappingStatus: 'DIRECT', notes: 'Direct #RST-Packets counter.' },
      { targetFeatureIndex: 13, targetFeatureName: 'finFlagCount', sourceColumn: null, mappingStatus: 'UNMAPPED_NULL', notes: 'Not tracked in TSD-DDoS 2026; left at 0.' },
      { targetFeatureIndex: 14, targetFeatureName: 'pshFlagCount', sourceColumn: null, mappingStatus: 'UNMAPPED_NULL', notes: 'Not tracked in TSD-DDoS 2026; left at 0.' },
      { targetFeatureIndex: 15, targetFeatureName: 'urgFlagCount', sourceColumn: null, mappingStatus: 'UNMAPPED_NULL', notes: 'Not tracked in TSD-DDoS 2026; left at 0.' },
      { targetFeatureIndex: 16, targetFeatureName: 'synToTcpRatio', sourceColumn: '#SYN / #TCP', mappingStatus: 'ENGINEERED', notes: 'Proportion of SYN packets within the 5s window.' },
      { targetFeatureIndex: 17, targetFeatureName: 'handshakeImbalance', sourceColumn: '(#SYN - #SYN-ACK)/(#SYN + #SYN-ACK)', mappingStatus: 'ENGINEERED', notes: 'Normalized half-open SYN flood asymmetry.' },
      { targetFeatureIndex: 18, targetFeatureName: 'ackCompletionRatio', sourceColumn: '#ACK / #TCP', mappingStatus: 'ENGINEERED', notes: 'Completed TCP ACK ratio.' },
      { targetFeatureIndex: 19, targetFeatureName: 'rstRatio', sourceColumn: '#RST / #TCP', mappingStatus: 'ENGINEERED', notes: 'TCP reset storm ratio.' },
      { targetFeatureIndex: 20, targetFeatureName: 'temporalOrByteAsymmetry', sourceColumn: 'Δ(#TCP_t, #TCP_{t-1})', mappingStatus: 'ENGINEERED', notes: 'Relative packet surge delta across consecutive 5s time windows.' },
    ];
  }

  private buildOrionFeatureMapping(
    columns: string[],
    idxs: Record<string, number>
  ): DatasetFeatureMappingEntry[] {
    const colAt = (idx: number) => (idx !== -1 && idx < columns.length ? columns[idx] : null);
    const defs: [number, string, number, string][] = [
      [0, 'flowDuration', idxs.durationIdx, 'Flow duration in microseconds'],
      [1, 'totalFwdPackets', idxs.fwdPktIdx, 'Forward packet count'],
      [2, 'totalBwdPackets', idxs.bwdPktIdx, 'Backward packet count'],
      [3, 'totalFwdBytes', idxs.fwdBytesIdx, 'Forward byte volume'],
      [4, 'totalBwdBytes', idxs.bwdBytesIdx, 'Backward byte volume'],
      [5, 'packetsPerSec', idxs.ppsIdx, 'Packets per second'],
      [6, 'bytesPerSec', idxs.bpsIdx, 'Bytes per second'],
      [7, 'avgPacketSize', idxs.avgPktIdx, 'Mean packet length'],
      [8, 'protocol', idxs.protoIdx, 'Protocol identifier'],
      [9, 'synFlagCount', idxs.synIdx, 'SYN flag count'],
      [10, 'synAckFlagCount', idxs.synAckIdx, 'SYN-ACK count'],
      [11, 'ackFlagCount', idxs.ackIdx, 'ACK flag count'],
      [12, 'rstFlagCount', idxs.rstIdx, 'RST flag count'],
      [13, 'finFlagCount', idxs.finIdx, 'FIN flag count'],
      [14, 'pshFlagCount', idxs.pshIdx, 'PSH flag count'],
      [15, 'urgFlagCount', idxs.urgIdx, 'URG flag count'],
    ];

    const entries: DatasetFeatureMappingEntry[] = defs.map(([idx, name, colIdx, note]) => ({
      targetFeatureIndex: idx,
      targetFeatureName: name,
      sourceColumn: colAt(colIdx),
      mappingStatus: colIdx !== -1 ? 'DIRECT' : 'UNMAPPED_NULL',
      notes: colIdx !== -1 ? note : `${note} absent in uploaded schema (0 without fabrication).`,
    }));

    entries.push(
      { targetFeatureIndex: 16, targetFeatureName: 'synToTcpRatio', sourceColumn: 'Engineered', mappingStatus: 'ENGINEERED', notes: 'SYN packets relative to total flow packets.' },
      { targetFeatureIndex: 17, targetFeatureName: 'handshakeImbalance', sourceColumn: 'Engineered', mappingStatus: 'ENGINEERED', notes: 'SYN vs SYN-ACK asymmetry.' },
      { targetFeatureIndex: 18, targetFeatureName: 'ackCompletionRatio', sourceColumn: 'Engineered', mappingStatus: 'ENGINEERED', notes: 'ACK completion rate.' },
      { targetFeatureIndex: 19, targetFeatureName: 'rstRatio', sourceColumn: 'Engineered', mappingStatus: 'ENGINEERED', notes: 'RST ratio.' },
      { targetFeatureIndex: 20, targetFeatureName: 'temporalOrByteAsymmetry', sourceColumn: 'Engineered', mappingStatus: 'ENGINEERED', notes: 'Forward/backward byte asymmetry ratio.' }
    );

    return entries;
  }

  /**
   * Backward-compatible simple CSV wrapper returning records
   */
  public parseCSV(csvContent: string, fileName = 'uploaded.csv'): NetworkFlowRecord[] {
    return this.parseDatasetCSV(csvContent, fileName).records;
  }
}
