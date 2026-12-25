import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { execFile } from 'child_process';
import { promisify } from 'util';
import AdmZip from 'adm-zip';
import { DataPreprocessor } from '../ml/preprocessor.ts';
import { DatasetDescriptor, DatasetSourceName, NetworkFlowRecord } from '../ml/types.ts';
import { SQLiteService } from './db.ts';
import { resolveRuntimeDataDir } from './envConfig.ts';

const execFileAsync = promisify(execFile);

interface LoadedDatasetEntry {
  descriptor: DatasetDescriptor;
  records: NetworkFlowRecord[];
}

export class DatasetManager {
  private datasets: Map<string, LoadedDatasetEntry> = new Map();
  private preprocessor = new DataPreprocessor();

  constructor(private db: SQLiteService) {}

  /**
   * Initialize built-in TSD-DDoS 2026 files from /public/assets/aistudio/
   * and register Orion 2026 slot awaiting user upload.
   */
  public initializeDatasets(): void {
    const assetsDir = path.resolve(process.cwd(), 'public', 'assets', 'aistudio');
    const expectedChecksums = this.parseChecksums(path.join(assetsDir, 'SHA256SUMS_34d26c85.txt'));

    const tsdFiles: {
      fileName: string;
      id: string;
      splitRole: DatasetDescriptor['splitRole'];
      taskType: DatasetDescriptor['taskType'];
      checksumKey: string;
    }[] = [
      {
        id: 'tsd-ddos-2026-detection-train',
        fileName: 'DDoS-attack_Syn-Flood_-detection-train-set_9a1bb7ca.csv',
        checksumKey: 'DDoS-attack(Syn-Flood)-detection-train-set.csv',
        splitRole: 'TRAIN',
        taskType: 'DETECTION',
      },
      {
        id: 'tsd-ddos-2026-detection-test',
        fileName: 'DDoS-attack_Syn-Flood_-detection-test-set_993cd525.csv',
        checksumKey: 'DDoS-attack(Syn-Flood)-detection-test-set.csv',
        splitRole: 'TEST',
        taskType: 'DETECTION',
      },
      {
        id: 'tsd-ddos-2026-severity-train',
        fileName: 'DDoS-attack_Syn-Flood_-severity-detection-train-set_e819fee4.csv',
        checksumKey: 'DDoS-attack(Syn-Flood)-severity-detection-train-set.csv',
        splitRole: 'TRAIN',
        taskType: 'SEVERITY',
      },
      {
        id: 'tsd-ddos-2026-severity-test',
        fileName: 'DDoS-attack_Syn-Flood_-severity-detection-test-set_47ccc4bf.csv',
        checksumKey: 'DDoS-attack(Syn-Flood)-severity-detection-test-set.csv',
        splitRole: 'TEST',
        taskType: 'SEVERITY',
      },
      {
        id: 'tsd-ddos-2026-jan12-raw',
        fileName: 'jan-12-traffic_0aebc232.csv',
        checksumKey: 'jan-12-traffic.csv',
        splitRole: 'UNLABELED',
        taskType: 'GENERAL',
      },
      {
        id: 'tsd-ddos-2026-mar11-raw',
        fileName: 'mar-11-traffic_25d318c6.csv',
        checksumKey: 'mar-11-traffic.csv',
        splitRole: 'UNLABELED',
        taskType: 'GENERAL',
      },
    ];

    for (const item of tsdFiles) {
      const fullPath = path.join(assetsDir, item.fileName);
      if (!fs.existsSync(fullPath)) continue;

      try {
        const buf = fs.readFileSync(fullPath);
        const sha256 = crypto.createHash('sha256').update(buf).digest('hex').toUpperCase();
        const expected = expectedChecksums[item.checksumKey]?.toUpperCase();
        const sha256Verified = Boolean(expected && expected === sha256);

        const content = buf.toString('utf-8');
        const parsed = this.preprocessor.parseDatasetCSV(content, item.checksumKey, 'TSD-DDoS-2026');

        const descriptor: DatasetDescriptor = {
          id: item.id,
          datasetSource: 'TSD-DDoS-2026',
          fileName: item.checksumKey,
          fileSizeBytes: buf.length,
          sha256,
          sha256Verified,
          uploadedAt: fs.statSync(fullPath).mtimeMs || Date.now(),
          status: item.splitRole === 'UNLABELED' ? 'UNLABELED_ARCHIVE' : 'READY',
          splitRole: item.splitRole,
          taskType: item.taskType,
          columns: parsed.columns,
          recordCount: parsed.records.length,
          attackCategories: parsed.attackCategories,
          validation: parsed.validation,
        };

        this.datasets.set(descriptor.id, { descriptor, records: parsed.records });
        this.db.upsertDatasetDescriptor(descriptor);
      } catch (err) {
        console.error(`Failed to ingest TSD-DDoS asset ${item.fileName}:`, err);
      }
    }

    // Restore the bounded local ORION sample cache after application restarts.
    this.restoreOrionSampleCache();

    // Register an import placeholder when no ORION sample cache is available in this runtime.
    const loadedOrion = Array.from(this.datasets.values()).some(
      (entry) => entry.descriptor.datasetSource === 'ORION-2026' && entry.descriptor.status === 'READY'
    );
    if (!loadedOrion) {
      const orionPlaceholder: DatasetDescriptor = {
        id: 'orion-2026-pending',
        datasetSource: 'ORION-2026',
        fileName: 'Orion 2026 (Not yet uploaded — Upload CSV or ZIP)',
        fileSizeBytes: 0,
        sha256: 'N/A',
        sha256Verified: false,
        uploadedAt: Date.now(),
        status: 'PENDING_UPLOAD',
        splitRole: 'COMBINED',
        taskType: 'GENERAL',
        columns: [],
        recordCount: 0,
        attackCategories: [],
        validation: {
          valid: false,
          errors: ['Orion 2026 dataset has not been uploaded yet. Upload your downloaded CSV or ZIP archive below.'],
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
      this.datasets.set(orionPlaceholder.id, { descriptor: orionPlaceholder, records: [] });
      this.db.upsertDatasetDescriptor(orionPlaceholder);
    }
  }

  private restoreOrionSampleCache(): void {
    const cacheDir = path.resolve(process.cwd(), 'data', 'orion-2026-sample');
    const dayFiles = ['day1.csv.zst', 'day2.csv.zst', 'day3.csv.zst', 'day4.csv.zst', 'day5.csv.zst'];
    const samplePaths = dayFiles.map((name) => path.join(cacheDir, name.replace('.csv.zst', '.sample.csv')));
    if (!samplePaths.every((filePath) => fs.existsSync(filePath))) return;

    const records: NetworkFlowRecord[] = [];
    const columns: string[] = [];
    const classDistribution: Record<string, number> = {};
    const categories = new Set<string>();
    const hash = crypto.createHash('sha256');
    for (let i = 0; i < samplePaths.length; i++) {
      const buffer = fs.readFileSync(samplePaths[i]);
      hash.update(buffer);
      const parsed = this.preprocessor.parseDatasetCSV(buffer.toString('utf-8'), dayFiles[i], 'ORION-2026');
      if (!columns.length) columns.push(...parsed.columns);
      records.push(...parsed.records);
      for (const [label, count] of Object.entries(parsed.validation.classDistribution)) {
        classDistribution[label] = (classDistribution[label] || 0) + count;
      }
      parsed.attackCategories.forEach((label) => categories.add(label));
    }
    if (!records.length) return;
    const benign = records.filter((r) => r.actualLabel === 0).length;
    const attack = records.length - benign;
    const prior = this.db.getDatasetDescriptors().find((d) => d.id === 'orion-2026-days-1-5');
    const descriptor: DatasetDescriptor = {
      id: 'orion-2026-days-1-5',
      datasetSource: 'ORION-2026',
      fileName: 'Dataset Orion 2026 (Days 1–5, cached class-aware sample)',
      fileSizeBytes: prior?.fileSizeBytes || 0,
      sha256: hash.digest('hex').toUpperCase(),
      sha256Verified: false,
      uploadedAt: prior?.uploadedAt || Date.now(),
      status: 'READY',
      splitRole: 'COMBINED',
      taskType: 'DETECTION',
      columns,
      recordCount: records.length,
      attackCategories: Array.from(categories),
      validation: {
        valid: benign > 0 && attack > 0,
        errors: benign > 0 && attack > 0 ? [] : ['Cached ORION sample does not contain both binary classes.'],
        warnings: ['Restored bounded, class-aware sample cache from data/orion-2026-sample; original compressed files were not re-read.'],
        totalRowsRaw: records.length,
        validRowsParsed: records.length,
        missingValueCells: 0,
        invalidRowsSkipped: 0,
        duplicateRowsDetected: 0,
        classDistribution: { ...classDistribution, __binary_benign: benign, __binary_attack: attack },
        imbalanceRatio: benign > 0 && attack > 0 ? Math.max(benign / attack, attack / benign) : 0,
        granularity: 'FLOW',
        featureMapping: this.preprocessor.parseDatasetCSV(fs.readFileSync(samplePaths[0], 'utf-8'), dayFiles[0], 'ORION-2026').validation.featureMapping,
      },
    };
    this.datasets.set(descriptor.id, { descriptor, records });
    this.db.upsertDatasetDescriptor(descriptor);
  }

  private parseChecksums(filePath: string): Record<string, string> {
    const out: Record<string, string> = {};
    if (!fs.existsSync(filePath)) return out;
    const text = fs.readFileSync(filePath, 'utf-8');
    for (const line of text.split(/\r?\n/)) {
      const match = line.match(/^SHA256\s*\((.+?)\)\s*=\s*([A-Fa-f0-9]{64})/);
      if (match) {
        out[match[1].trim()] = match[2].trim().toUpperCase();
      }
    }
    return out;
  }

  /**
   * Process uploaded CSV or ZIP dataset from disk path (supports large files with chunked parsing)
   */
  public async ingestUploadedFile(
    filePath: string,
    originalName: string,
    declaredSource: DatasetSourceName = 'ORION-2026',
    maxRecordsCap = 120_000
  ): Promise<DatasetDescriptor[]> {
    const ext = path.extname(originalName).toLowerCase();
    if (ext !== '.csv' && ext !== '.zip') {
      throw new Error('Only .csv and .zip dataset files are supported.');
    }

    const descriptors: DatasetDescriptor[] = [];

    if (ext === '.zip') {
      const zip = new AdmZip(filePath);
      const entries = zip.getEntries();
      if (entries.length > 50) {
        throw new Error('ZIP archive rejected: too many entries (>50).');
      }

      let totalUncompressed = 0;
      const MAX_UNCOMPRESSED = 600 * 1024 * 1024; // 600 MB zip-bomb guard

      for (const entry of entries) {
        if (entry.isDirectory) continue;
        // Strict path traversal & hidden/system file guard
        const cleanEntry = path.normalize(entry.entryName).replace(/^(\.\.(\/|\\|$))+/, '');
        if (entry.entryName.includes('..') || path.isAbsolute(entry.entryName)) {
          throw new Error(`Unsafe ZIP entry path rejected: ${entry.entryName}`);
        }
        if (!cleanEntry.toLowerCase().endsWith('.csv')) continue;

        totalUncompressed += entry.header.size;
        if (totalUncompressed > MAX_UNCOMPRESSED) {
          throw new Error('ZIP uncompressed size exceeds safe 600 MB boundary.');
        }

        const buf = entry.getData();
        const desc = this.ingestCsvBuffer(buf, path.basename(cleanEntry), declaredSource, maxRecordsCap);
        descriptors.push(desc);
      }

      if (descriptors.length === 0) {
        throw new Error('No CSV files found inside the uploaded ZIP archive.');
      }
    } else {
      const stat = fs.statSync(filePath);
      const desc = await this.ingestCsvFileStream(filePath, originalName, stat.size, declaredSource, maxRecordsCap);
      descriptors.push(desc);
    }

    // Remove pending placeholder if Orion 2026 was uploaded
    if (declaredSource === 'ORION-2026' && descriptors.some((d) => d.status === 'READY')) {
      this.datasets.delete('orion-2026-pending');
    }

    return descriptors;
  }

  /**
   * Import the five official ORION 2026 .csv.zst files from a local directory.
   * A Python Zstandard reader performs deterministic per-class reservoir sampling,
   * keeping memory bounded and avoiding extraction of the 2.8 GB archive.
   */
  public async importOrionZstDirectory(
    inputDir = process.env.ORION_DATASET_DIR || 'E:/oniondataset',
    perClassCap = 2_000
  ): Promise<{ descriptor: DatasetDescriptor; importSummary: any }> {
    const outputDir = path.join(resolveRuntimeDataDir(), 'orion-2026-sample');
    fs.mkdirSync(outputDir, { recursive: true });
    const scriptPath = path.resolve(process.cwd(), 'scripts', 'import_orion_zst.py');
    if (!fs.existsSync(scriptPath)) throw new Error(`ORION importer script not found: ${scriptPath}`);

    const python = process.env.PYTHON_EXECUTABLE || (process.platform === 'win32' ? 'python' : 'python3');
    const { stdout } = await execFileAsync(
      python,
      [scriptPath, '--input-dir', inputDir, '--output-dir', outputDir, '--per-class-cap', String(perClassCap)],
      { timeout: 30 * 60 * 1000, maxBuffer: 5 * 1024 * 1024, windowsHide: true }
    );
    const importSummary = JSON.parse(stdout.trim());

    const records: NetworkFlowRecord[] = [];
    const classDistribution: Record<string, number> = {};
    const columns: string[] = [];
    const hash = crypto.createHash('sha256');
    let compressedBytes = 0;
    let totalRowsRaw = 0;
    let missingValueCells = 0;
    let invalidRowsSkipped = 0;
    let duplicateRowsDetected = 0;
    const attackCategories = new Set<string>();

    for (const file of importSummary.files as Array<{ output: string; source: string; compressedBytes: number }>) {
      const samplePath = path.resolve(file.output);
      const sampleBuffer = fs.readFileSync(samplePath);
      hash.update(sampleBuffer);
      compressedBytes += Number(file.compressedBytes || 0);
      const parsed = this.preprocessor.parseDatasetCSV(sampleBuffer.toString('utf-8'), path.basename(file.source), 'ORION-2026');
      if (columns.length === 0) columns.push(...parsed.columns);
      records.push(...parsed.records);
      totalRowsRaw += parsed.validation.totalRowsRaw;
      missingValueCells += parsed.validation.missingValueCells;
      invalidRowsSkipped += parsed.validation.invalidRowsSkipped;
      duplicateRowsDetected += parsed.validation.duplicateRowsDetected;
      for (const [label, count] of Object.entries(parsed.validation.classDistribution)) {
        classDistribution[label] = (classDistribution[label] || 0) + count;
      }
      parsed.attackCategories.forEach((label) => attackCategories.add(label));
    }

    if (records.length === 0 || !records.some((r) => r.actualLabel === 0) || !records.some((r) => r.actualLabel === 1)) {
      throw new Error('ORION import did not produce both benign and attack samples. Check the bin_label column and source files.');
    }

    const normalCount = records.filter((r) => r.actualLabel === 0).length;
    const attackCount = records.length - normalCount;
    const id = 'orion-2026-days-1-5';
    const descriptor: DatasetDescriptor = {
      id,
      datasetSource: 'ORION-2026',
      fileName: 'Dataset Orion 2026 (Days 1–5, class-aware sample)',
      fileSizeBytes: compressedBytes,
      sha256: hash.digest('hex').toUpperCase(),
      sha256Verified: false,
      uploadedAt: Date.now(),
      status: 'READY',
      splitRole: 'COMBINED',
      taskType: 'DETECTION',
      columns,
      recordCount: records.length,
      attackCategories: Array.from(attackCategories),
      validation: {
        valid: true,
        errors: [],
        warnings: [
          `Memory-safe class-aware reservoir sample: ${records.length.toLocaleString()} records from five .csv.zst files; full compressed files were streamed and not extracted.`,
          'Evaluation split is day-based: Days 1–3 train, Day 4 validation, Day 5 held-out test.',
        ],
        totalRowsRaw,
        validRowsParsed: records.length,
        missingValueCells,
        invalidRowsSkipped,
        duplicateRowsDetected,
        classDistribution: { ...classDistribution, __binary_benign: normalCount, __binary_attack: attackCount },
        imbalanceRatio: normalCount > 0 && attackCount > 0 ? Math.max(normalCount / attackCount, attackCount / normalCount) : 0,
        granularity: 'FLOW',
        featureMapping: this.preprocessor.parseDatasetCSV(fs.readFileSync(path.resolve(importSummary.files[0].output), 'utf-8'), 'day1.sample.csv', 'ORION-2026').validation.featureMapping,
      },
    };

    this.datasets.set(id, { descriptor, records });
    this.datasets.delete('orion-2026-pending');
    this.db.upsertDatasetDescriptor(descriptor);
    return { descriptor, importSummary };
  }

  private ingestCsvBuffer(
    buf: Buffer,
    fileName: string,
    declaredSource: DatasetSourceName,
    maxRecordsCap: number
  ): DatasetDescriptor {
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex').toUpperCase();
    // Chunk lines cleanly up to maxRecordsCap
    const text = buf.toString('utf-8');
    const lines = text.split(/\r?\n/);
    const cappedText =
      lines.length > maxRecordsCap + 1 ? lines.slice(0, maxRecordsCap + 1).join('\n') : text;

    const parsed = this.preprocessor.parseDatasetCSV(cappedText, fileName, declaredSource);
    if (lines.length > maxRecordsCap + 1) {
      parsed.validation.warnings.push(
        `Large dataset chunk-capped at ${maxRecordsCap.toLocaleString()} records in memory (raw lines: ${(lines.length - 1).toLocaleString()}).`
      );
    }

    const id = `${declaredSource.toLowerCase()}-${crypto.createHash('md5').update(fileName + sha256).digest('hex').slice(0, 10)}`;
    const descriptor: DatasetDescriptor = {
      id,
      datasetSource: parsed.records[0]?.datasetSource || declaredSource,
      fileName,
      fileSizeBytes: buf.length,
      sha256,
      sha256Verified: false,
      uploadedAt: Date.now(),
      status: parsed.validation.valid ? 'READY' : 'ERROR',
      splitRole: 'COMBINED',
      taskType: 'GENERAL',
      columns: parsed.columns,
      recordCount: parsed.records.length,
      attackCategories: parsed.attackCategories,
      validation: parsed.validation,
    };

    this.datasets.set(id, { descriptor, records: parsed.records });
    this.db.upsertDatasetDescriptor(descriptor);
    return descriptor;
  }

  private async ingestCsvFileStream(
    filePath: string,
    fileName: string,
    fileSizeBytes: number,
    declaredSource: DatasetSourceName,
    maxRecordsCap: number
  ): Promise<DatasetDescriptor> {
    const hash = crypto.createHash('sha256');
    const chunks: string[] = [];
    let lineCount = 0;
    let leftover = '';

    await new Promise<void>((resolve, reject) => {
      const stream = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
      stream.on('data', (chunk: Buffer | string) => {
        const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
        hash.update(buf);

        if (lineCount <= maxRecordsCap + 1) {
          const text = leftover + buf.toString('utf-8');
          const lines = text.split(/\r?\n/);
          leftover = lines.pop() ?? '';
          for (const line of lines) {
            if (lineCount <= maxRecordsCap + 1) {
              chunks.push(line);
              lineCount++;
            }
          }
        }
      });
      stream.on('end', () => {
        if (leftover && lineCount <= maxRecordsCap + 1) {
          chunks.push(leftover);
          lineCount++;
        }
        resolve();
      });
      stream.on('error', reject);
    });

    const sha256 = hash.digest('hex').toUpperCase();
    const parsed = this.preprocessor.parseDatasetCSV(chunks.join('\n'), fileName, declaredSource);
    if (lineCount > maxRecordsCap + 1) {
      parsed.validation.warnings.push(
        `Large CSV processed via streaming chunks up to ${maxRecordsCap.toLocaleString()} records for safe memory usage.`
      );
    }

    const id = `${declaredSource.toLowerCase()}-${crypto.createHash('md5').update(fileName + sha256).digest('hex').slice(0, 10)}`;
    const descriptor: DatasetDescriptor = {
      id,
      datasetSource: parsed.records[0]?.datasetSource || declaredSource,
      fileName,
      fileSizeBytes,
      sha256,
      sha256Verified: false,
      uploadedAt: Date.now(),
      status: parsed.validation.valid ? 'READY' : 'ERROR',
      splitRole: 'COMBINED',
      taskType: 'GENERAL',
      columns: parsed.columns,
      recordCount: parsed.records.length,
      attackCategories: parsed.attackCategories,
      validation: parsed.validation,
    };

    this.datasets.set(id, { descriptor, records: parsed.records });
    this.db.upsertDatasetDescriptor(descriptor);
    return descriptor;
  }

  public listDatasets(): DatasetDescriptor[] {
    return Array.from(this.datasets.values()).map((e) => e.descriptor);
  }

  public getDataset(id: string): LoadedDatasetEntry | null {
    return this.datasets.get(id) || null;
  }

  /**
   * Resolves proper leakage-free Train / Validation / Test sets for a chosen dataset or paired TSD-DDoS pair.
   */
  public resolveTrainValTestSplits(datasetId: string): {
    datasetSource: string;
    train: NetworkFlowRecord[];
    val: NetworkFlowRecord[];
    test: NetworkFlowRecord[];
  } {
    // Paired TSD-DDoS Detection train + independent test
    if (datasetId === 'tsd-ddos-2026-detection-train' || datasetId === 'tsd-ddos-2026-detection') {
      const tr = this.datasets.get('tsd-ddos-2026-detection-train');
      const te = this.datasets.get('tsd-ddos-2026-detection-test');
      if (tr && te) {
        const tv = this.preprocessor.splitChronologicalTrainVal(tr.records, 0.8);
        return {
          datasetSource: 'TSD-DDoS 2026 (Binary Detection)',
          train: tv.train,
          val: tv.val,
          test: te.records,
        };
      }
    }

    // Paired TSD-DDoS Severity train + independent test
    if (datasetId === 'tsd-ddos-2026-severity-train' || datasetId === 'tsd-ddos-2026-severity') {
      const tr = this.datasets.get('tsd-ddos-2026-severity-train');
      const te = this.datasets.get('tsd-ddos-2026-severity-test');
      if (tr && te) {
        const tv = this.preprocessor.splitChronologicalTrainVal(tr.records, 0.8);
        return {
          datasetSource: 'TSD-DDoS 2026 (Severity Detection)',
          train: tv.train,
          val: tv.val,
          test: te.records,
        };
      }
    }

    const entry = this.datasets.get(datasetId);
    if (!entry || entry.records.length === 0) {
      throw new Error('Selected dataset has no valid labeled records. Please select TSD-DDoS 2026 or upload Orion 2026.');
    }
    if (entry.descriptor.splitRole === 'UNLABELED') {
      throw new Error('Selected CSV is an unlabeled traffic archive and cannot be used for supervised/RL training.');
    }

    if (entry.descriptor.datasetSource === 'ORION-2026' && entry.records.some((r) => /^day[1-5]\.csv\.zst$/i.test(r.sourceFile || ''))) {
      const train = entry.records.filter((r) => /day[1-3]\.csv\.zst$/i.test(r.sourceFile || ''));
      const val = entry.records.filter((r) => /day4\.csv\.zst$/i.test(r.sourceFile || ''));
      const test = entry.records.filter((r) => /day5\.csv\.zst$/i.test(r.sourceFile || ''));
      if (!train.length || !val.length || !test.length) throw new Error('ORION day-based split incomplete. Re-import all five dataset files.');
      return { datasetSource: 'Dataset Orion 2026 (Days 1–3 train / Day 4 validation / Day 5 test)', train, val, test };
    }

    const split = this.preprocessor.splitChronologicalTrainValTest(entry.records, 0.7, 0.15);
    return {
      datasetSource: `${entry.descriptor.datasetSource} (${entry.descriptor.fileName})`,
      train: split.train,
      val: split.val,
      test: split.test,
    };
  }
}
