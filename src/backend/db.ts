import initSqlJs, { Database } from 'sql.js';
import { createRequire } from 'module';
import fs from 'fs';
import path from 'path';
import { resolveRuntimeDataDir } from './envConfig.ts';
import type { StoredEmployee } from './authService.ts';
import {
  EmployeeActivity,
  Incident,
  IncidentStatus,
  IncidentUpdate,
  NetworkFlowRecord,
  PredictionResult,
  TrainingEpisodeMetric,
  PerformanceMetrics,
  BlacklistedIpRecord,
  FirewallRule,
  FirewallLogEntry,
  SystemAlert,
  DatasetDescriptor,
  ModelVersionRecord,
  GeoIpLookupResult,
  IpMaskAccessLog,
  PhishingAnalysisRecord,
  IdsEvent,
  IocRecord,
  InvestigationRecord,
  DistributedDecisionRecord,
  DistributedTrainingEpisode,
  DistributedApproachBenchmark,
} from '../ml/types.ts';

export class SQLiteService {
  private db: Database | null = null;
  private dbPath: string;
  private storageDir: string;
  private isSaving = false;

  constructor(storageDir = resolveRuntimeDataDir()) {
    this.storageDir = storageDir;
    if (!fs.existsSync(storageDir)) {
      fs.mkdirSync(storageDir, { recursive: true });
    }
    this.dbPath = path.join(storageDir, 'ddos_detection.sqlite');
  }

  public async initialize(): Promise<void> {
    let wasmPath = path.resolve(process.cwd(), 'node_modules', 'sql.js', 'dist', 'sql-wasm.wasm');
    if (!fs.existsSync(wasmPath)) {
      try {
        const require = createRequire(import.meta.url);
        wasmPath = require.resolve('sql.js/dist/sql-wasm.wasm');
      } catch {
        // Fallback to default sql.js locator
      }
    }
    const SQL = await initSqlJs(
      fs.existsSync(wasmPath) ? { locateFile: () => wasmPath } : undefined
    );
    if (fs.existsSync(this.dbPath)) {
      try {
        const fileBuffer = fs.readFileSync(this.dbPath);
        this.db = new SQL.Database(fileBuffer);
      } catch (err) {
        console.warn('Could not read existing SQLite database, creating fresh one:', err);
        this.db = new SQL.Database();
      }
    } else {
      this.db = new SQL.Database();
    }

    this.createTablesAndMigrate();
    this.persist();
  }

  private createTablesAndMigrate(): void {
    if (!this.db) return;

    this.db.run(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS traffic_records (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        flow_duration REAL,
        total_packets INTEGER,
        total_bytes INTEGER,
        pps REAL,
        bps REAL,
        avg_packet_size REAL,
        protocol INTEGER,
        tcp_flags TEXT,
        fwd_packets INTEGER,
        bwd_packets INTEGER,
        actual_label INTEGER,
        attack_type TEXT,
        stage INTEGER,
        dataset_source TEXT,
        severity_level TEXT
      );

      CREATE TABLE IF NOT EXISTS predictions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp INTEGER,
        traffic_id TEXT,
        model_type TEXT,
        model_version TEXT,
        prediction INTEGER,
        actual_label INTEGER,
        confidence REAL,
        reward REAL,
        is_correct INTEGER,
        stage INTEGER,
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        packet_count INTEGER,
        byte_count INTEGER,
        flow_duration REAL,
        packet_rate REAL,
        protocol_name TEXT,
        attack_type TEXT,
        severity_level TEXT,
        recommended_response TEXT,
        operating_mode TEXT,
        dataset_source TEXT,
        unmasked_real_ip TEXT,
        is_masked INTEGER,
        masking_type TEXT,
        mitigation_status TEXT,
        geo_json TEXT
      );

      CREATE TABLE IF NOT EXISTS rewards (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp INTEGER,
        episode INTEGER,
        step INTEGER,
        reward_value REAL,
        cumulative_reward REAL,
        tp_reward REAL,
        tn_reward REAL,
        fp_penalty REAL,
        fn_penalty REAL,
        is_adaptive INTEGER
      );

      CREATE TABLE IF NOT EXISTS training_episodes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp INTEGER,
        model_type TEXT,
        episode INTEGER,
        total_reward REAL,
        loss REAL,
        accuracy REAL,
        precision_val REAL,
        recall_val REAL,
        f1_val REAL,
        epsilon REAL,
        step_count INTEGER
      );

      CREATE TABLE IF NOT EXISTS model_metrics (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp INTEGER,
        model_type TEXT,
        stage INTEGER,
        accuracy REAL,
        precision_val REAL,
        recall_val REAL,
        f1_val REAL,
        fpr REAL,
        fnr REAL,
        avg_reward REAL,
        total_samples INTEGER
      );

      CREATE TABLE IF NOT EXISTS model_versions (
        version_id TEXT PRIMARY KEY,
        version_tag TEXT NOT NULL,
        model_type TEXT NOT NULL,
        dataset_source TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        is_active INTEGER NOT NULL,
        rolled_back_from TEXT,
        rollback_reason TEXT,
        training_time_ms INTEGER,
        train_samples INTEGER,
        val_samples INTEGER,
        test_samples INTEGER,
        train_metrics_json TEXT,
        val_metrics_json TEXT,
        test_metrics_json TEXT,
        weights_json TEXT,
        scaler_json TEXT,
        feature_count INTEGER
      );

      CREATE TABLE IF NOT EXISTS datasets_registry (
        id TEXT PRIMARY KEY,
        dataset_source TEXT NOT NULL,
        file_name TEXT NOT NULL,
        file_size_bytes INTEGER,
        sha256 TEXT,
        sha256_verified INTEGER,
        uploaded_at INTEGER,
        status TEXT,
        split_role TEXT,
        task_type TEXT,
        columns_json TEXT,
        record_count INTEGER,
        attack_categories_json TEXT,
        validation_json TEXT
      );

      CREATE TABLE IF NOT EXISTS ip_geo_cache (
        ip TEXT PRIMARY KEY,
        eligible INTEGER,
        is_private INTEGER,
        status TEXT,
        country TEXT,
        country_code TEXT,
        city TEXT,
        latitude REAL,
        longitude REAL,
        isp TEXT,
        asn TEXT,
        cached_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS ip_lists (
        ip TEXT PRIMARY KEY,
        list_type TEXT NOT NULL,
        reason TEXT,
        added_by TEXT,
        added_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS blacklisted_ips (
        ip TEXT PRIMARY KEY,
        unmasked_real_ip TEXT,
        masking_type TEXT,
        reason TEXT,
        threat_score REAL,
        packets_dropped INTEGER,
        bytes_dropped INTEGER,
        added_at INTEGER,
        expires_at INTEGER,
        status TEXT,
        firewall_rule TEXT,
        last_seen_attack TEXT
      );

      CREATE TABLE IF NOT EXISTS firewall_rules (
        rule_id TEXT PRIMARY KEY,
        ip TEXT,
        firewall_type TEXT,
        action TEXT,
        execution_mode TEXT,
        status TEXT,
        created_at INTEGER,
        expires_at INTEGER,
        duration_minutes REAL,
        reason TEXT,
        confidence REAL,
        command TEXT,
        packets_dropped INTEGER,
        bytes_dropped INTEGER,
        rate_limit_limit TEXT,
        verified_on_os INTEGER,
        os_error TEXT
      );

      CREATE TABLE IF NOT EXISTS firewall_logs (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        src_ip TEXT,
        dst_ip TEXT,
        protocol TEXT,
        port INTEGER,
        attack_type TEXT,
        confidence REAL,
        firewall_type TEXT,
        action TEXT,
        rule_id TEXT,
        packets_dropped INTEGER,
        bytes_dropped INTEGER,
        duration TEXT,
        status TEXT,
        error_message TEXT
      );

      CREATE TABLE IF NOT EXISTS system_alerts (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        severity TEXT,
        title TEXT,
        message TEXT,
        src_ip TEXT,
        attack_type TEXT,
        recommended_action TEXT,
        acknowledged INTEGER
      );

      CREATE TABLE IF NOT EXISTS ip_mask_access_logs (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        admin_username TEXT,
        requester_ip TEXT,
        pseudonymous_id TEXT,
        masked_display TEXT,
        revealed_ip TEXT,
        reason TEXT,
        status TEXT
      );

      CREATE TABLE IF NOT EXISTS phishing_analyses (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        submitted_input TEXT,
        normalized_domain TEXT,
        risk_score INTEGER,
        verdict TEXT,
        evidence_json TEXT,
        matched_brand TEXT,
        has_punycode_homoglyph INTEGER,
        is_ip_literal INTEGER,
        external_intel_notes TEXT
      );

      CREATE TABLE IF NOT EXISTS ids_events (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        category TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        severity TEXT,
        confidence REAL,
        title TEXT,
        evidence_json TEXT,
        recommended_action TEXT,
        prevention_applied INTEGER,
        investigation_status TEXT
      );

      CREATE TABLE IF NOT EXISTS ioc_records (
        id TEXT PRIMARY KEY,
        indicator TEXT UNIQUE,
        indicator_type TEXT,
        category TEXT,
        severity TEXT,
        confidence REAL,
        source TEXT,
        description TEXT,
        active INTEGER,
        created_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS investigation_history (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        event_id TEXT,
        event_category TEXT,
        analyst_username TEXT,
        status TEXT,
        notes TEXT,
        action_taken TEXT
      );
    `);

    // Migrate legacy v1 `model_versions` table if created prior to version_id / model_type schema
    const mvInfo = this.db.exec('PRAGMA table_info(model_versions);');
    const mvCols = new Set(
      mvInfo.length > 0 ? mvInfo[0].values.map((r) => String(r[1])) : []
    );
    if (mvCols.size > 0 && (!mvCols.has('version_id') || !mvCols.has('model_type'))) {
      this.db.run('DROP TABLE IF EXISTS model_versions_legacy_v1;');
      this.db.run('ALTER TABLE model_versions RENAME TO model_versions_legacy_v1;');
      this.db.run(`
        CREATE TABLE model_versions (
          version_id TEXT PRIMARY KEY,
          version_tag TEXT NOT NULL,
          model_type TEXT NOT NULL,
          dataset_source TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          is_active INTEGER NOT NULL,
          rolled_back_from TEXT,
          rollback_reason TEXT,
          training_time_ms INTEGER,
          train_samples INTEGER,
          val_samples INTEGER,
          test_samples INTEGER,
          train_metrics_json TEXT,
          val_metrics_json TEXT,
          test_metrics_json TEXT,
          weights_json TEXT,
          scaler_json TEXT,
          feature_count INTEGER
        );
      `);
      const legacyTagExpr = mvCols.has('version_tag') ? "COALESCE(version_tag, 'v1-legacy')" : "'v1-legacy'";
      const legacyModelExpr = mvCols.has('model_name') ? "COALESCE(model_name, 'LEGACY')" : "'LEGACY'";
      const legacyTimeExpr = mvCols.has('timestamp') ? 'COALESCE(timestamp, 0)' : '0';
      const legacyWeightsExpr = mvCols.has('weights_json') ? 'weights_json' : 'NULL';
      const emptyMetrics = JSON.stringify({
        accuracy: 0,
        precision: 0,
        recall: 0,
        f1Score: 0,
        fpr: 0,
        fnr: 0,
        avgReward: 0,
        tp: 0,
        tn: 0,
        fp: 0,
        fn: 0,
        totalCount: 0,
      });
      try {
        this.db.run(
          `INSERT OR IGNORE INTO model_versions
           (version_id, version_tag, model_type, dataset_source, created_at, is_active, training_time_ms, train_samples, val_samples, test_samples, train_metrics_json, val_metrics_json, test_metrics_json, weights_json, scaler_json, feature_count)
           SELECT 'LEGACY-' || rowid, ${legacyTagExpr}, ${legacyModelExpr}, 'LEGACY', ${legacyTimeExpr}, 0, 0, 0, 0, 0, ?, ?, ?, ${legacyWeightsExpr}, '{}', 21
           FROM model_versions_legacy_v1;`,
          [emptyMetrics, emptyMetrics, emptyMetrics]
        );
      } catch (err) {
        console.warn('Skipped copying legacy model_versions rows during migration:', err);
      }
      this.db.run('DROP TABLE IF EXISTS model_versions_legacy_v1;');
    }

    // Safe forward migrations for pre-existing tables
    const alters = [
      'ALTER TABLE model_versions ADD COLUMN rolled_back_from TEXT;',
      'ALTER TABLE model_versions ADD COLUMN rollback_reason TEXT;',
      'ALTER TABLE model_versions ADD COLUMN training_time_ms INTEGER;',
      'ALTER TABLE model_versions ADD COLUMN train_samples INTEGER;',
      'ALTER TABLE model_versions ADD COLUMN val_samples INTEGER;',
      'ALTER TABLE model_versions ADD COLUMN test_samples INTEGER;',
      'ALTER TABLE model_versions ADD COLUMN train_metrics_json TEXT;',
      'ALTER TABLE model_versions ADD COLUMN val_metrics_json TEXT;',
      'ALTER TABLE model_versions ADD COLUMN test_metrics_json TEXT;',
      'ALTER TABLE model_versions ADD COLUMN scaler_json TEXT;',
      'ALTER TABLE model_versions ADD COLUMN feature_count INTEGER;',
      'ALTER TABLE traffic_records ADD COLUMN dataset_source TEXT;',
      'ALTER TABLE traffic_records ADD COLUMN severity_level TEXT;',
      'ALTER TABLE predictions ADD COLUMN model_version TEXT;',
      'ALTER TABLE predictions ADD COLUMN dst_ip TEXT;',
      'ALTER TABLE predictions ADD COLUMN src_port INTEGER;',
      'ALTER TABLE predictions ADD COLUMN dst_port INTEGER;',
      'ALTER TABLE predictions ADD COLUMN packet_count INTEGER;',
      'ALTER TABLE predictions ADD COLUMN byte_count INTEGER;',
      'ALTER TABLE predictions ADD COLUMN flow_duration REAL;',
      'ALTER TABLE predictions ADD COLUMN packet_rate REAL;',
      'ALTER TABLE predictions ADD COLUMN protocol_name TEXT;',
      'ALTER TABLE predictions ADD COLUMN attack_type TEXT;',
      'ALTER TABLE predictions ADD COLUMN severity_level TEXT;',
      'ALTER TABLE predictions ADD COLUMN recommended_response TEXT;',
      'ALTER TABLE predictions ADD COLUMN operating_mode TEXT;',
      'ALTER TABLE predictions ADD COLUMN dataset_source TEXT;',
      'ALTER TABLE predictions ADD COLUMN src_ip TEXT;',
      'ALTER TABLE predictions ADD COLUMN unmasked_real_ip TEXT;',
      'ALTER TABLE predictions ADD COLUMN is_masked INTEGER;',
      'ALTER TABLE predictions ADD COLUMN masking_type TEXT;',
      'ALTER TABLE predictions ADD COLUMN mitigation_status TEXT;',
      'ALTER TABLE predictions ADD COLUMN geo_json TEXT;',
      'ALTER TABLE blacklisted_ips ADD COLUMN expires_at INTEGER;',
      'ALTER TABLE firewall_rules ADD COLUMN execution_mode TEXT;',
      'ALTER TABLE firewall_rules ADD COLUMN verified_on_os INTEGER;',
      'ALTER TABLE firewall_rules ADD COLUMN os_error TEXT;',
      'ALTER TABLE firewall_rules ADD COLUMN evidence_json TEXT;',
      'ALTER TABLE firewall_logs ADD COLUMN error_message TEXT;',
      'ALTER TABLE system_alerts ADD COLUMN recommended_action TEXT;',
    ];
    for (const sql of alters) {
      try {
        this.db.run(sql);
      } catch {
        // Ignore already-exists column errors
      }
    }

    this.db.run(
      `INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
      [2, 'orion_tsd_2026_soc_upgrade', Date.now()]
    );
    this.db.run(
      `INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
      [3, 'advanced_cybersecurity_protection_suite', Date.now()]
    );
    // v5 tables: Distributed Multi-IP Behavioral RL, Checkpoints, Decisions & Benchmarks
    this.db.run(`
      CREATE TABLE IF NOT EXISTS distributed_rl_checkpoints (
        version_id TEXT PRIMARY KEY,
        version_tag TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        is_active INTEGER NOT NULL,
        episodes_trained INTEGER NOT NULL,
        final_accuracy REAL NOT NULL,
        final_fpr REAL NOT NULL,
        legit_preservation REAL NOT NULL,
        checkpoint_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS distributed_decisions (
        id TEXT PRIMARY KEY,
        timestamp INTEGER NOT NULL,
        evaluation_context TEXT NOT NULL,
        scenario_id TEXT,
        global_rps REAL NOT NULL,
        unique_source_ips INTEGER NOT NULL,
        suspicious_source_count INTEGER NOT NULL,
        new_ip_arrival_rate REAL NOT NULL,
        ip_rotation_velocity REAL NOT NULL,
        behavioral_similarity REAL NOT NULL,
        inferred_pattern TEXT NOT NULL,
        severity TEXT NOT NULL,
        selected_action TEXT NOT NULL,
        confidence REAL NOT NULL,
        raw_reward REAL NOT NULL,
        normalized_reward REAL NOT NULL,
        mitigation_effectiveness REAL NOT NULL,
        legit_preserved REAL NOT NULL,
        fpr_window REAL NOT NULL,
        detected_attack INTEGER NOT NULL,
        ground_truth INTEGER,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS distributed_training_episodes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        episode INTEGER NOT NULL,
        timestamp INTEGER NOT NULL,
        total_reward REAL NOT NULL,
        avg_normalized_reward REAL NOT NULL,
        avg_td_loss REAL NOT NULL,
        mean_q_value REAL NOT NULL,
        accuracy REAL NOT NULL,
        fpr REAL NOT NULL,
        legit_preservation REAL NOT NULL,
        mitigation_effectiveness REAL NOT NULL,
        epsilon REAL NOT NULL,
        learning_rate REAL NOT NULL,
        step_count INTEGER NOT NULL,
        actions_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS distributed_benchmarks (
        id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL,
        evaluation_context TEXT NOT NULL,
        results_json TEXT NOT NULL
      );
    `);

    this.db.run(
      `INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
      [4, 'migrate_legacy_model_versions_schema', Date.now()]
    );
    this.db.run(
      `INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
      [5, 'distributed_double_dqn_multi_ip_upgrade', Date.now()]
    );

    // v6: employee accounts, employee activity history and incident handling.
    this.db.run(`
      CREATE TABLE IF NOT EXISTS employees (
        id TEXT PRIMARY KEY,
        employee_id TEXT NOT NULL UNIQUE COLLATE NOCASE,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        display_name TEXT NOT NULL,
        email TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('SECURITY_OPERATOR','ANALYST')),
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        active INTEGER NOT NULL,
        must_change_password INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        last_login_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS employee_activity (
        id TEXT PRIMARY KEY,
        timestamp INTEGER NOT NULL,
        user_id TEXT NOT NULL,
        employee_id TEXT NOT NULL,
        username TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        status TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_employee_activity_user ON employee_activity (user_id, timestamp);

      CREATE TABLE IF NOT EXISTS incidents (
        alert_id TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK (status IN ('NEW','ACKNOWLEDGED','INVESTIGATING','RESOLVED')),
        updated_at INTEGER NOT NULL,
        updated_by_employee_id TEXT NOT NULL,
        updated_by_username TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS incident_updates (
        id TEXT PRIMARY KEY,
        alert_id TEXT NOT NULL,
        timestamp INTEGER NOT NULL,
        employee_id TEXT NOT NULL,
        username TEXT NOT NULL,
        actor_role TEXT NOT NULL,
        action TEXT NOT NULL,
        from_status TEXT NOT NULL,
        to_status TEXT NOT NULL,
        note TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_incident_updates_alert ON incident_updates (alert_id, timestamp);
    `);
    this.db.run(
      `INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
      [6, 'employee_access_and_incident_management', Date.now()]
    );
  }

  public getMigrations(): { version: number; name: string; appliedAt: number }[] {
    if (!this.db) return [];
    const res = this.db.exec('SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC');
    if (res.length === 0) return [];
    return res[0].values.map((row) => ({
      version: Number(row[0]),
      name: String(row[1]),
      appliedAt: Number(row[2]),
    }));
  }

  public upsertDatasetDescriptor(d: DatasetDescriptor): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO datasets_registry
       (id, dataset_source, file_name, file_size_bytes, sha256, sha256_verified, uploaded_at, status, split_role, task_type, columns_json, record_count, attack_categories_json, validation_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        d.id,
        d.datasetSource,
        d.fileName,
        d.fileSizeBytes,
        d.sha256,
        d.sha256Verified ? 1 : 0,
        d.uploadedAt,
        d.status,
        d.splitRole || null,
        d.taskType || null,
        JSON.stringify(d.columns),
        d.recordCount,
        JSON.stringify(d.attackCategories),
        JSON.stringify(d.validation),
      ]
    );
    this.persistDebounced();
  }

  public getDatasetDescriptors(): DatasetDescriptor[] {
    if (!this.db) return [];
    const res = this.db.exec('SELECT * FROM datasets_registry ORDER BY uploaded_at DESC');
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const o: any = {};
      cols.forEach((c, idx) => (o[c] = row[idx]));
      return {
        id: o.id,
        datasetSource: o.dataset_source,
        fileName: o.file_name,
        fileSizeBytes: o.file_size_bytes,
        sha256: o.sha256,
        sha256Verified: o.sha256_verified === 1,
        uploadedAt: o.uploaded_at,
        status: o.status,
        splitRole: o.split_role,
        taskType: o.task_type,
        columns: JSON.parse(o.columns_json || '[]'),
        recordCount: o.record_count,
        attackCategories: JSON.parse(o.attack_categories_json || '[]'),
        validation: JSON.parse(o.validation_json || '{}'),
      };
    });
  }

  public saveModelVersion(
    version: ModelVersionRecord,
    weightsJson: string,
    scalerJson: string
  ): void {
    if (!this.db) return;
    if (version.isActive) {
      this.db.run('UPDATE model_versions SET is_active = 0 WHERE model_type = ?', [version.modelType]);
    }
    this.db.run(
      `INSERT OR REPLACE INTO model_versions
       (version_id, version_tag, model_type, dataset_source, created_at, is_active, rolled_back_from, rollback_reason, training_time_ms, train_samples, val_samples, test_samples, train_metrics_json, val_metrics_json, test_metrics_json, weights_json, scaler_json, feature_count)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        version.versionId,
        version.versionTag,
        version.modelType,
        version.datasetSource,
        version.createdAt,
        version.isActive ? 1 : 0,
        version.rolledBackFrom || null,
        version.rollbackReason || null,
        version.trainingTimeMs,
        version.trainSamples,
        version.valSamples,
        version.testSamples,
        JSON.stringify(version.trainMetrics),
        JSON.stringify(version.valMetrics),
        JSON.stringify(version.testMetrics),
        weightsJson,
        scalerJson,
        version.featureCount,
      ]
    );
    this.persist();
  }

  public activateModelVersion(versionId: string): {
    version: ModelVersionRecord;
    weightsJson: string;
    scalerJson: string;
  } | null {
    if (!this.db) return null;
    const stmt = this.db.prepare('SELECT * FROM model_versions WHERE version_id = ?');
    stmt.bind([versionId]);
    if (!stmt.step()) {
      stmt.free();
      return null;
    }
    const row = stmt.getAsObject() as any;
    stmt.free();

    this.db.run('UPDATE model_versions SET is_active = 0 WHERE model_type = ?', [row.model_type]);
    this.db.run('UPDATE model_versions SET is_active = 1 WHERE version_id = ?', [versionId]);
    this.persist();

    return {
      version: {
        versionId: row.version_id,
        versionTag: row.version_tag,
        modelType: row.model_type,
        datasetSource: row.dataset_source,
        createdAt: row.created_at,
        isActive: true,
        rolledBackFrom: row.rolled_back_from,
        rollbackReason: row.rollback_reason,
        trainingTimeMs: row.training_time_ms,
        trainSamples: row.train_samples,
        valSamples: row.val_samples,
        testSamples: row.test_samples,
        trainMetrics: JSON.parse(row.train_metrics_json || '{}'),
        valMetrics: JSON.parse(row.val_metrics_json || '{}'),
        testMetrics: JSON.parse(row.test_metrics_json || '{}'),
        featureCount: row.feature_count || 21,
      },
      weightsJson: row.weights_json,
      scalerJson: row.scaler_json,
    };
  }

  public getModelVersions(modelType?: string): ModelVersionRecord[] {
    if (!this.db) return [];
    const res = modelType
      ? this.db.exec('SELECT version_id, version_tag, model_type, dataset_source, created_at, is_active, rolled_back_from, rollback_reason, training_time_ms, train_samples, val_samples, test_samples, train_metrics_json, val_metrics_json, test_metrics_json, feature_count FROM model_versions WHERE model_type = ? ORDER BY created_at DESC', [modelType])
      : this.db.exec('SELECT version_id, version_tag, model_type, dataset_source, created_at, is_active, rolled_back_from, rollback_reason, training_time_ms, train_samples, val_samples, test_samples, train_metrics_json, val_metrics_json, test_metrics_json, feature_count FROM model_versions ORDER BY created_at DESC');

    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const o: any = {};
      cols.forEach((c, idx) => (o[c] = row[idx]));
      return {
        versionId: o.version_id,
        versionTag: o.version_tag,
        modelType: o.model_type,
        datasetSource: o.dataset_source,
        createdAt: o.created_at,
        isActive: o.is_active === 1,
        rolledBackFrom: o.rolled_back_from,
        rollbackReason: o.rollback_reason,
        trainingTimeMs: o.training_time_ms,
        trainSamples: o.train_samples,
        valSamples: o.val_samples,
        testSamples: o.test_samples,
        trainMetrics: JSON.parse(o.train_metrics_json || '{}'),
        valMetrics: JSON.parse(o.val_metrics_json || '{}'),
        testMetrics: JSON.parse(o.test_metrics_json || '{}'),
        featureCount: o.feature_count || 21,
      };
    });
  }

  public getActiveModelWithWeights(modelType: string): {
    version: ModelVersionRecord;
    weightsJson: string;
    scalerJson: string;
  } | null {
    if (!this.db) return null;
    const stmt = this.db.prepare(
      'SELECT * FROM model_versions WHERE model_type = ? AND is_active = 1 ORDER BY created_at DESC LIMIT 1'
    );
    stmt.bind([modelType]);
    if (!stmt.step()) {
      stmt.free();
      return null;
    }
    const row = stmt.getAsObject() as any;
    stmt.free();

    return {
      version: {
        versionId: row.version_id,
        versionTag: row.version_tag,
        modelType: row.model_type,
        datasetSource: row.dataset_source,
        createdAt: row.created_at,
        isActive: true,
        rolledBackFrom: row.rolled_back_from,
        rollbackReason: row.rollback_reason,
        trainingTimeMs: row.training_time_ms,
        trainSamples: row.train_samples,
        valSamples: row.val_samples,
        testSamples: row.test_samples,
        trainMetrics: JSON.parse(row.train_metrics_json || '{}'),
        valMetrics: JSON.parse(row.val_metrics_json || '{}'),
        testMetrics: JSON.parse(row.test_metrics_json || '{}'),
        featureCount: row.feature_count || 21,
      },
      weightsJson: row.weights_json,
      scalerJson: row.scaler_json,
    };
  }

  public getCachedGeo(ip: string): GeoIpLookupResult | null {
    if (!this.db) return null;
    const stmt = this.db.prepare('SELECT * FROM ip_geo_cache WHERE ip = ?');
    stmt.bind([ip]);
    if (!stmt.step()) {
      stmt.free();
      return null;
    }
    const o = stmt.getAsObject() as any;
    stmt.free();
    return {
      ip: o.ip,
      eligible: o.eligible === 1,
      isPrivateOrReserved: o.is_private === 1,
      status: o.status,
      country: o.country,
      countryCode: o.country_code,
      city: o.city,
      latitude: o.latitude,
      longitude: o.longitude,
      isp: o.isp,
      asn: o.asn,
      cachedAt: o.cached_at,
      disclaimer: 'IP geolocation is approximate and does not identify an exact physical attacker location.',
    };
  }

  public saveCachedGeo(geo: GeoIpLookupResult): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO ip_geo_cache
       (ip, eligible, is_private, status, country, country_code, city, latitude, longitude, isp, asn, cached_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        geo.ip,
        geo.eligible ? 1 : 0,
        geo.isPrivateOrReserved ? 1 : 0,
        geo.status,
        geo.country,
        geo.countryCode,
        geo.city,
        geo.latitude,
        geo.longitude,
        geo.isp,
        geo.asn,
        geo.cachedAt,
      ]
    );
    this.persistDebounced();
  }

  public setIpListEntry(
    ip: string,
    listType: 'WHITELIST' | 'BLACKLIST' | 'TRUSTED',
    reason: string,
    addedBy = 'admin'
  ): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO ip_lists (ip, list_type, reason, added_by, added_at) VALUES (?, ?, ?, ?, ?)`,
      [ip, listType, reason, addedBy, Date.now()]
    );
    this.persistDebounced();
  }

  public removeIpListEntry(ip: string): void {
    if (!this.db) return;
    this.db.run('DELETE FROM ip_lists WHERE ip = ?', [ip]);
    this.persistDebounced();
  }

  public getIpLists(): { ip: string; listType: 'WHITELIST' | 'BLACKLIST' | 'TRUSTED'; reason: string; addedBy: string; addedAt: number }[] {
    if (!this.db) return [];
    const res = this.db.exec('SELECT ip, list_type, reason, added_by, added_at FROM ip_lists ORDER BY added_at DESC');
    if (res.length === 0) return [];
    return res[0].values.map((r) => ({
      ip: String(r[0]),
      listType: String(r[1]) as 'WHITELIST' | 'BLACKLIST' | 'TRUSTED',
      reason: String(r[2] || ''),
      addedBy: String(r[3] || 'admin'),
      addedAt: Number(r[4] || Date.now()),
    }));
  }

  public insertTrafficRecords(records: NetworkFlowRecord[]): void {
    if (!this.db || records.length === 0) return;

    this.db.run('BEGIN TRANSACTION;');
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO traffic_records
      (id, timestamp, flow_duration, total_packets, total_bytes, pps, bps, avg_packet_size, protocol, tcp_flags, fwd_packets, bwd_packets, actual_label, attack_type, stage, dataset_source, severity_level)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (const r of records) {
      const totPkts = (r.totalFwdPackets || 0) + (r.totalBwdPackets || 0);
      const totBytes = (r.totalFwdBytes || 0) + (r.totalBwdBytes || 0);
      stmt.run([
        r.id,
        r.timestamp,
        r.flowDuration,
        totPkts,
        totBytes,
        r.packetsPerSec,
        r.bytesPerSec,
        r.avgPacketSize,
        r.protocol,
        JSON.stringify(r.tcpFlags),
        r.totalFwdPackets,
        r.totalBwdPackets,
        r.actualLabel,
        r.attackType || 'UNKNOWN',
        r.stage || 1,
        r.datasetSource || 'TSD-DDoS-2026',
        r.severityLevel || 'Normal',
      ]);
    }

    stmt.free();
    this.db.run('COMMIT;');
    this.persist();
  }

  public insertPrediction(p: PredictionResult): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO predictions
       (timestamp, traffic_id, model_type, model_version, prediction, actual_label, confidence, reward, is_correct, stage, src_ip, dst_ip, src_port, dst_port, packet_count, byte_count, flow_duration, packet_rate, protocol_name, attack_type, severity_level, recommended_response, operating_mode, dataset_source, unmasked_real_ip, is_masked, masking_type, mitigation_status, geo_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        p.timestamp,
        p.trafficId,
        p.modelType,
        p.modelVersion || null,
        p.prediction,
        p.actualLabel,
        p.confidence,
        p.reward,
        p.isCorrect ? 1 : 0,
        p.stage || 1,
        p.srcIp || null,
        p.dstIp || null,
        p.srcPort || null,
        p.dstPort || null,
        p.packetCount || 0,
        p.byteCount || 0,
        p.flowDuration || 0,
        p.packetRate || 0,
        p.protocolName || 'TCP',
        p.attackType || 'UNKNOWN',
        p.severityLevel || 'Normal',
        p.recommendedResponse || 'MONITOR',
        p.operatingMode || 'MONITOR',
        p.datasetSource || 'LIVE_MONITOR',
        p.unmaskedRealIp || null,
        p.isMaskedOrSpoofed ? 1 : 0,
        p.maskingType || null,
        p.mitigationStatus || null,
        p.geo ? JSON.stringify(p.geo) : null,
      ]
    );
    this.persistDebounced();
  }

  public insertTrainingEpisode(ep: TrainingEpisodeMetric, modelType = 'DQN_ADAPTIVE'): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO training_episodes
       (timestamp, model_type, episode, total_reward, loss, accuracy, precision_val, recall_val, f1_val, epsilon, step_count)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        ep.timestamp,
        modelType,
        ep.episode,
        ep.totalReward,
        ep.avgLoss,
        ep.accuracy,
        ep.precision ?? ep.accuracy,
        ep.recall ?? ep.accuracy,
        ep.accuracy,
        ep.epsilon,
        ep.stepCount,
      ]
    );
    this.persistDebounced();
  }

  public insertModelMetrics(modelType: string, stage: number, metrics: PerformanceMetrics): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO model_metrics
       (timestamp, model_type, stage, accuracy, precision_val, recall_val, f1_val, fpr, fnr, avg_reward, total_samples)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        Date.now(),
        modelType,
        stage,
        metrics.accuracy,
        metrics.precision,
        metrics.recall,
        metrics.f1Score,
        metrics.fpr,
        metrics.fnr,
        metrics.avgReward,
        metrics.totalCount,
      ]
    );
    this.persistDebounced();
  }

  public getRecentPredictions(limit = 100): PredictionResult[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(2000, Math.floor(limit)));
    const res = this.db.exec(`SELECT * FROM predictions ORDER BY id DESC LIMIT ?`, [safeLimit]);
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const obj: any = {};
      cols.forEach((c, idx) => (obj[c] = row[idx]));
      return {
        timestamp: obj.timestamp,
        trafficId: obj.traffic_id,
        modelType: obj.model_type,
        modelVersion: obj.model_version,
        prediction: obj.prediction,
        actualLabel: obj.actual_label,
        confidence: obj.confidence,
        reward: obj.reward,
        isCorrect: obj.is_correct === 1,
        stage: obj.stage,
        srcIp: obj.src_ip,
        dstIp: obj.dst_ip,
        srcPort: obj.src_port,
        dstPort: obj.dst_port,
        packetCount: obj.packet_count,
        byteCount: obj.byte_count,
        flowDuration: obj.flow_duration,
        packetRate: obj.packet_rate,
        protocolName: obj.protocol_name,
        attackType: obj.attack_type,
        severityLevel: obj.severity_level,
        recommendedResponse: obj.recommended_response,
        operatingMode: obj.operating_mode,
        datasetSource: obj.dataset_source,
        unmaskedRealIp: obj.unmasked_real_ip,
        isMaskedOrSpoofed: obj.is_masked === 1,
        maskingType: obj.masking_type,
        mitigationStatus: obj.mitigation_status,
        geo: obj.geo_json ? JSON.parse(obj.geo_json) : undefined,
      };
    });
  }

  public getTrainingEpisodes(limit = 200): TrainingEpisodeMetric[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(1000, Math.floor(limit)));
    const res = this.db.exec(
      `SELECT episode, total_reward, loss, accuracy, precision_val, recall_val, epsilon, step_count, timestamp, model_type
       FROM training_episodes ORDER BY id ASC LIMIT ?`,
      [safeLimit]
    );
    if (res.length === 0) return [];
    return res[0].values.map((row) => ({
      episode: Number(row[0]),
      totalReward: Number(row[1]),
      avgLoss: Number(row[2]),
      accuracy: Number(row[3]),
      precision: Number(row[4]),
      recall: Number(row[5]),
      epsilon: Number(row[6]),
      stepCount: Number(row[7]),
      timestamp: Number(row[8]),
      modelType: String(row[9] || 'DQN_ADAPTIVE'),
    }));
  }

  public getAggregatedStats(operatingMode?: string) {
    if (!this.db) {
      return {
        totalTraffic: 0,
        totalNormal: 0,
        totalDDoS: 0,
        cumulativeReward: 0,
        accuracy: 0,
        precision: 0,
        recall: 0,
        f1Score: 0,
        fpr: 0,
        fnr: 0,
      };
    }

    const query = operatingMode
      ? `SELECT COUNT(*), SUM(CASE WHEN prediction=0 THEN 1 ELSE 0 END), SUM(CASE WHEN prediction=1 THEN 1 ELSE 0 END), SUM(reward), SUM(CASE WHEN prediction=1 AND actual_label=1 THEN 1 ELSE 0 END), SUM(CASE WHEN prediction=0 AND actual_label=0 THEN 1 ELSE 0 END), SUM(CASE WHEN prediction=1 AND actual_label=0 THEN 1 ELSE 0 END), SUM(CASE WHEN prediction=0 AND actual_label=1 THEN 1 ELSE 0 END) FROM predictions WHERE operating_mode = ?`
      : `SELECT COUNT(*), SUM(CASE WHEN prediction=0 THEN 1 ELSE 0 END), SUM(CASE WHEN prediction=1 THEN 1 ELSE 0 END), SUM(reward), SUM(CASE WHEN prediction=1 AND actual_label=1 THEN 1 ELSE 0 END), SUM(CASE WHEN prediction=0 AND actual_label=0 THEN 1 ELSE 0 END), SUM(CASE WHEN prediction=1 AND actual_label=0 THEN 1 ELSE 0 END), SUM(CASE WHEN prediction=0 AND actual_label=1 THEN 1 ELSE 0 END) FROM predictions`;

    const res = operatingMode ? this.db.exec(query, [operatingMode]) : this.db.exec(query);
    if (res.length === 0 || res[0].values.length === 0) {
      return {
        totalTraffic: 0,
        totalNormal: 0,
        totalDDoS: 0,
        cumulativeReward: 0,
        accuracy: 0,
        precision: 0,
        recall: 0,
        f1Score: 0,
        fpr: 0,
        fnr: 0,
      };
    }

    const row = res[0].values[0];
    const total = Number(row[0] || 0);
    const normalCnt = Number(row[1] || 0);
    const ddosCnt = Number(row[2] || 0);
    const cumReward = Number(row[3] || 0);
    const tp = Number(row[4] || 0);
    const tn = Number(row[5] || 0);
    const fp = Number(row[6] || 0);
    const fn = Number(row[7] || 0);

    const accuracy = total > 0 ? (tp + tn) / total : 0;
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
    const fnr = tp + fn > 0 ? fn / (tp + fn) : 0;

    return {
      totalTraffic: total,
      totalNormal: normalCnt,
      totalDDoS: ddosCnt,
      cumulativeReward: cumReward,
      accuracy,
      precision,
      recall,
      f1Score,
      fpr,
      fnr,
    };
  }

  public insertOrUpdateBlacklist(b: BlacklistedIpRecord): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO blacklisted_ips
       (ip, unmasked_real_ip, masking_type, reason, threat_score, packets_dropped, bytes_dropped, added_at, expires_at, status, firewall_rule, last_seen_attack)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        b.ip,
        b.unmaskedRealIp,
        b.maskingType,
        b.reason,
        b.threatScore,
        b.packetsDropped,
        b.bytesDropped,
        b.addedAt,
        b.expiresAt || null,
        b.status,
        b.firewallRule,
        b.lastSeenAttack,
      ]
    );
    this.persistDebounced();
  }

  public removeBlacklist(ip: string): void {
    if (!this.db) return;
    this.db.run('DELETE FROM blacklisted_ips WHERE ip = ? OR unmasked_real_ip = ?', [ip, ip]);
    this.persistDebounced();
  }

  public getBlacklistedIps(): BlacklistedIpRecord[] {
    if (!this.db) return [];
    const res = this.db.exec('SELECT * FROM blacklisted_ips ORDER BY added_at DESC');
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const obj: any = {};
      cols.forEach((c, idx) => (obj[c] = row[idx]));
      return {
        ip: obj.ip,
        unmaskedRealIp: obj.unmasked_real_ip,
        maskingType: obj.masking_type,
        reason: obj.reason,
        threatScore: obj.threat_score,
        packetsDropped: obj.packets_dropped,
        bytesDropped: obj.bytes_dropped,
        addedAt: obj.added_at,
        expiresAt: obj.expires_at,
        status: obj.status,
        firewallRule: obj.firewall_rule,
        lastSeenAttack: obj.last_seen_attack,
      };
    });
  }

  public incrementDroppedStats(ip: string, packets: number, bytes: number): void {
    if (!this.db) return;
    this.db.run(
      `UPDATE blacklisted_ips
       SET packets_dropped = packets_dropped + ?, bytes_dropped = bytes_dropped + ?
       WHERE ip = ? OR unmasked_real_ip = ?`,
      [packets, bytes, ip, ip]
    );
    this.persistDebounced();
  }

  public clearDetections(): void {
    if (!this.db) return;
    this.db.run('DELETE FROM predictions;');
    this.db.run('DELETE FROM rewards;');
    this.persist();
  }

  public clearAll(): void {
    if (!this.db) return;
    this.db.run('DELETE FROM predictions;');
    this.db.run('DELETE FROM rewards;');
    this.db.run('DELETE FROM training_episodes;');
    this.db.run('DELETE FROM model_metrics;');
    this.persist();
  }

  public insertFirewallRule(rule: FirewallRule): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO firewall_rules
       (rule_id, ip, firewall_type, action, execution_mode, status, created_at, expires_at, duration_minutes, reason, evidence_json, confidence, command, packets_dropped, bytes_dropped, rate_limit_limit, verified_on_os, os_error)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        rule.ruleId,
        rule.ip,
        rule.firewallType,
        rule.action,
        rule.executionMode || 'MONITOR',
        rule.status,
        rule.createdAt,
        rule.expiresAt || null,
        rule.durationMinutes || 0,
        rule.reason,
        JSON.stringify(rule.evidence || []),
        rule.confidence,
        rule.command,
        rule.packetsDropped || 0,
        rule.bytesDropped || 0,
        rule.rateLimitLimit || null,
        rule.verifiedOnOs ? 1 : 0,
        rule.osError || null,
      ]
    );
    this.persistDebounced();
  }

  public getFirewallRules(): FirewallRule[] {
    if (!this.db) return [];
    const res = this.db.exec('SELECT * FROM firewall_rules ORDER BY created_at DESC');
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const obj: any = {};
      cols.forEach((c, idx) => (obj[c] = row[idx]));
      return {
        ruleId: obj.rule_id,
        ip: obj.ip,
        firewallType: obj.firewall_type,
        action: obj.action,
        executionMode: obj.execution_mode || 'SIMULATION',
        status: obj.status,
        createdAt: obj.created_at,
        expiresAt: obj.expires_at,
        durationMinutes: obj.duration_minutes,
        reason: obj.reason,
        evidence: JSON.parse(obj.evidence_json || '[]'),
        confidence: obj.confidence,
        command: obj.command,
        packetsDropped: obj.packets_dropped,
        bytesDropped: obj.bytes_dropped,
        rateLimitLimit: obj.rate_limit_limit,
        verifiedOnOs: obj.verified_on_os === 1,
        osError: obj.os_error,
      };
    });
  }

  public updateFirewallRuleStatus(
    ruleId: string,
    status: FirewallRule['status'],
    osError?: string
  ): void {
    if (!this.db) return;
    this.db.run('UPDATE firewall_rules SET status = ?, os_error = COALESCE(?, os_error) WHERE rule_id = ?', [
      status,
      osError || null,
      ruleId,
    ]);
    this.persistDebounced();
  }

  public insertFirewallLog(log: FirewallLogEntry): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO firewall_logs
       (id, timestamp, src_ip, dst_ip, protocol, port, attack_type, confidence, firewall_type, action, rule_id, packets_dropped, bytes_dropped, duration, status, error_message)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        log.id,
        log.timestamp,
        log.srcIp,
        log.dstIp,
        log.protocol,
        log.port,
        log.attackType,
        log.confidence,
        log.firewallType,
        log.action,
        log.ruleId,
        log.packetsDropped,
        log.bytesDropped,
        log.duration,
        log.status,
        log.errorMessage || null,
      ]
    );
    this.persistDebounced();
  }

  public getFirewallLogs(limit = 200): FirewallLogEntry[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(2000, Math.floor(limit)));
    const res = this.db.exec('SELECT * FROM firewall_logs ORDER BY timestamp DESC LIMIT ?', [safeLimit]);
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const obj: any = {};
      cols.forEach((c, idx) => (obj[c] = row[idx]));
      return {
        id: obj.id,
        timestamp: obj.timestamp,
        srcIp: obj.src_ip,
        dstIp: obj.dst_ip,
        protocol: obj.protocol,
        port: obj.port,
        attackType: obj.attack_type,
        confidence: obj.confidence,
        firewallType: obj.firewall_type,
        action: obj.action,
        ruleId: obj.rule_id,
        packetsDropped: obj.packets_dropped,
        bytesDropped: obj.bytes_dropped,
        duration: obj.duration,
        status: obj.status,
        errorMessage: obj.error_message,
      };
    });
  }

  public insertAlert(alert: SystemAlert): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO system_alerts
       (id, timestamp, severity, title, message, src_ip, attack_type, recommended_action, acknowledged)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        alert.id,
        alert.timestamp,
        alert.severity,
        alert.title,
        alert.message,
        alert.srcIp || null,
        alert.attackType || null,
        alert.recommendedAction || null,
        alert.acknowledged ? 1 : 0,
      ]
    );
    this.persistDebounced();
  }

  public getAlerts(limit = 150): SystemAlert[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(1000, Math.floor(limit)));
    const res = this.db.exec('SELECT * FROM system_alerts ORDER BY timestamp DESC LIMIT ?', [safeLimit]);
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const obj: any = {};
      cols.forEach((c, idx) => (obj[c] = row[idx]));
      return {
        id: obj.id,
        timestamp: obj.timestamp,
        severity: obj.severity,
        title: obj.title,
        message: obj.message,
        srcIp: obj.src_ip,
        attackType: obj.attack_type,
        recommendedAction: obj.recommended_action,
        acknowledged: obj.acknowledged === 1,
      };
    });
  }

  public acknowledgeAlert(id: string): void {
    if (!this.db) return;
    this.db.run('UPDATE system_alerts SET acknowledged = 1 WHERE id = ?', [id]);
    this.persistDebounced();
  }

  // -------------------------------------------------------------
  // Prompt 2 DAOs: IP Mask Logs, Phishing, IDS, IOCs, Investigations
  // -------------------------------------------------------------
  public insertIpMaskAccessLog(log: IpMaskAccessLog): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO ip_mask_access_logs (id, timestamp, admin_username, requester_ip, pseudonymous_id, masked_display, revealed_ip, reason, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        log.id,
        log.timestamp,
        log.adminUsername,
        log.requesterIp,
        log.pseudonymousId,
        log.maskedDisplay,
        log.revealedIp,
        log.reason,
        log.status,
      ]
    );
    this.persistDebounced();
  }

  public getIpMaskAccessLogs(limit = 100): IpMaskAccessLog[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const res = this.db.exec('SELECT * FROM ip_mask_access_logs ORDER BY timestamp DESC LIMIT ?', [safeLimit]);
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const o: any = {};
      cols.forEach((c, idx) => (o[c] = row[idx]));
      return {
        id: o.id,
        timestamp: o.timestamp,
        adminUsername: o.admin_username,
        requesterIp: o.requester_ip,
        pseudonymousId: o.pseudonymous_id,
        maskedDisplay: o.masked_display,
        revealedIp: o.revealed_ip,
        reason: o.reason,
        status: o.status,
      };
    });
  }

  public insertPhishingAnalysis(rec: PhishingAnalysisRecord): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO phishing_analyses
       (id, timestamp, submitted_input, normalized_domain, risk_score, verdict, evidence_json, matched_brand, has_punycode_homoglyph, is_ip_literal, external_intel_notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        rec.id,
        rec.timestamp,
        rec.submittedInput,
        rec.normalizedDomain,
        rec.riskScore,
        rec.verdict,
        JSON.stringify(rec.evidence),
        rec.matchedBrand || null,
        rec.hasPunycodeOrHomoglyph ? 1 : 0,
        rec.isIpLiteral ? 1 : 0,
        rec.externalIntelNotes,
      ]
    );
    this.persistDebounced();
  }

  public getPhishingAnalyses(limit = 100): PhishingAnalysisRecord[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const res = this.db.exec('SELECT * FROM phishing_analyses ORDER BY timestamp DESC LIMIT ?', [safeLimit]);
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const o: any = {};
      cols.forEach((c, idx) => (o[c] = row[idx]));
      return {
        id: o.id,
        timestamp: o.timestamp,
        submittedInput: o.submitted_input,
        normalizedDomain: o.normalized_domain,
        riskScore: o.risk_score,
        verdict: o.verdict,
        evidence: JSON.parse(o.evidence_json || '[]'),
        matchedBrand: o.matched_brand,
        hasPunycodeOrHomoglyph: o.has_punycode_homoglyph === 1,
        isIpLiteral: o.is_ip_literal === 1,
        externalIntelNotes: o.external_intel_notes,
        autoVisited: false,
      };
    });
  }

  public insertIdsEvent(ev: IdsEvent): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO ids_events
       (id, timestamp, category, src_ip, dst_ip, severity, confidence, title, evidence_json, recommended_action, prevention_applied, investigation_status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        ev.id,
        ev.timestamp,
        ev.category,
        ev.srcIp,
        ev.dstIp || null,
        ev.severity,
        ev.confidence,
        ev.title,
        JSON.stringify(ev.evidence),
        ev.recommendedAction,
        ev.preventionApplied ? 1 : 0,
        ev.investigationStatus,
      ]
    );
    this.persistDebounced();
  }

  public getIdsEvents(limit = 200, category?: string): IdsEvent[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(1000, Math.floor(limit)));
    const res =
      category && category !== 'ALL'
        ? this.db.exec('SELECT * FROM ids_events WHERE category = ? ORDER BY timestamp DESC LIMIT ?', [category, safeLimit])
        : this.db.exec('SELECT * FROM ids_events ORDER BY timestamp DESC LIMIT ?', [safeLimit]);
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const o: any = {};
      cols.forEach((c, idx) => (o[c] = row[idx]));
      return {
        id: o.id,
        timestamp: o.timestamp,
        category: o.category,
        srcIp: o.src_ip,
        dstIp: o.dst_ip,
        severity: o.severity,
        confidence: o.confidence,
        title: o.title,
        evidence: JSON.parse(o.evidence_json || '[]'),
        recommendedAction: o.recommended_action,
        preventionApplied: o.prevention_applied === 1,
        investigationStatus: o.investigation_status || 'OPEN',
      };
    });
  }

  public updateIdsInvestigationStatus(eventId: string, status: IdsEvent['investigationStatus']): void {
    if (!this.db) return;
    this.db.run('UPDATE ids_events SET investigation_status = ? WHERE id = ?', [status, eventId]);
    this.persistDebounced();
  }

  public upsertIocRecord(ioc: IocRecord): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO ioc_records
       (id, indicator, indicator_type, category, severity, confidence, source, description, active, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        ioc.id,
        ioc.indicator.toLowerCase(),
        ioc.indicatorType,
        ioc.category,
        ioc.severity,
        ioc.confidence,
        ioc.source,
        ioc.description,
        ioc.active ? 1 : 0,
        ioc.createdAt,
      ]
    );
    this.persistDebounced();
  }

  public getIocRecords(): IocRecord[] {
    if (!this.db) return [];
    const res = this.db.exec('SELECT * FROM ioc_records ORDER BY created_at DESC');
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const o: any = {};
      cols.forEach((c, idx) => (o[c] = row[idx]));
      return {
        id: o.id,
        indicator: o.indicator,
        indicatorType: o.indicator_type,
        category: o.category,
        severity: o.severity,
        confidence: o.confidence,
        source: o.source,
        description: o.description,
        active: o.active === 1,
        createdAt: o.created_at,
      };
    });
  }

  public insertInvestigationRecord(rec: InvestigationRecord): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO investigation_history
       (id, timestamp, event_id, event_category, analyst_username, status, notes, action_taken)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [rec.id, rec.timestamp, rec.eventId, rec.eventCategory, rec.analystUsername, rec.status, rec.notes, rec.actionTaken || null]
    );
    this.persistDebounced();
  }

  public getInvestigationHistory(limit = 150): InvestigationRecord[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const res = this.db.exec('SELECT * FROM investigation_history ORDER BY timestamp DESC LIMIT ?', [safeLimit]);
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const o: any = {};
      cols.forEach((c, idx) => (o[c] = row[idx]));
      return {
        id: o.id,
        timestamp: o.timestamp,
        eventId: o.event_id,
        eventCategory: o.event_category,
        analystUsername: o.analyst_username,
        status: o.status,
        notes: o.notes,
        actionTaken: o.action_taken,
      };
    });
  }

  // -------------------------------------------------------------
  // Employee Accounts & Activity (schema v6)
  // -------------------------------------------------------------
  private selectRows(sql: string, params: (string | number | null)[] = []): any[] {
    if (!this.db) return [];
    const res = this.db.exec(sql, params);
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => Object.fromEntries(cols.map((c, i) => [c, row[i]])));
  }

  private requireDb(): NonNullable<typeof this.db> {
    if (!this.db) throw new Error('Database is not initialized.');
    return this.db;
  }

  private toEmployee(o: any): StoredEmployee {
    return {
      id: o.id,
      employeeId: o.employee_id,
      username: o.username,
      displayName: o.display_name,
      email: o.email,
      role: o.role,
      passwordHash: o.password_hash,
      salt: o.salt,
      active: o.active === 1,
      mustChangePassword: o.must_change_password === 1,
      createdAt: o.created_at,
      createdBy: o.created_by,
      updatedAt: o.updated_at,
      lastLoginAt: o.last_login_at,
    };
  }

  /** Insert or update an account. Written to disk immediately: credentials must survive a crash. */
  public saveEmployee(e: StoredEmployee): void {
    this.requireDb().run(
      `INSERT INTO employees
       (id, employee_id, username, display_name, email, role, password_hash, salt, active, must_change_password, created_at, created_by, updated_at, last_login_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         display_name = excluded.display_name, email = excluded.email, role = excluded.role,
         password_hash = excluded.password_hash, salt = excluded.salt, active = excluded.active,
         must_change_password = excluded.must_change_password, updated_at = excluded.updated_at,
         last_login_at = excluded.last_login_at`,
      [
        e.id, e.employeeId, e.username, e.displayName, e.email, e.role, e.passwordHash, e.salt,
        e.active ? 1 : 0, e.mustChangePassword ? 1 : 0, e.createdAt, e.createdBy, e.updatedAt, e.lastLoginAt,
      ]
    );
    this.persist();
  }

  public getEmployeeById(id: string): StoredEmployee | null {
    const row = this.selectRows('SELECT * FROM employees WHERE id = ?', [id])[0];
    return row ? this.toEmployee(row) : null;
  }

  public findEmployee(field: 'username' | 'employee_id', value: string): StoredEmployee | null {
    const column = field === 'username' ? 'username' : 'employee_id';
    const row = this.selectRows(`SELECT * FROM employees WHERE ${column} = ? COLLATE NOCASE`, [value])[0];
    return row ? this.toEmployee(row) : null;
  }

  public listEmployees(): StoredEmployee[] {
    return this.selectRows('SELECT * FROM employees ORDER BY created_at DESC').map((r) => this.toEmployee(r));
  }

  public insertEmployeeActivity(a: EmployeeActivity): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO employee_activity (id, timestamp, user_id, employee_id, username, action, details, ip_address, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [a.id, a.timestamp, a.userId, a.employeeId, a.username, a.action, a.details, a.ipAddress, a.status]
    );
    this.persistDebounced();
  }

  public getEmployeeActivity(userId?: string, limit = 200): EmployeeActivity[] {
    const safeLimit = Math.max(1, Math.min(1000, Math.floor(limit) || 200));
    const rows = userId
      ? this.selectRows('SELECT * FROM employee_activity WHERE user_id = ? ORDER BY timestamp DESC, rowid DESC LIMIT ?', [userId, safeLimit])
      : this.selectRows('SELECT * FROM employee_activity ORDER BY timestamp DESC, rowid DESC LIMIT ?', [safeLimit]);
    return rows.map((o) => ({
      id: o.id,
      timestamp: o.timestamp,
      userId: o.user_id,
      employeeId: o.employee_id,
      username: o.username,
      action: o.action,
      details: o.details,
      ipAddress: o.ip_address,
      status: o.status,
    }));
  }

  // -------------------------------------------------------------
  // Incident Management (one incident per security alert)
  // -------------------------------------------------------------
  private static readonly INCIDENT_SELECT = `
    SELECT a.*, i.status AS incident_status, i.updated_at AS incident_updated_at,
           i.updated_by_employee_id, i.updated_by_username,
           (SELECT COUNT(*) FROM incident_updates u WHERE u.alert_id = a.id) AS update_count,
           COALESCE(i.status, CASE WHEN a.acknowledged = 1 THEN 'ACKNOWLEDGED' ELSE 'NEW' END) AS effective_status
    FROM system_alerts a LEFT JOIN incidents i ON i.alert_id = a.id`;

  private toIncident(o: any): Incident {
    return {
      id: o.id,
      timestamp: o.timestamp,
      severity: o.severity,
      title: o.title,
      message: o.message,
      srcIp: o.src_ip ?? undefined,
      attackType: o.attack_type ?? undefined,
      recommendedAction: o.recommended_action ?? undefined,
      acknowledged: o.acknowledged === 1,
      status: o.effective_status,
      updatedAt: o.incident_updated_at ?? null,
      updatedByEmployeeId: o.updated_by_employee_id ?? null,
      updatedByUsername: o.updated_by_username ?? null,
      updateCount: o.update_count || 0,
    };
  }

  public getIncidents(status?: IncidentStatus, limit = 150): Incident[] {
    const safeLimit = Math.max(1, Math.min(1000, Math.floor(limit) || 150));
    const base = SQLiteService.INCIDENT_SELECT;
    const rows = status
      ? this.selectRows(`SELECT * FROM (${base}) WHERE effective_status = ? ORDER BY timestamp DESC LIMIT ?`, [status, safeLimit])
      : this.selectRows(`${base} ORDER BY a.timestamp DESC LIMIT ?`, [safeLimit]);
    return rows.map((r) => this.toIncident(r));
  }

  public getIncident(alertId: string): Incident | null {
    const row = this.selectRows(`${SQLiteService.INCIDENT_SELECT} WHERE a.id = ?`, [alertId])[0];
    return row ? this.toIncident(row) : null;
  }

  /** Records one incident action. Touches only the incident tables and the alert's acknowledged flag. */
  public saveIncidentUpdate(u: IncidentUpdate): void {
    const db = this.requireDb();
    db.run(
      `INSERT INTO incident_updates (id, alert_id, timestamp, employee_id, username, actor_role, action, from_status, to_status, note)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [u.id, u.alertId, u.timestamp, u.employeeId, u.username, u.actorRole, u.action, u.fromStatus, u.toStatus, u.note]
    );
    db.run(
      `INSERT OR REPLACE INTO incidents (alert_id, status, updated_at, updated_by_employee_id, updated_by_username)
       VALUES (?, ?, ?, ?, ?)`,
      [u.alertId, u.toStatus, u.timestamp, u.employeeId, u.username]
    );
    db.run('UPDATE system_alerts SET acknowledged = ? WHERE id = ?', [u.toStatus === 'NEW' ? 0 : 1, u.alertId]);
    this.persist();
  }

  public getIncidentUpdates(alertId?: string, limit = 300): IncidentUpdate[] {
    const safeLimit = Math.max(1, Math.min(1000, Math.floor(limit) || 300));
    const rows = alertId
      ? this.selectRows('SELECT * FROM incident_updates WHERE alert_id = ? ORDER BY timestamp DESC, rowid DESC LIMIT ?', [alertId, safeLimit])
      : this.selectRows('SELECT * FROM incident_updates ORDER BY timestamp DESC, rowid DESC LIMIT ?', [safeLimit]);
    return rows.map((o) => ({
      id: o.id,
      alertId: o.alert_id,
      timestamp: o.timestamp,
      employeeId: o.employee_id,
      username: o.username,
      actorRole: o.actor_role,
      action: o.action,
      fromStatus: o.from_status,
      toStatus: o.to_status,
      note: o.note,
    }));
  }

  // -------------------------------------------------------------
  // Distributed Double-DQN Checkpoints, Episodes, Decisions & Benchmarks
  // -------------------------------------------------------------
  public saveDistributedCheckpoint(params: {
    versionId: string;
    versionTag: string;
    episodesTrained: number;
    finalAccuracy: number;
    finalFpr: number;
    legitPreservation: number;
    checkpointJson: string;
  }): void {
    if (!this.db) return;
    this.db.run('UPDATE distributed_rl_checkpoints SET is_active = 0 WHERE is_active = 1');
    this.db.run(
      `INSERT OR REPLACE INTO distributed_rl_checkpoints
       (version_id, version_tag, created_at, is_active, episodes_trained, final_accuracy, final_fpr, legit_preservation, checkpoint_json)
       VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)`,
      [
        params.versionId,
        params.versionTag,
        Date.now(),
        params.episodesTrained,
        params.finalAccuracy,
        params.finalFpr,
        params.legitPreservation,
        params.checkpointJson,
      ]
    );
    this.persist();
  }

  public getActiveDistributedCheckpoint(): {
    versionId: string;
    versionTag: string;
    createdAt: number;
    episodesTrained: number;
    finalAccuracy: number;
    finalFpr: number;
    legitPreservation: number;
    checkpointJson: string;
  } | null {
    if (!this.db) return null;
    const res = this.db.exec(
      'SELECT * FROM distributed_rl_checkpoints WHERE is_active = 1 ORDER BY created_at DESC LIMIT 1'
    );
    if (res.length === 0 || res[0].values.length === 0) return null;
    const cols = res[0].columns;
    const row = res[0].values[0];
    const o: any = {};
    cols.forEach((c, idx) => (o[c] = row[idx]));
    return {
      versionId: o.version_id,
      versionTag: o.version_tag,
      createdAt: o.created_at,
      episodesTrained: o.episodes_trained,
      finalAccuracy: o.final_accuracy,
      finalFpr: o.final_fpr,
      legitPreservation: o.legit_preservation,
      checkpointJson: o.checkpoint_json,
    };
  }

  public getDistributedCheckpoints(limit = 20): {
    versionId: string;
    versionTag: string;
    createdAt: number;
    isActive: boolean;
    episodesTrained: number;
    finalAccuracy: number;
    finalFpr: number;
    legitPreservation: number;
  }[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const res = this.db.exec(
      'SELECT version_id, version_tag, created_at, is_active, episodes_trained, final_accuracy, final_fpr, legit_preservation FROM distributed_rl_checkpoints ORDER BY created_at DESC LIMIT ?',
      [safeLimit]
    );
    if (res.length === 0) return [];
    return res[0].values.map((r) => ({
      versionId: String(r[0]),
      versionTag: String(r[1]),
      createdAt: Number(r[2]),
      isActive: Number(r[3]) === 1,
      episodesTrained: Number(r[4]),
      finalAccuracy: Number(r[5]),
      finalFpr: Number(r[6]),
      legitPreservation: Number(r[7]),
    }));
  }

  public insertDistributedTrainingEpisode(ep: DistributedTrainingEpisode): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO distributed_training_episodes
       (episode, timestamp, total_reward, avg_normalized_reward, avg_td_loss, mean_q_value, accuracy, fpr, legit_preservation, mitigation_effectiveness, epsilon, learning_rate, step_count, actions_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        ep.episode,
        ep.timestamp,
        ep.totalReward,
        ep.avgNormalizedReward,
        ep.avgTdLoss,
        ep.meanQValue,
        ep.accuracy,
        ep.falsePositiveRate,
        ep.legitimatePreservationRate,
        ep.mitigationEffectiveness,
        ep.epsilon,
        ep.learningRate,
        ep.stepCount,
        JSON.stringify(ep.actionsHistogram),
      ]
    );
    this.persistDebounced();
  }

  public getDistributedTrainingEpisodes(limit = 200): DistributedTrainingEpisode[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const res = this.db.exec(
      'SELECT * FROM (SELECT * FROM distributed_training_episodes ORDER BY id DESC LIMIT ?) sub ORDER BY id ASC',
      [safeLimit]
    );
    if (res.length === 0) return [];
    const cols = res[0].columns;
    return res[0].values.map((row) => {
      const o: any = {};
      cols.forEach((c, idx) => (o[c] = row[idx]));
      return {
        episode: Number(o.episode),
        timestamp: Number(o.timestamp),
        totalReward: Number(o.total_reward),
        avgNormalizedReward: Number(o.avg_normalized_reward),
        avgTdLoss: Number(o.avg_td_loss),
        meanQValue: Number(o.mean_q_value),
        accuracy: Number(o.accuracy),
        falsePositiveRate: Number(o.fpr),
        legitimatePreservationRate: Number(o.legit_preservation),
        mitigationEffectiveness: Number(o.mitigation_effectiveness),
        epsilon: Number(o.epsilon),
        learningRate: Number(o.learning_rate),
        stepCount: Number(o.step_count),
        actionsHistogram: JSON.parse(o.actions_json || '{}'),
      };
    });
  }

  public insertDistributedDecision(dec: DistributedDecisionRecord): void {
    if (!this.db) return;
    this.db.run(
      `INSERT OR REPLACE INTO distributed_decisions
       (id, timestamp, evaluation_context, scenario_id, global_rps, unique_source_ips, suspicious_source_count, new_ip_arrival_rate, ip_rotation_velocity, behavioral_similarity, inferred_pattern, severity, selected_action, confidence, raw_reward, normalized_reward, mitigation_effectiveness, legit_preserved, fpr_window, detected_attack, ground_truth, payload_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        dec.id,
        dec.timestamp,
        dec.evaluationContext,
        dec.scenarioId || null,
        dec.telemetry.globalRequestsPerSec,
        dec.telemetry.uniqueSourceIps,
        dec.telemetry.suspiciousSourceCount,
        dec.telemetry.newIpArrivalRate,
        dec.telemetry.ipRotationVelocity,
        dec.telemetry.behavioralSimilarity,
        dec.telemetry.inferredPattern,
        dec.telemetry.severity,
        dec.selectedAction,
        dec.confidence,
        dec.rawReward,
        dec.normalizedReward,
        dec.mitigationEffectiveness,
        dec.legitimateTrafficPreserved,
        dec.falsePositiveRateWindow,
        dec.detectedAttack ? 1 : 0,
        dec.groundTruthAttack !== undefined ? dec.groundTruthAttack : null,
        JSON.stringify(dec),
      ]
    );
    this.persistDebounced();
  }

  public getDistributedDecisions(limit = 100): DistributedDecisionRecord[] {
    if (!this.db) return [];
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const res = this.db.exec('SELECT payload_json FROM distributed_decisions ORDER BY timestamp DESC LIMIT ?', [
      safeLimit,
    ]);
    if (res.length === 0) return [];
    const items: DistributedDecisionRecord[] = [];
    for (const r of res[0].values) {
      try {
        items.push(JSON.parse(String(r[0])));
      } catch { }
    }
    return items;
  }

  public saveDistributedBenchmark(results: DistributedApproachBenchmark[], evaluationContext = 'CONTROLLED_SIMULATION'): void {
    if (!this.db) return;
    this.db.run(
      `INSERT INTO distributed_benchmarks (id, created_at, evaluation_context, results_json) VALUES (?, ?, ?, ?)`,
      [`BENCH-${Date.now()}`, Date.now(), evaluationContext, JSON.stringify(results)]
    );
    this.persist();
  }

  public getLatestDistributedBenchmark(): { createdAt: number; evaluationContext: string; results: DistributedApproachBenchmark[] } | null {
    if (!this.db) return null;
    const res = this.db.exec('SELECT created_at, evaluation_context, results_json FROM distributed_benchmarks ORDER BY created_at DESC LIMIT 1');
    if (res.length === 0 || res[0].values.length === 0) return null;
    const row = res[0].values[0];
    return {
      createdAt: Number(row[0]),
      evaluationContext: String(row[1]),
      results: JSON.parse(String(row[2] || '[]')),
    };
  }

  public exportBackupBuffer(): Buffer {
    if (!this.db) return Buffer.alloc(0);
    const data = this.db.export();
    const buf = Buffer.from(data);
    const backupDir = path.join(this.storageDir, 'backups');
    if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true });
    const backupFile = path.join(backupDir, `backup-${Date.now()}.sqlite`);
    fs.writeFileSync(backupFile, buf);
    return buf;
  }

  private debounceTimer: NodeJS.Timeout | null = null;
  private persistDebounced(): void {
    if (this.debounceTimer) return;
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = null;
      this.persist();
    }, 1200);
  }

  public persist(): void {
    if (!this.db || this.isSaving) return;
    try {
      this.isSaving = true;
      const data = this.db.export();
      const buffer = Buffer.from(data);
      fs.writeFileSync(this.dbPath, buffer);
    } catch (err) {
      console.error('Failed to persist SQLite database:', err);
    } finally {
      this.isSaving = false;
    }
  }

  public close(): void {
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
      this.persist(); // flush pending writes before closing
    }
    if (this.db) {
      try {
        this.db.close();
      } catch { }
      this.db = null;
    }
  }
}
