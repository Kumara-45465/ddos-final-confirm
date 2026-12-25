# AI-Enabled DDoS Detection and Prevention System Using Reinforcement Learning (DQN)

Full-stack AI-enabled network security, DDoS defense, and threat intelligence platform built with TypeScript, React 19, Vite, Express, SQLite (`sql.js`), Leaflet/OpenStreetMap, Random Forest, and a 21-feature Double-DQN Reinforcement Learning agent.

Trained and evaluated exclusively using **TSD-DDoS 2026** (5-second time-window TCP/SYN-Flood datasets, auto-loaded & SHA-256 verified) and **Orion 2026** (CSV/ZIP uploads up to 500 MB), and extended with a full suite of cybersecurity detection, privacy, IDS correlation, and admin-gated firewall controls.

---

## Security Hardening and Running the App

```powershell
npm install
npm run dev     # development, http://localhost:3000
npm start       # builds, then runs in production mode
npm test        # all test suites, including access control
```

- Every `/api` endpoint needs a signed-in session, except health, auth status, the two sign-in routes, logout and first-run setup. Employees reach only the routes listed below.
- The server listens on `127.0.0.1` only. To expose it, set `HOST=0.0.0.0`, a strong `ADMIN_PASSCODE`, and use HTTPS.
- First-run setup works only from `http://localhost` on the server machine.
- A passcode set through `ADMIN_PASSCODE` is changed in `.env`; one created on the setup screen is changed in the app and persists.
- The page cannot be embedded in a frame. Train the models before running the 4-way benchmark.

---

## Administrator and Employee Logins

### Install and start

```powershell
npm install
npm run dev      # development: http://localhost:3000
npm run build    # production frontend only
npm start        # build, then run in production mode
npm test         # all suites, including role permissions
```

On the first start, open `http://localhost:3000` on the server machine and create the administrator (or set `ADMIN_PASSCODE` in `.env`).

### Create an employee account

1. Sign in on the **Admin Sign In** tab.
2. Open **SOC Operations > Employee Management**.
3. Enter an employee ID (for example `EMP-001`) and a username, choose `SECURITY_OPERATOR` or `ANALYST`, then press **Create employee**.
4. Copy the temporary password. It is shown only once.
5. The employee signs in on the **Employee Sign In** tab, sets their own password (8+ characters), and signs in again.

The same page deactivates or reactivates accounts, changes roles, resets passwords and shows login and activity history. A reset, a deactivation or a password change ends that employee's open sessions.

### Permissions

`SECURITY_OPERATOR` and `ANALYST` currently have the same permissions.

| Area | Employee | Administrator |
| --- | --- | --- |
| Overview, live monitor, detections, malicious and blocked IPs, attack history | Read only | Full |
| Acknowledge alerts, set incident status, add notes | Yes | Yes |
| View and download security reports (CSV, PDF) | Yes, without dataset and model sections | Full |
| Own password and activity | Yes | Password |
| Block or release IPs, firewall rules, simulation, settings, datasets, training, models | No (403) | Yes |
| Employee accounts and administrator audit logs | No (403) | Yes |

The employee list of allowed routes is `EMPLOYEE_API` in `src/backend/security.ts`. Anything not listed is refused, including routes added later. Employee responses omit unmasked addresses and firewall command text.

### Incidents

Each security alert is one incident with status New, Acknowledged, Investigating or Resolved. Every change stores the employee ID (the account ID for administrators), username, time, action and note. Incident handling cannot call the firewall.

### Storage and migration

Schema migration 6 (`employee_access_and_incident_management`) runs automatically at startup and adds `employees`, `employee_activity`, `incidents` and `incident_updates` to `data/ddos_detection.sqlite`. Existing tables are not altered. Back up the `data` folder before upgrading. Passwords are stored as salted scrypt hashes. Database backups contain those hashes, so protect them.

Sessions last 12 hours and are held in memory, so a restart signs everyone out. Five failed sign-ins lock that username from that address for 15 minutes; there is also a limit of 20 sign-in requests per address per 15 minutes.

---

## Key Capabilities

### Core AI & DDoS Engine (Preserved)
- **Dataset Pipeline (`TSD-DDoS 2026` & `Orion 2026`)**:
  - Automatic SHA-256 verification and ingestion of the 6 bundled TSD-DDoS 2026 CSV files (`public/assets/aistudio/`).
  - Drag-and-drop CSV and ZIP archive uploads for Orion 2026 with schema validation, duplicate/missing/invalid row detection, class imbalance reporting, and 21-feature mapping transparency (`DIRECT`, `ENGINEERED`, `UNMAPPED_NULL`).
  - Chronological Train / Validation / Test splitting (`splitChronologicalTrainValTest`) to eliminate temporal window data leakage.
- **Random Forest & 21-Feature Double-DQN**:
  - Class-balanced Random Forest baseline and Standard/Adaptive Double-DQN agents (`MONITOR`, `ALERT`, `RATE_LIMIT`, `TEMPORARY_BLOCK`, `ESCALATE_FOR_APPROVAL`).
  - Independent Train / Validation / Test evaluation metrics, Confusion Matrix, SQLite checkpoint versioning, and regression rollback.
- **Adaptive Distributed Double-DQN & Multi-IP Correlation (`DistributedRLView`)**:
  - **18-Feature Privacy-Conscious State**: Global RPS, unique source IPs, new IP arrival rate, per-IP frequency, volume, SYN/UDP/HTTP ratios, failed connection ratio, packet size uniformity, burst intensity, historical attack EMA, network load, IP rotation velocity, subnet diversity, destination concentration, behavioral similarity, and inter-arrival regularity (never learns on raw source IPs alone).
  - **Double-DQN + Prioritized Experience Replay (PER)**: Target network, adaptive learning-rate decay, Welford reward normalization, TD loss / mean Q stability monitoring, and SQLite checkpoint persistence (`distributed_rl_checkpoints`).
  - **Progressive 8-Action Space**: `ALLOW_TRAFFIC`, `INCREASE_MONITORING`, `PER_IP_RATE_LIMIT`, `SUBNET_RATE_LIMIT`, `GLOBAL_RATE_LIMIT`, `TEMP_BLOCK_VERIFIED_SOURCE`, `CHALLENGE_VERIFICATION`, `ESCALATE_UPSTREAM`.
  - **6 Controlled Evaluation Scenarios (`A`–`F`) & 4-Way Benchmark**: Evaluates Single-IP Flood, Multi-IP Flood, Continuous IP Rotation, 1,000-IP Low-Rate Swarm, Legitimate Flash Crowd (shared-subnet caution), and Mixed Traffic across Thresholds, Random Forest, Existing 21-feat DQN, and Adaptive Distributed Double-DQN.
- **Interactive Global Attack Map**:
  - Leaflet + OpenStreetMap plotting eligible public source IPs with severity markers, clustering, and country analytics. Private/reserved IPs are excluded and unresolved lookups return `Location unavailable` (zero fabricated coordinates).

### Advanced Cybersecurity Protection Suite
1. **Malicious IP Detection & Blocking** (`/api/intel/check`, `MaliciousIpView`): Combines AbuseIPDB reputation (when configured), local IOC matches, blacklist/whitelist controls, and evidence-gated temporary blocking with automatic expiry.
2. **IP Masking & Privacy** (`IpMaskingService`, `IpMaskingView`): Consistent HMAC-SHA256 pseudonymous IDs (`PSEUDO-...`) and redacted subnet masks across UI/logs/reports without altering real packet source addresses; administrator-only reveal (`POST /api/security/ip-masking/reveal`) logged in `ip_mask_access_logs`.
3. **IP Spoofing Detection** (`IpSpoofingView`): Detects invalid/martian/private-on-WAN source ranges (`CONFIRMED_SPOOFING`), packet TTL & forwarded-header anomalies (`SUSPECTED_SPOOFING`), and honestly reports `INSUFFICIENT_PACKET_DATA` when wire headers are unavailable.
4. **Phishing URL & Domain Analysis** (`PhishingView`): Static lexical analysis checking brand lookalikes (edit distance), Punycode/IDN homoglyphs, IP literals, `@` credential masking, high-abuse TLDs, and local IOCs. **Never** automatically visits or fetches submitted URLs.
5. **Port Scanning Detection** (`PortScanView`): Detects vertical port scans, horizontal host sweeps, and SYN stealth probes across sliding 120s windows with alerts and admin-gated temporary blocking.
6. **Brute-Force Detection** (`BruteForceView`): Hooked directly into `/api/auth/login` plus batch log inspection; supports configurable rate limits, cooldowns, credential-stuffing alerts, and protection of recently verified legitimate users and protected IPs.
7. **Botnet Detection** (`BotnetView`): Calculates callback interval Coefficient of Variation (jitter CV) to flag low-jitter periodic C2 beaconing, synchronized host swarms, and C2 ports (or `INSUFFICIENT_DATA` if `< 4` samples).
8. **Malware Communication Detection** (`MalwareCommsView`): Inspects outbound IPs/domains against local IOCs, DGA domain Shannon entropy, C2 ports, and AbuseIPDB. Explicitly discloses that it operates at the network/IOC layer and does **not** scan or clean host endpoints without a separate endpoint security agent.
9. **Unified Intrusion Detection System (IDS)** (`IdsView`): Correlates DDoS, port scans, brute-force, spoofing, botnet beacons, phishing, malware C2, and WAF detections strictly in **detection mode**, independent from firewall prevention.
10. **Advanced Firewall Prevention** (`FirewallDefenseView`): Supports `MONITOR` (default), `DRY_RUN (SIMULATION)` (SQLite-tracked dry-run), and admin-gated `OS_ENFORCED`, plus evidence requirements, protected IP safeguards, auto-expiring temporary blocks, manual unblock/rollback, and **Emergency Unblock All** (`POST /api/firewall/emergency-unblock`).

---

## Feature Readiness & Scope Classification

| Feature | Classification | Dependency / Notes |
| --- | --- | --- |
| TSD-DDoS 2026 & Orion 2026 ML (RF + Double-DQN) | **Fully Implemented** | Runs locally on CSV/ZIP uploads and bundled datasets |
| Adaptive Distributed Double-DQN (Multi-IP & IP Rotation) | **Fully Implemented** | 18-feat behavioral correlator, PER, 8-action progressive policy & 4-way benchmark |
| IP Masking & Audited Admin Reveal | **Fully Implemented** | HMAC-SHA256 pseudonyms + SQLite `ip_mask_access_logs` |
| Static Phishing URL & Domain Analyzer | **Fully Implemented** | Pure static lexical + local IOC engine (never fetches URLs) |
| Express Auth Brute-Force Protection | **Fully Implemented** | Integrated on `/api/auth/login` + batch log analyzer |
| Firewall Monitor, Dry-Run, Expiry & Emergency Unblock | **Fully Implemented** | SQLite rule ledger + safe `MONITOR` startup default |
| Malicious IP Reputation (AbuseIPDB) | **Partially / External-Key Dependent** | Local behavioral & IOC checks always run; external lookup requires `ABUSEIPDB_API_KEY` in `.env` |
| Global Attack Map GeoIP | **Partially / External-API Dependent** | Validated via `GEOIP_PROVIDER_URL`; private IPs excluded; cached in SQLite |
| IP Spoofing (TTL / Raw Headers) | **Partially / Data-Dependent** | Detects bogon/WAN/forwarded anomalies directly; TTL checks require packet capture headers |
| Port Scan, Botnet & Malware Comms | **Partially / Log-Dependent** | Fully evaluates live auth/HTTP and submitted flow/DNS batches; passive wire sniffing requires external sensor feed |
| Host OS Firewall Enforcement (`netsh`/`iptables`) | **Privileged / Admin-Gated** | Requires `ENABLE_OS_FIREWALL_CONTROL=true`, admin login, confirmation checkbox, and elevated OS privileges |

---

## Windows 10 / 11 Setup in VS Code (PowerShell)

### 1. Prerequisites
- **Node.js 20+ LTS** (`node -v` and `npm -v`)
- **VS Code** with PowerShell terminal

### 2. Install Dependencies
```powershell
npm install
```

### 3. Configure `.env` (API Keys & Security Configuration)
Copy `.env.example` to `.env` (never commit `.env` to Git):
```powershell
Copy-Item .env.example .env
```

Edit `.env` carefully:
```dotenv
PORT=3000
ADMIN_USERNAME=admin
ADMIN_PASSCODE=ReplaceWithStrongPasscode123!

# Optional External Threat Intelligence
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
THREAT_INTEL_API_KEY=your_optional_threat_intel_key_here

# GeoIP Configuration
# IMPORTANT: GEOIP_PROVIDER_URL MUST be an http:// or https:// endpoint URL (e.g. http://ip-api.com/json or https://ipinfo.io)
# NEVER paste an API token/identifier into GEOIP_PROVIDER_URL — put tokens in GEOIP_API_TOKEN below.
GEOIP_PROVIDER_URL=http://ip-api.com/json
GEOIP_API_TOKEN=your_optional_geoip_token_here

# Keep false unless running in elevated Administrator PowerShell with intentional single-IP OS blocking
ENABLE_OS_FIREWALL_CONTROL=false
```
You can verify live `.env` readiness without exposing secrets in **System & Env Settings** (`GET /api/env/status`).

### 4. Run the Application
```powershell
npm run dev
```
Open **http://localhost:3000** in your browser.

### 5. Run Verification Tests & Build
```powershell
npx tsx tests/ml.test.ts
npx tsx tests/security.test.ts
npx tsx tests/advancedSecurity.test.ts
npx tsx tests/distributedRL.test.ts
npm run lint
npm run build
```

### 6. Download Clean Project ZIP
Click **Download Project ZIP** inside **System & Env Settings** (or visit `/api/system/export-zip`). The ZIP exporter automatically excludes `node_modules`, `dist`, `.git`, `.sqlite` databases, `.zip` archives, and `.env` / `.env.*` secret files (preserving only `.env.example`).

---

## Key Created & Modified Files

- **Configuration & Database**: `.env.example`, `src/backend/envConfig.ts`, `src/ml/types.ts`, `src/backend/db.ts`
- **ML & Distributed RL Engine**: `src/ml/distributedCorrelator.ts`, `src/ml/distributedRL.ts`, `src/ml/distributedSimulator.ts`, `src/ml/distributedEvaluator.ts`, `src/ml/dqnAgent.ts`
- **Backend Security Services**: `src/backend/ipMaskingService.ts`, `src/backend/geoIpService.ts`, `src/backend/threatIntelService.ts`, `src/backend/firewallService.ts`, `src/backend/threatAnalysisService.ts`, `src/backend/simulationService.ts`, `server.ts`
- **Frontend Security Modules & Navigation**:
  - `src/pages/DistributedRLView.tsx`, `src/pages/ComparisonView.tsx`, `src/pages/DashboardView.tsx`
  - `src/pages/MaliciousIpView.tsx`, `src/pages/IpMaskingView.tsx`, `src/pages/IpSpoofingView.tsx`, `src/pages/PhishingView.tsx`, `src/pages/PortScanView.tsx`, `src/pages/BruteForceView.tsx`, `src/pages/BotnetView.tsx`, `src/pages/MalwareCommsView.tsx`, `src/pages/IdsView.tsx`
  - `src/pages/FirewallDefenseView.tsx`, `src/pages/AlertsView.tsx`, `src/pages/SettingsView.tsx`, `src/components/Sidebar.tsx`, `src/App.tsx`
- **Tests**: `tests/ml.test.ts`, `tests/security.test.ts`, `tests/advancedSecurity.test.ts`, `tests/distributedRL.test.ts`

## Troubleshooting: Buttons, Admin Login, and IP Blocking

1. Run the app from the project folder with `npm run dev` and keep that terminal open. Open the exact local URL printed by the server (normally `http://localhost:3000`). Do not open `index.html` directly from File Explorer.
2. On first launch, create the administrator account in the in-app setup dialog. The app stores a **salted password hash** in `data/admin-auth.json`; it does not store the plaintext password. After restarting the server, sign in again with the same account. Keep this file private and do not share it.
3. Administrator-only buttons require a valid sign-in. If an action returns `401`, sign in and retry. If it returns `400`, read the displayed validation/safety error (for example, invalid IP, protected IP, or unsupported action).
4. The default firewall mode is intentionally `MONITOR`. A manually requested rule can be recorded in the dry-run ledger, but that is **not a real host firewall block**. To apply a real temporary single-IP block on Windows, set `ENABLE_OS_FIREWALL_CONTROL=true` in `.env`, start PowerShell with **Run as Administrator**, restart the app, sign in, check the explicit administrator confirmation, and select `OS_ENFORCED`. Verify the rule in Windows Defender Firewall; the UI only reports a real block as confirmed when the OS command and verification succeed.
5. `OS_ENFORCED` currently performs host-level single-IP DROP/TEMPORARY_BLOCK actions on supported Windows/Linux systems. Rate limiting, challenge verification, and upstream escalation are policy/ledger actions; they are **not** equivalent to a host firewall block and may require a reverse proxy, WAF, router, or cloud DDoS provider.
6. Test with a private lab machine or VM that you own. Never block your own active management IP, gateway, localhost, or arbitrary public addresses. Use the Emergency Unblock control if you need to remove active Sentinel rules.

### Quick backend check (PowerShell)

```powershell
Invoke-RestMethod http://localhost:3000/api/health
Invoke-RestMethod http://localhost:3000/api/firewall/status
```

If these URLs do not return JSON, the backend is not running at that address; check the terminal for the startup error before testing UI buttons.


## Import Dataset Orion 2026 (.csv.zst)

The Dataset page includes **Import all 5 local ORION files**. Point it to the folder
containing (or parent of) `day1.csv.zst` through `day5.csv.zst`; the default is
`E:/oniondataset`.

Before importing, install the Python dependency in the same environment used by
this app's backend:

```powershell
python -m pip install -r requirements-orion.txt
```

The importer streams each Zstandard file, performs deterministic class-aware
reservoir sampling (default: up to 2,000 benign and 2,000 attack rows per day),
and writes small sample CSVs under `data/orion-2026-sample/`. It does not extract
the 2.8 GB archive or load all raw records into memory. `bin_label` is treated as
the authoritative binary target; `str_label` is retained for attack categories.

For the imported five-day sample, evaluation is split by capture day to avoid
mixing adjacent capture days: Days 1–3 train, Day 4 validation, and Day 5 held-out
test. Train Random Forest / Standard DQN / Adaptive DQN from the existing Training
page after import. The dashboard and model-version pages then show the metrics
computed by the existing training/evaluation pipeline.

The default import folder can be overridden with `ORION_DATASET_DIR` in `.env`.
