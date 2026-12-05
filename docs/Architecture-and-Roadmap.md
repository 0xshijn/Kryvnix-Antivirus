# Kryvnix Antivirus — Architecture & 10-Phase Implementation Plan

## 1. System Overview

**Kryvnix Antivirus** is a commercial-grade Windows endpoint security platform built with a hybrid architecture:

- **Desktop Client (C# / .NET 10 / WPF / MVVM)**: Modern Fluent Dark UI with custom Windows 11 chrome, system tray integration, LiveCharts2 analytics, local SQLite persistence, Named Pipe IPC client, and hybrid local scanning/quarantine fallback.
- **Native Protection Engine & Windows Service (C++20 / CMake / vcpkg)**: High-throughput multithreaded file scanner, SHA-256 signature lookup, libyara rule engine, PE parser & heuristic analyzer, AES-256-GCM encrypted quarantine vault, and real-time file system monitor exposed over Windows Named Pipe (`\\.\pipe\KryvnixAntivirusPipe`).
- **Central Management Backend & Admin Dashboard (PostgreSQL + REST API + React)**: RBAC authentication, endpoint inventory, malware signature & YARA rule CRUD, Ed25519-signed signature package builder, device heartbeat, and telemetry analytics.

## 2. Entity-Relationship Diagrams (ERD)

The project has three data stores. Each has its own diagram below:

| # | Store | Source of truth | Status |
|---|---|---|---|
| 2.1 | Central database (PostgreSQL 16) | [`database/postgres/001_initial_schema.sql`](../database/postgres/001_initial_schema.sql) | Target design — migration exists, not yet wired into the backend |
| 2.2 | Backend API database (SQLite) | `CentralStore.InitializeAsync` in [`backend/KryvnixAntivirus.Api/Program.cs`](../backend/KryvnixAntivirus.Api/Program.cs) | **Currently running** — simplified schema |
| 2.3 | Desktop endpoint database (SQLite) | [`database/sqlite/001_local_schema.sql`](../database/sqlite/001_local_schema.sql), `LocalDatabaseService` in the desktop app | **Currently running** |

Notation: a solid line (`--`) is a real foreign key constraint; a dashed line (`..`) is a logical relationship matched by value only, with no FK constraint in the schema. `|o` means the referencing column is nullable (zero or one parent).

### 2.1 Central Database — PostgreSQL (target design)

```mermaid
erDiagram
    USERS |o--o{ AUDIT_LOGS : performs
    DEVICES |o--o{ AUDIT_LOGS : "is subject of"
    DEVICES ||--o{ SCAN_SESSIONS : runs
    DEVICES ||--o{ DETECTIONS : reports
    DEVICES ||--o{ QUARANTINE_RECORDS : isolates
    SCAN_SESSIONS |o--o{ DETECTIONS : discovers
    UPDATE_PACKAGES |o--o{ MALWARE_SIGNATURES : bundles
    MALWARE_SIGNATURES |o..o{ DETECTIONS : "matches by sha256"
    YARA_RULES |o..o{ DETECTIONS : "triggers by rule_name"

    USERS {
        uuid id PK
        varchar username UK
        varchar email UK
        text password_hash
        varchar role "Admin | Analyst | Viewer | Standard"
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
    }

    DEVICES {
        uuid id PK
        varchar device_code UK
        varchar hostname
        varchar os_version
        varchar agent_version
        varchar db_version
        boolean realtime_enabled
        varchar status
        timestamptz last_heartbeat_at
        timestamptz registered_at
    }

    UPDATE_PACKAGES {
        varchar version PK
        int signature_count
        int yara_count
        char sha256_digest
        text ed25519_signature
        text changelog
        timestamptz published_at
    }

    MALWARE_SIGNATURES {
        bigserial id PK
        char sha256 UK
        varchar threat_name
        varchar category "Trojan | Ransomware | Spyware | Worm | Backdoor | Adware | Other"
        varchar severity "Critical | High | Medium | Low"
        varchar package_version FK "nullable, ON DELETE SET NULL"
        timestamptz added_at
    }

    YARA_RULES {
        bigserial id PK
        varchar rule_name UK
        varchar category
        varchar severity
        text rule_source
        boolean enabled
        timestamptz updated_at
    }

    SCAN_SESSIONS {
        uuid id PK
        uuid device_id FK "ON DELETE CASCADE"
        varchar scan_mode "Quick | Full | Custom | Realtime"
        text target_path
        int files_scanned
        int threats_found
        bigint duration_ms
        varchar status
        timestamptz started_at
        timestamptz completed_at "nullable"
    }

    DETECTIONS {
        uuid id PK
        uuid device_id FK "ON DELETE CASCADE"
        uuid scan_session_id FK "nullable, ON DELETE SET NULL"
        text file_path
        char sha256
        varchar threat_name
        varchar category
        varchar severity
        varchar detection_method
        int heuristic_score
        varchar action_taken
        timestamptz detected_at
    }

    QUARANTINE_RECORDS {
        uuid id PK
        uuid device_id FK "ON DELETE CASCADE"
        varchar original_name
        text original_path
        varchar vault_file_name
        varchar threat_name
        varchar category
        varchar severity
        char sha256
        bigint file_size
        varchar encryption_alg "default AES-256-GCM"
        varchar status
        timestamptz quarantined_at
    }

    AUDIT_LOGS {
        bigserial id PK
        uuid user_id FK "nullable, ON DELETE SET NULL"
        uuid device_id FK "nullable, ON DELETE SET NULL"
        varchar action
        jsonb details
        timestamptz created_at
    }
```

Notes:

- `DETECTIONS` has no `signature_id` or `yara_rule_id` column. A hash-based detection is linked to `MALWARE_SIGNATURES` only by equal `sha256`; a YARA detection is linked to `YARA_RULES` only by `threat_name = rule_name` (with `detection_method = 'YARA'`). These are logical relationships, not constraints.
- Indexes: `malware_signatures(category)`, `detections(device_id, detected_at DESC)`, `scan_sessions(device_id, started_at DESC)`, `quarantine_records(device_id, status)`.

### 2.2 Backend API Database — SQLite (currently running)

The REST API does not use PostgreSQL yet. It creates and uses this simplified SQLite schema on startup. All columns are SQLite `TEXT`/`INTEGER`, and no foreign key constraints are declared.

```mermaid
erDiagram
    DEVICES |o..o{ DETECTIONS : "reports (device_id)"
    DEVICES |o..o{ REMOTE_COMMANDS : "receives (device_id)"
    SIGNATURES |o..o{ DETECTIONS : "matches by sha256"
    YARA_RULES |o..o{ DETECTIONS : "triggers by rule_name"
    USERS |o..o{ AUDIT_LOGS : "actor (username)"

    USERS {
        text id PK
        text username UK
        text email UK
        text full_name
        text role
        text password_hash
        text created_at
    }

    DEVICES {
        text device_id PK
        text hostname
        text os_version
        text agent_version
        text db_version
        integer realtime_enabled
        text status
        text last_heartbeat
    }

    SIGNATURES {
        integer id PK
        text sha256 UK
        text threat_name
        text category
        text severity
        text added_at
    }

    YARA_RULES {
        integer id PK
        text rule_name UK
        text category
        text severity
        text rule_source
        integer enabled
        text updated_at
    }

    DETECTIONS {
        text id PK
        text device_id "logical ref to DEVICES"
        text file_name
        text file_path
        text sha256
        text threat_name
        text category
        text severity
        text detection_method
        integer heuristic_score
        text action_taken
        text detected_at
    }

    AUDIT_LOGS {
        integer id PK
        text actor "free-text actor name"
        text action
        text details
        text created_at
    }

    REMOTE_COMMANDS {
        integer id PK
        text device_id "logical ref to DEVICES"
        text command
        integer consumed
        text created_at
    }
```

Differences from the PostgreSQL design (2.1): the signature table is named `signatures`; `devices` is keyed by `device_id TEXT`; `audit_logs` stores a free-text `actor` instead of a `user_id` FK; there are no `scan_sessions`, `quarantine_records` or `update_packages` tables; `remote_commands` exists only here.

### 2.3 Desktop Endpoint Database — SQLite (currently running)

Local database shared by the WPF desktop app and the native engine (`PRAGMA foreign_keys = ON`, but no FK constraints are declared). Most tables are independent; the only relationship is logical.

```mermaid
erDiagram
    SCAN_SESSIONS |o..o{ DETECTIONS : "discovers (scan_session_id)"
    MALWARE_SIGNATURES |o..o{ DETECTIONS : "matches by sha256"

    MALWARE_SIGNATURES {
        integer id PK
        text sha256 UK
        text threat_name
        text category
        text severity
        text package_version
        text added_at
    }

    SCAN_SESSIONS {
        text id PK
        text scan_mode
        text target_path
        integer files_scanned
        integer threats_found
        integer duration_ms
        text status
        text started_at
        text completed_at "nullable"
    }

    DETECTIONS {
        text id PK
        text scan_session_id "nullable, logical ref to SCAN_SESSIONS"
        text file_name
        text file_path
        text sha256
        text threat_name
        text category
        text severity
        text detection_method
        integer heuristic_score
        integer file_size "created by the app; missing from the .sql file"
        text action_taken
        text detected_at
    }

    QUARANTINE_ITEMS {
        text id PK
        text original_name
        text original_path
        text vault_file_path
        text threat_name
        text category
        text severity
        text sha256
        integer file_size
        text nonce_base64 "AES-256-GCM nonce"
        text tag_base64 "AES-256-GCM auth tag"
        text status
        text quarantined_at
    }

    ACTIVITY_EVENTS {
        text id PK
        text event_type
        text title
        text description
        text severity
        integer is_read
        text created_at
    }

    EXCLUSIONS {
        text id PK
        text exclusion_type
        text value UK
        text reason
        text added_at
    }

    UPDATE_HISTORY {
        text id PK
        text version
        integer signatures_added
        integer total_signatures
        integer verified_ed25519
        text changelog
        text installed_at
    }

    APP_SETTINGS {
        text key PK
        text value
    }

    SYNC_QUEUE {
        integer id PK
        text endpoint
        text payload_json
        integer retry_count
        text created_at
    }

    LOCAL_USERS {
        text id PK
        text full_name
        text username UK "COLLATE NOCASE"
        text email UK "COLLATE NOCASE"
        text password_hash
        text role
        text created_at
        text last_login_at "nullable"
    }
```

## 3. Windows Named Pipe IPC Protocol

- **Pipe Name**: `\\.\pipe\KryvnixAntivirusPipe`
- **Framing**: 4-byte little-endian `uint32` payload length prefix followed by UTF-8 JSON object.
- **Message Types** (one connection may carry many request/response frames; the server handles each client on its own thread):
  - **Implemented**
    - `ping` -> `{"ok":true,"pong":true,"engine":"KryvnixNativeCpp","engineVersion":...}`.
    - `get_status` -> `{"ok":true,"engineVersion","databaseVersion","uptimeSeconds","requestsServed","mode"}`.
    - `scan_file` `{"path":"<utf-8 path>"}` -> `{"ok":true,"infected":bool,"threatName","sha256","entropy","size"}` or `{"ok":false,"error":"file_not_found|file_too_large|..."}` (files above 256 MB are refused).
    - Any other command -> `{"ok":false,"error":"unknown_command"}`.
  - **Planned (not implemented yet)**
    - `start_scan` (`Quick`, `Full`, `Custom`, `targets[]`) -> streams `scan_progress` frames and `detection_found` frames until `scan_completed`.
    - `pause_scan` / `resume_scan` / `cancel_scan` -> controls active scan job.
    - `quarantine_file` / `restore_file` / `delete_quarantine` -> executes privileged vault operations.
    - `set_realtime_config` -> toggles File Monitor, Process Monitor, Network Shield, Behavior Detection, and Exclusion list.
    - `apply_update` -> verifies Ed25519 signature and applies atomic SQLite signature package update.

## 4. 10-Phase Roadmap Checklist

- **Phase 01 · Project Setup (Tuần 1)**: Git repo, CMake & vcpkg manifest, PostgreSQL & SQLite migrations, ERD, Docker Compose.
- **Phase 02 · Core Scanner (Tuần 2–3)**: File Scanner, SHA-256 Engine, Signature Repository, Multithread Scan Queue, CLI, Unit Tests.
- **Phase 03 · Detection Engine (Tuần 4–5)**: libyara integration, PE Parser, Entropy Analyzer, Import Analyzer, Heuristic Scoring, Detection Repository.
- **Phase 04 · Quarantine & Service (Tuần 6)**: AES-256-GCM Encrypted Quarantine Storage, Restore & Delete, Windows Service, Named Pipe IPC, ACL tests.
- **Phase 05 · Backend API (Tuần 7)**: Auth & RBAC, Device Management, Signature CRUD, Scan & Detection API, Audit Logging.
- **Phase 06 · Desktop GUI (Tuần 8)**: C# .NET 10 WPF MVVM app — Dashboard, Quick/Full/Custom Scan, Scan Progress, Realtime Protection, Quarantine, History, Updates, Settings.
- **Phase 07 · Update & Sync (Tuần 9)**: Signature Package Builder, Ed25519 Verification, SQLite Update Transaction, Offline Sync Queue, Device Heartbeat.
- **Phase 08 · Realtime Protection (Tuần 10)**: File System Monitor, Event Queue, Realtime Scanner, Exclusion Filter, Security Policies.
- **Phase 09 · Admin Dashboard (Tuần 11)**: React Dashboard, Endpoint Management, Malware DB & YARA Management, Reports & Statistics.
- **Phase 10 · Testing & Release (Tuần 12)**: EICAR Test, False Positive Test, Performance Benchmark, Security Test, Windows Installer, Documentation.
