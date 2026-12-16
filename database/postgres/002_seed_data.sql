-- Kryvnix Antivirus Central Database Seed Data (PostgreSQL 16)
-- Phase 01 Migration: 002_seed_data.sql — populates all 9 relational tables with real Foreign Keys

-- 1. Users
INSERT INTO users (id, username, email, password_hash, role, is_active) VALUES
('11111111-1111-1111-1111-111111111101', 'admin', 'admin@kryvnix.io', 'PBKDF2-SHA256$120000$seed_admin_salt$seed_admin_hash', 'Admin', TRUE),
('11111111-1111-1111-1111-111111111102', 'analyst', 'analyst@kryvnix.io', 'PBKDF2-SHA256$120000$seed_analyst_salt$seed_analyst_hash', 'Analyst', TRUE),
('11111111-1111-1111-1111-111111111103', 'sinhvien', 'sinhvien@kryvnix.io', 'PBKDF2-SHA256$120000$seed_sv_salt$seed_sv_hash', 'Standard', TRUE)
ON CONFLICT (username) DO NOTHING;

-- 2. Devices
INSERT INTO devices (id, device_code, hostname, os_version, agent_version, db_version, realtime_enabled, status) VALUES
('22222222-2222-2222-2222-222222222201', 'KRV-DESKTOP-MAIN', 'WORKSTATION-01', 'Windows 11 Pro 24H2', '3.0.0', 'v2026.12.16', TRUE, 'Protected'),
('22222222-2222-2222-2222-222222222202', 'KRV-FINANCE-02', 'FINANCE-PC-02', 'Windows 11 Enterprise', '3.0.0', 'v2026.12.16', TRUE, 'Protected'),
('22222222-2222-2222-2222-222222222203', 'KRV-LAB-03', 'MALWARE-LAB-03', 'Windows 10 Pro', '3.0.0', 'v2025.01.15', FALSE, 'Attention'),
('22222222-2222-2222-2222-222222222204', 'KRV-HR-04', 'HR-LAPTOP-04', 'Windows 11 Pro', '3.0.0', 'v2026.12.16', TRUE, 'Protected'),
('22222222-2222-2222-2222-222222222205', 'KRV-DEV-05', 'DEV-SERVER-05', 'Windows Server 2022', '3.0.0', 'v2026.12.16', TRUE, 'Protected')
ON CONFLICT (device_code) DO NOTHING;

-- 3. Update Packages
INSERT INTO update_packages (version, signature_count, yara_count, sha256_digest, ed25519_signature, changelog) VALUES
('v2025.01.15', 10, 4, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'ed25519_sig_v2025_01_15', 'Gói chữ ký nền tảng v2025.01.15'),
('v2026.12.16', 12, 6, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'ed25519_sig_v2026_12_16', 'Bổ sung chữ ký LockBit, AgentTesla, CobaltBeacon & 6 luật YARA')
ON CONFLICT (version) DO NOTHING;

-- 4. Malware Signatures (FK -> update_packages.version)
INSERT INTO malware_signatures (sha256, threat_name, category, severity, package_version) VALUES
('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 'EICAR-Test-File', 'Trojan', 'High', 'v2026.12.16'),
('ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa', 'Ransom.Win32.WannaCry.Gen', 'Ransomware', 'Critical', 'v2026.12.16'),
('24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c', 'Ransom.Win32.LockBit.B', 'Ransomware', 'Critical', 'v2026.12.16'),
('8c5d9e2c8a3b4f7e6a1d0c9b2e4f8a7c6d5e3f1a2b4c6d8e0f1a3b5c7d9e0f12', 'Spyware.Win32.AgentTesla.K', 'Spyware', 'High', 'v2026.12.16'),
('9f2a3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b', 'Worm.Win32.Conficker.C', 'Worm', 'High', 'v2026.12.16'),
('a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0', 'Backdoor.Win64.CobaltBeacon.A', 'Backdoor', 'Critical', 'v2026.12.16'),
('b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012', 'Adware.Win32.BrowseFox.Gen', 'Adware', 'Medium', 'v2025.01.15'),
('c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234', 'PUA.Win32.CoinMiner.XMR', 'Other', 'Medium', 'v2025.01.15')
ON CONFLICT (sha256) DO NOTHING;

-- 5. YARA Rules
INSERT INTO yara_rules (rule_name, category, severity, rule_source, enabled) VALUES
('Kryvnix_Ransomware_Note', 'Ransomware', 'Critical', 'rule Kryvnix_Ransomware_Note { strings: $a = "YOUR FILES HAVE BEEN ENCRYPTED" nocase condition: $a }', TRUE),
('Kryvnix_Encoded_PowerShell', 'Trojan', 'High', 'rule Kryvnix_Encoded_PowerShell { strings: $a = "powershell -enc " nocase condition: $a }', TRUE),
('Kryvnix_Process_Injection_API', 'Trojan', 'Critical', 'rule Kryvnix_Process_Injection_API { strings: $a = "VirtualAllocEx" $b = "WriteProcessMemory" $c = "CreateRemoteThread" condition: all of them }', TRUE),
('Kryvnix_Credential_Dumper', 'Spyware', 'Critical', 'rule Kryvnix_Credential_Dumper { strings: $a = "sekurlsa::logonpasswords" nocase condition: $a }', TRUE),
('Kryvnix_Reverse_Shell', 'Backdoor', 'Critical', 'rule Kryvnix_Reverse_Shell { strings: $a = "/bin/sh -i >& /dev/tcp/" condition: $a }', TRUE),
('Kryvnix_Demo_Signature', 'Trojan', 'High', 'rule Kryvnix_Demo_Signature { strings: $a = "DEMO_MALWARE_SIGNATURE" nocase condition: $a }', TRUE)
ON CONFLICT (rule_name) DO NOTHING;

-- 6. Scan Sessions (FK -> devices.id)
INSERT INTO scan_sessions (id, device_id, scan_mode, target_path, files_scanned, threats_found, duration_ms, status, completed_at) VALUES
('33333333-3333-3333-3333-333333333301', '22222222-2222-2222-2222-222222222201', 'Quick', 'System Critical Locations', 12480, 1, 42800, 'Completed', NOW()),
('33333333-3333-3333-3333-333333333302', '22222222-2222-2222-2222-222222222203', 'Full', 'C:\', 418920, 2, 620000, 'Completed', NOW()),
('33333333-3333-3333-3333-333333333303', '22222222-2222-2222-2222-222222222205', 'Custom', 'C:\ProgramData\Cache', 1420, 1, 9500, 'Completed', NOW())
ON CONFLICT (id) DO NOTHING;

-- 7. Detections (FK -> devices.id & scan_sessions.id)
INSERT INTO detections (id, device_id, scan_session_id, file_path, sha256, threat_name, category, severity, detection_method, heuristic_score, action_taken) VALUES
('44444444-4444-4444-4444-444444444401', '22222222-2222-2222-2222-222222222201', '33333333-3333-3333-3333-333333333301', 'C:\Users\Public\Downloads\eicar.com', '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 'EICAR-Test-File', 'Trojan', 'High', 'SHA-256 Signature', 100, 'Quarantined'),
('44444444-4444-4444-4444-444444444402', '22222222-2222-2222-2222-222222222203', '33333333-3333-3333-3333-333333333302', 'C:\Temp\lockbit_sim.exe', '24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c', 'Ransom.Win32.LockBit.B', 'Ransomware', 'Critical', 'Offline AI PE Classifier', 94, 'Quarantined'),
('44444444-4444-4444-4444-444444444403', '22222222-2222-2222-2222-222222222205', '33333333-3333-3333-3333-333333333303', 'C:\ProgramData\Cache\svchost_updater.exe', 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0', 'Backdoor.Win64.CobaltBeacon.A', 'Backdoor', 'Critical', 'YARA Rule', 96, 'Quarantined')
ON CONFLICT (id) DO NOTHING;

-- 8. Quarantine Records (FK -> devices.id)
INSERT INTO quarantine_records (id, device_id, original_name, original_path, vault_file_name, threat_name, category, severity, sha256, file_size, status) VALUES
('55555555-5555-5555-5555-555555555501', '22222222-2222-2222-2222-222222222201', 'eicar.com', 'C:\Users\Public\Downloads\eicar.com', 'q_001.kqv', 'EICAR-Test-File', 'Trojan', 'High', '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 68, 'Quarantined'),
('55555555-5555-5555-5555-555555555502', '22222222-2222-2222-2222-222222222203', 'lockbit_sim.exe', 'C:\Temp\lockbit_sim.exe', 'q_002.kqv', 'Ransom.Win32.LockBit.B', 'Ransomware', 'Critical', '24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c', 2457600, 'Quarantined'),
('55555555-5555-5555-5555-555555555503', '22222222-2222-2222-2222-222222222205', 'svchost_updater.exe', 'C:\ProgramData\Cache\svchost_updater.exe', 'q_003.kqv', 'Backdoor.Win64.CobaltBeacon.A', 'Backdoor', 'Critical', 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0', 548864, 'Quarantined')
ON CONFLICT (id) DO NOTHING;

-- 9. Audit Logs (FK -> users.id & devices.id)
INSERT INTO audit_logs (user_id, device_id, action, details) VALUES
('11111111-1111-1111-1111-111111111101', '22222222-2222-2222-2222-222222222201', 'SYSTEM_INIT', '{"version":"3.0.0","orm":"EF Core 10"}'),
('11111111-1111-1111-1111-111111111101', '22222222-2222-2222-2222-222222222203', 'REMOTE_SCAN', '{"mode":"Full"}'),
('11111111-1111-1111-1111-111111111102', '22222222-2222-2222-2222-222222222205', 'DETECTION_REVIEWED', '{"threat":"Backdoor.Win64.CobaltBeacon.A","action":"Quarantined"}');
