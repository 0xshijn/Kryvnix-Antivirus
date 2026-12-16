-- Kryvnix Antivirus Local Endpoint Seed Data (SQLite 3)
-- Idempotent seed script matching 001_local_schema.sql (all 11 tables)

PRAGMA foreign_keys = ON;

-- 1. Malware Signatures
INSERT OR IGNORE INTO malware_signatures (sha256, threat_name, category, severity, package_version, added_at) VALUES
('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 'EICAR-Test-File', 'Trojan', 'High', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267', 'EICAR-Test-File.CRLF', 'Trojan', 'High', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f', 'Trojan.Win32.KryvnixSample.A', 'Trojan', 'Critical', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa', 'Ransom.Win32.WannaCry.Gen', 'Ransomware', 'Critical', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c', 'Ransom.Win32.LockBit.B', 'Ransomware', 'Critical', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('8c5d9e2c8a3b4f7e6a1d0c9b2e4f8a7c6d5e3f1a2b4c6d8e0f1a3b5c7d9e0f12', 'Spyware.Win32.AgentTesla.K', 'Spyware', 'High', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('9f2a3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b', 'Worm.Win32.Conficker.C', 'Worm', 'High', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0', 'Backdoor.Win64.CobaltBeacon.A', 'Backdoor', 'Critical', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012', 'Adware.Win32.BrowseFox.Gen', 'Adware', 'Medium', 'v2026.12.16', '2026-12-10T08:00:00Z'),
('c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234', 'PUA.Win32.CoinMiner.XMR', 'Other', 'Medium', 'v2026.12.16', '2026-12-10T08:00:00Z');

-- 2. YARA Rules
INSERT OR IGNORE INTO yara_rules (rule_name, category, severity, rule_source, enabled, updated_at) VALUES
('Kryvnix_Ransomware_Note', 'Ransomware', 'Critical', 'rule Kryvnix_Ransomware_Note { strings: $a = "YOUR FILES HAVE BEEN ENCRYPTED" nocase condition: $a }', 1, '2026-12-15T08:00:00Z'),
('Kryvnix_Encoded_PowerShell', 'Trojan', 'High', 'rule Kryvnix_Encoded_PowerShell { strings: $a = "powershell -enc " nocase condition: $a }', 1, '2026-12-15T08:00:00Z'),
('Kryvnix_Process_Injection_API', 'Trojan', 'Critical', 'rule Kryvnix_Process_Injection_API { strings: $a = "VirtualAllocEx" $b = "WriteProcessMemory" $c = "CreateRemoteThread" condition: all of them }', 1, '2026-12-15T08:00:00Z'),
('Kryvnix_Credential_Dumper', 'Spyware', 'Critical', 'rule Kryvnix_Credential_Dumper { strings: $a = "sekurlsa::logonpasswords" nocase condition: $a }', 1, '2026-12-15T08:00:00Z'),
('Kryvnix_Reverse_Shell', 'Backdoor', 'Critical', 'rule Kryvnix_Reverse_Shell { strings: $a = "/bin/sh -i >& /dev/tcp/" condition: $a }', 1, '2026-12-15T08:00:00Z'),
('Kryvnix_Demo_Signature', 'Trojan', 'High', 'rule Kryvnix_Demo_Signature { strings: $a = "DEMO_MALWARE_SIGNATURE" nocase condition: $a }', 1, '2026-12-15T08:00:00Z');

-- 3. Scan Sessions
INSERT OR IGNORE INTO scan_sessions (id, scan_mode, target_path, files_scanned, threats_found, duration_ms, status, started_at, completed_at) VALUES
('sess_quick_001', 'Quick', 'System Critical Locations', 12480, 0, 42800, 'Completed', '2026-12-16T08:00:00Z', '2026-12-16T08:00:42Z'),
('sess_custom_002', 'Custom', 'C:\Users\Public\Downloads', 1842, 3, 18500, 'Completed', '2026-12-16T06:30:00Z', '2026-12-16T06:30:18Z'),
('sess_full_003', 'Full', 'C:\', 614280, 5, 845000, 'Completed', '2026-12-14T10:00:00Z', '2026-12-14T10:14:05Z');

-- 4. Detections (linked via FK scan_session_id -> scan_sessions.id)
INSERT OR IGNORE INTO detections (id, scan_session_id, file_name, file_path, sha256, threat_name, category, severity, detection_method, heuristic_score, file_size, action_taken, detected_at) VALUES
('det_001', 'sess_custom_002', 'eicar.com', 'C:\Users\Public\Downloads\eicar.com', '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 'EICAR-Test-File', 'Trojan', 'High', 'SHA-256 Signature', 100, 68, 'Quarantined', '2026-12-16T06:30:05Z'),
('det_002', 'sess_custom_002', 'invoice_macro_2025.docm', 'C:\Users\Public\Downloads\invoice_macro_2025.docm', 'd4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456', 'Trojan.Downloader.VBA.Gen', 'Trojan', 'High', 'Archive Deep Scan', 88, 184320, 'Quarantined', '2026-12-16T06:30:10Z'),
('det_003', 'sess_full_003', 'crack_activator_x64.exe', 'C:\Temp\crack_activator_x64.exe', '24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c', 'Ransom.Win32.LockBit.B', 'Ransomware', 'Critical', 'YARA Rule', 96, 2457600, 'Quarantined', '2026-12-14T10:05:12Z'),
('det_004', 'sess_full_003', 'keylog_helper.dll', 'C:\ProgramData\Temp\keylog_helper.dll', '8c5d9e2c8a3b4f7e6a1d0c9b2e4f8a7c6d5e3f1a2b4c6d8e0f1a3b5c7d9e0f12', 'Spyware.Win32.AgentTesla.K', 'Spyware', 'High', 'Heuristic PE', 84, 96256, 'Quarantined', '2026-12-14T10:09:44Z');

-- 5. Quarantine Items
INSERT OR IGNORE INTO quarantine_items (id, original_name, original_path, vault_file_path, threat_name, category, severity, sha256, file_size, nonce_base64, tag_base64, status, quarantined_at) VALUES
('q_001', 'eicar.com', 'C:\Users\Public\Downloads\eicar.com', '', 'EICAR-Test-File', 'Trojan', 'High', '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 68, '', '', 'Quarantined', '2026-12-16T06:30:06Z'),
('q_002', 'crack_activator_x64.exe', 'C:\Temp\crack_activator_x64.exe', '', 'Ransom.Win32.LockBit.B', 'Ransomware', 'Critical', '24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c', 2457600, '', '', 'Quarantined', '2026-12-14T10:05:15Z'),
('q_003', 'keylog_helper.dll', 'C:\ProgramData\Temp\keylog_helper.dll', '', 'Spyware.Win32.AgentTesla.K', 'Spyware', 'High', '8c5d9e2c8a3b4f7e6a1d0c9b2e4f8a7c6d5e3f1a2b4c6d8e0f1a3b5c7d9e0f12', 96256, '', '', 'Quarantined', '2026-12-14T10:09:48Z');

-- 6. Activity Events
INSERT OR IGNORE INTO activity_events (id, event_type, title, description, severity, is_read, created_at) VALUES
('evt_001', 'ScanCompleted', 'Quét nhanh hoàn tất', 'Đã quét 12.480 tệp, không phát hiện mối đe dọa', 'Low', 0, '2026-12-16T08:00:42Z'),
('evt_002', 'MalwareDetected', 'Phát hiện mã độc', 'eicar.com — Đã cách ly thành công bằng AES-256-GCM', 'High', 0, '2026-12-16T06:30:06Z'),
('evt_003', 'DatabaseUpdated', 'Cập nhật cơ sở dữ liệu', 'Cập nhật v2026.12.16 (+20 chữ ký, 6 luật YARA, Ed25519 hợp lệ)', 'Low', 1, '2026-12-15T08:00:00Z');

-- 7. Exclusions
INSERT OR IGNORE INTO exclusions (id, exclusion_type, value, reason, added_at) VALUES
('exc_001', 'Folder', 'C:\Program Files\KryvnixAntivirus', 'Thư mục hệ thống của Kryvnix Antivirus', '2026-12-10T08:00:00Z'),
('exc_002', 'Extension', '.pdb', 'Biểu tượng gỡ lỗi phát triển phần mềm', '2026-12-10T08:00:00Z'),
('exc_003', 'File', 'C:\Windows\System32\notepad.exe', 'Tệp đối chứng sạch có chữ ký Microsoft Authenticode', '2026-12-10T08:00:00Z');

-- 8. Update History
INSERT OR IGNORE INTO update_history (id, version, signatures_added, total_signatures, verified_ed25519, changelog, installed_at) VALUES
('upd_001', 'v2026.12.16', 10, 21, 1, 'Đồng bộ 20 chữ ký SHA-256 + 6 quy tắc YARA xác thực Ed25519.', '2026-12-16T02:00:00Z'),
('upd_002', 'v2025.01.15', 12340, 1482640, 1, 'Bổ sung chữ ký LockBit 3.0, AgentTesla và quy tắc YARA mới.', '2026-12-15T05:00:00Z');
