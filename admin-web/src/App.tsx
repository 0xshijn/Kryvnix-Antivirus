import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';

const API_BASE = import.meta.env.VITE_API_URL ?? 'http://localhost:8080/api/v1';
const SESSION_KEY = 'kryvnix.session';
const REFRESH_MS = 15000;

interface Device {
  deviceId: string; hostname: string; osVersion: string; agentVersion: string;
  dbVersion: string; realtimeEnabled: boolean; status: string; lastHeartbeat: string;
}
interface Signature {
  id: number; sha256: string; threatName: string; category: string; severity: string; addedAt: string;
}
interface YaraRule {
  id: number; ruleName: string; category: string; severity: string; ruleSource: string; enabled: boolean;
}
interface Detection {
  id: string; deviceId: string; fileName: string; threatName: string; category: string;
  severity: string; detectionMethod: string; actionTaken: string; detectedAt: string;
}
interface AuditLog {
  id: number; actor: string; action: string; details: string; createdAt: string;
}
interface Session { token: string; username: string; role: string; }

type Tab = 'overview' | 'endpoints' | 'signatures' | 'yara' | 'audit';

class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}

function loadSession(): Session | null {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    return raw ? (JSON.parse(raw) as Session) : null;
  } catch { return null; }
}
function saveSession(s: Session | null) {
  try {
    if (s) sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
    else sessionStorage.removeItem(SESSION_KEY);
  } catch { /* ignore */ }
}

const DEMO_DEVICES: Device[] = [
  { deviceId: 'KRV-DESKTOP-MAIN', hostname: 'WORKSTATION-01', osVersion: 'Windows 11 Pro', agentVersion: '2.0.0', dbVersion: 'v2026.11.25', realtimeEnabled: true, status: 'Protected', lastHeartbeat: new Date().toISOString() },
  { deviceId: 'KRV-FINANCE-02', hostname: 'FINANCE-PC-02', osVersion: 'Windows 11 Enterprise', agentVersion: '2.0.0', dbVersion: 'v2026.11.25', realtimeEnabled: true, status: 'Protected', lastHeartbeat: new Date().toISOString() },
  { deviceId: 'KRV-LAB-03', hostname: 'MALWARE-LAB-03', osVersion: 'Windows 10 Pro', agentVersion: '2.0.0', dbVersion: 'v2025.01.15', realtimeEnabled: false, status: 'Attention', lastHeartbeat: new Date().toISOString() },
];
const DEMO_SIGNATURES: Signature[] = [
  { id: 1, sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', threatName: 'EICAR-Test-File', category: 'Trojan', severity: 'High', addedAt: new Date().toISOString() },
  { id: 2, sha256: 'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa', threatName: 'Ransom.Win32.WannaCry.Gen', category: 'Ransomware', severity: 'Critical', addedAt: new Date().toISOString() },
];
const DEMO_YARA: YaraRule[] = [
  { id: 1, ruleName: 'Kryvnix_Ransomware_Note', category: 'Ransomware', severity: 'Critical', ruleSource: 'rule Kryvnix_Ransomware_Note { strings: $a = "YOUR FILES HAVE BEEN ENCRYPTED" condition: $a }', enabled: true },
];
const DEMO_DETECTIONS: Detection[] = [
  { id: '1', deviceId: 'KRV-DESKTOP-MAIN', fileName: 'eicar.com', threatName: 'EICAR-Test-File', category: 'Trojan', severity: 'High', detectionMethod: 'SHA-256 Signature', actionTaken: 'Quarantined', detectedAt: new Date().toISOString() },
];

export default function App() {
  const [session, setSession] = useState<Session | null>(() => loadSession());
  const [demo, setDemo] = useState(false);
  const [tab, setTab] = useState<Tab>('overview');
  const [toast, setToast] = useState<{ msg: string; error: boolean } | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [signatures, setSignatures] = useState<Signature[]>([]);
  const [yaraRules, setYaraRules] = useState<YaraRule[]>([]);
  const [detections, setDetections] = useState<Detection[]>([]);
  const [audits, setAudits] = useState<AuditLog[]>([]);

  // Login state
  const [loginId, setLoginId] = useState('');
  const [loginPwd, setLoginPwd] = useState('');
  const [loginError, setLoginError] = useState('');
  const [loginBusy, setLoginBusy] = useState(false);
  const [backendDown, setBackendDown] = useState(false);

  const [newSha, setNewSha] = useState('');
  const [newThreat, setNewThreat] = useState('');
  const [newCat, setNewCat] = useState('Trojan');
  const [newSev, setNewSev] = useState('High');

  const [yaraName, setYaraName] = useState('');
  const [yaraCat, setYaraCat] = useState('Trojan');
  const [yaraSev, setYaraSev] = useState('High');
  const [yaraSource, setYaraSource] = useState('rule Custom_Malware { strings: $a = "SUSPICIOUS" condition: $a }');

  const toastTimer = useRef<number | undefined>(undefined);
  const notify = (msg: string, error = false) => {
    setToast({ msg, error });
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 4500);
  };

  const logout = useCallback(() => {
    saveSession(null);
    setSession(null);
    setDemo(false);
    setDevices([]); setSignatures([]); setYaraRules([]); setDetections([]); setAudits([]);
  }, []);

  /** Single fetch helper: adds the bearer token, checks res.ok, throws readable errors. */
  const api = useCallback(async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
    const headers: Record<string, string> = { ...(init.headers as Record<string, string> | undefined) };
    if (init.body) headers['Content-Type'] = 'application/json';
    if (session) headers['Authorization'] = `Bearer ${session.token}`;
    let res: Response;
    try {
      res = await fetch(`${API_BASE}${path}`, { ...init, headers });
    } catch {
      throw new ApiError(0, 'Không kết nối được Backend API (localhost:8080).');
    }
    if (res.status === 401) {
      logout();
      throw new ApiError(401, 'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.');
    }
    if (res.status === 403) {
      throw new ApiError(403, 'Bạn không có quyền Quản trị (Admin) để thực hiện thao tác này.');
    }
    if (!res.ok) {
      let detail = `${res.status} ${res.statusText}`;
      try {
        const body = await res.json();
        if (body?.error) detail = body.error;
      } catch { /* non-JSON body */ }
      throw new ApiError(res.status, `Yêu cầu thất bại: ${detail}`);
    }
    return (res.status === 204 ? undefined : await res.json()) as T;
  }, [session, logout]);

  const loadAll = useCallback(async (silent = false) => {
    if (demo) {
      setDevices(DEMO_DEVICES); setSignatures(DEMO_SIGNATURES); setYaraRules(DEMO_YARA);
      setDetections(DEMO_DETECTIONS); setAudits([]);
      return;
    }
    if (!session) return;
    try {
      const [d, s, y, det, au] = await Promise.all([
        api<Device[]>('/devices'),
        api<Signature[]>('/signatures'),
        api<YaraRule[]>('/yara'),
        api<Detection[]>('/detections'),
        api<AuditLog[]>('/audit'),
      ]);
      setDevices(d); setSignatures(s); setYaraRules(y); setDetections(det); setAudits(au);
    } catch (e) {
      if (!silent && !(e instanceof ApiError && e.status === 401)) notify((e as Error).message, true);
    }
  }, [api, demo, session]);

  // Initial load + auto-refresh every 15 s while logged in.
  useEffect(() => {
    if (!session && !demo) return;
    void loadAll(true);
    if (demo) return;
    const timer = window.setInterval(() => { void loadAll(true); }, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [session, demo, loadAll]);

  // Probe backend on the login screen so we can offer the offline demo explicitly.
  useEffect(() => {
    if (session || demo) return;
    let cancelled = false;
    fetch(`${API_BASE}/health`)
      .then(r => { if (!cancelled) setBackendDown(!r.ok); })
      .catch(() => { if (!cancelled) setBackendDown(true); });
    return () => { cancelled = true; };
  }, [session, demo]);

  const doLogin = async (e: FormEvent) => {
    e.preventDefault();
    setLoginError('');
    setLoginBusy(true);
    try {
      const res = await fetch(`${API_BASE}/auth/login`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ usernameOrEmail: loginId.trim(), password: loginPwd }),
      });
      if (res.status === 401) { setLoginError('Sai tên đăng nhập/email hoặc mật khẩu.'); return; }
      if (!res.ok) { setLoginError(`Đăng nhập thất bại (${res.status}).`); return; }
      const body = await res.json() as { token: string; user: { username: string; role: string } };
      const s: Session = { token: body.token, username: body.user.username, role: body.user.role };
      saveSession(s);
      setSession(s);
      setBackendDown(false);
      setLoginPwd('');
    } catch {
      setBackendDown(true);
      setLoginError('Không kết nối được Backend API (localhost:8080).');
    } finally {
      setLoginBusy(false);
    }
  };

  const guardDemo = () => {
    if (demo) { notify('Chế độ ngoại tuyến chỉ cho phép xem — không thể thay đổi dữ liệu.', true); return true; }
    return false;
  };

  const runMutation = async (action: () => Promise<unknown>, okMsg: string) => {
    if (guardDemo()) return false;
    try {
      await action();
      notify(okMsg);
      await loadAll(true);
      return true;
    } catch (e) {
      notify((e as Error).message, true);
      return false;
    }
  };

  const triggerRemoteScan = (deviceId: string) =>
    runMutation(
      () => api(`/devices/${encodeURIComponent(deviceId)}/remote-scan`, { method: 'POST', body: JSON.stringify({ mode: 'Quick' }) }),
      `Đã gửi lệnh Quét nhanh từ xa tới ${deviceId}`);

  const addSignature = async () => {
    if (!newSha.trim() || !newThreat.trim()) return;
    const ok = await runMutation(
      () => api('/signatures', { method: 'POST', body: JSON.stringify({ sha256: newSha.trim(), threatName: newThreat.trim(), category: newCat, severity: newSev }) }),
      'Đã thêm chữ ký mã độc mới vào CSDL trung tâm.');
    if (ok) { setNewSha(''); setNewThreat(''); }
  };

  const deleteSignature = (id: number) =>
    runMutation(() => api(`/signatures/${id}`, { method: 'DELETE' }), 'Đã xóa chữ ký.');

  const addYara = async () => {
    if (!yaraName.trim() || !yaraSource.trim()) return;
    const ok = await runMutation(
      () => api('/yara', { method: 'POST', body: JSON.stringify({ ruleName: yaraName.trim(), category: yaraCat, severity: yaraSev, ruleSource: yaraSource }) }),
      'Đã thêm quy tắc YARA mới.');
    if (ok) setYaraName('');
  };

  const toggleYara = (id: number) =>
    runMutation(() => api(`/yara/${id}/toggle`, { method: 'PATCH' }), 'Đã đổi trạng thái quy tắc YARA.');

  const deleteYara = (id: number) =>
    runMutation(() => api(`/yara/${id}`, { method: 'DELETE' }), 'Đã xóa quy tắc YARA.');

  const exportReport = () => {
    const report = { exportedAt: new Date().toISOString(), devices, detections, signatures, yaraRules, audit: audits };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = 'kryvnix-fleet-report.json'; a.click();
    URL.revokeObjectURL(url);
  };

  // ==================== LOGIN SCREEN ====================
  if (!session && !demo) {
    return (
      <div style={{ minHeight: '100vh', display: 'grid', placeItems: 'center', padding: 20 }}>
        <form className="card" style={{ width: 380, display: 'grid', gap: 12 }} onSubmit={e => void doLogin(e)}>
          <div className="brand" style={{ padding: 0 }}>
            <div className="brand-shield">K</div>
            <div>
              <div style={{ fontWeight: 700, fontSize: 16 }}>Kryvnix Console</div>
              <div style={{ fontSize: 11, color: '#64748b' }}>Đăng nhập quản trị</div>
            </div>
          </div>
          <input className="input" placeholder="Tên đăng nhập hoặc email" autoComplete="username"
            value={loginId} onChange={e => setLoginId(e.target.value)} />
          <input className="input" type="password" placeholder="Mật khẩu" autoComplete="current-password"
            value={loginPwd} onChange={e => setLoginPwd(e.target.value)} />
          {loginError && (
            <div style={{ padding: '8px 12px', borderRadius: 10, background: '#361821', border: '1px solid #6b2435', color: '#fca5a5', fontSize: 13 }}>
              {loginError}
            </div>
          )}
          <button className="btn btn-primary" type="submit" disabled={loginBusy || !loginId.trim() || !loginPwd}>
            {loginBusy ? 'Đang đăng nhập...' : 'Đăng nhập'}
          </button>
          {backendDown && (
            <button className="btn" type="button" onClick={() => setDemo(true)}>Xem bản demo ngoại tuyến</button>
          )}
        </form>
      </div>
    );
  }

  const isAdmin = demo || session?.role === 'Admin';

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-shield">K</div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 16 }}>Kryvnix Console</div>
            <div style={{ fontSize: 11, color: '#64748b' }}>Enterprise Admin v2.0</div>
          </div>
        </div>
        <button className={`nav-btn ${tab === 'overview' ? 'active' : ''}`} onClick={() => setTab('overview')}>Tổng quan hệ thống</button>
        <button className={`nav-btn ${tab === 'endpoints' ? 'active' : ''}`} onClick={() => setTab('endpoints')}>Quản lý máy trạm</button>
        <button className={`nav-btn ${tab === 'signatures' ? 'active' : ''}`} onClick={() => setTab('signatures')}>CSDL Chữ ký SHA-256</button>
        <button className={`nav-btn ${tab === 'yara' ? 'active' : ''}`} onClick={() => setTab('yara')}>Quản lý luật YARA</button>
        <button className={`nav-btn ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>Nhật ký kiểm toán</button>
        <div style={{ marginTop: 'auto', padding: 12, borderRadius: 12, background: '#112228', border: '1px solid #1e3d36', fontSize: 12 }}>
          <div style={{ fontWeight: 600 }}>Backend API (8080)</div>
          <div style={{ color: demo ? '#fbbf24' : '#4ade80', marginTop: 4 }}>
            {demo ? '● Chế độ xem trước ngoại tuyến' : '● Đang kết nối trực tiếp'}
          </div>
          <div style={{ marginTop: 10, color: '#cbd5e1' }}>
            {demo ? 'Dữ liệu demo (chỉ xem)' : <>Đăng nhập: <b>{session?.username}</b> ({session?.role})</>}
          </div>
          <button className="btn" style={{ marginTop: 8, width: '100%' }} onClick={logout}>
            {demo ? 'Thoát bản demo' : 'Đăng xuất'}
          </button>
        </div>
      </aside>

      <main className="main">
        <div className="header">
          <div>
            <h1 style={{ fontSize: 22 }}>Kryvnix Antivirus — Central Security Dashboard</h1>
            <p style={{ color: '#94a3b8', fontSize: 13, marginTop: 3 }}>Giám sát đa thiết bị, quản trị chữ ký Ed25519, luật YARA & điều khiển quét từ xa</p>
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <button className="btn" onClick={() => void loadAll()}>Làm mới dữ liệu</button>
            <button className="btn btn-primary" onClick={exportReport}>Xuất báo cáo JSON</button>
          </div>
        </div>

        {toast && (
          <div style={{
            marginBottom: 14, padding: '10px 14px', borderRadius: 10, fontSize: 13,
            background: toast.error ? '#361821' : '#133628',
            border: `1px solid ${toast.error ? '#ef4444' : '#22c55e'}`,
            color: toast.error ? '#fca5a5' : '#86efac',
          }}>
            {toast.msg}
          </div>
        )}
        {!isAdmin && (
          <div style={{ marginBottom: 14, padding: '10px 14px', borderRadius: 10, fontSize: 13, background: '#342714', border: '1px solid #66491d', color: '#fbbf24' }}>
            Tài khoản của bạn có vai trò {session?.role}: chỉ được xem dữ liệu. Các thao tác thay đổi yêu cầu quyền Admin.
          </div>
        )}

        {tab === 'overview' && (
          <>
            <div className="grid-4">
              <div className="card">
                <div style={{ color: '#94a3b8', fontSize: 12.5 }}>Máy trạm đang quản lý</div>
                <div className="stat-value" style={{ color: '#38bdf8' }}>{devices.length}</div>
              </div>
              <div className="card">
                <div style={{ color: '#94a3b8', fontSize: 12.5 }}>Mối đe dọa báo cáo</div>
                <div className="stat-value" style={{ color: '#f87171' }}>{detections.length}</div>
              </div>
              <div className="card">
                <div style={{ color: '#94a3b8', fontSize: 12.5 }}>Chữ ký SHA-256 trung tâm</div>
                <div className="stat-value" style={{ color: '#4ade80' }}>{signatures.length}</div>
              </div>
              <div className="card">
                <div style={{ color: '#94a3b8', fontSize: 12.5 }}>Quy tắc YARA hoạt động</div>
                <div className="stat-value" style={{ color: '#fbbf24' }}>{yaraRules.filter(y => y.enabled).length}</div>
              </div>
            </div>

            <div className="card">
              <h3 style={{ fontSize: 16 }}>Cảnh báo phát hiện mã độc gần đây</h3>
              <table>
                <thead>
                  <tr><th>Thiết bị</th><th>Tệp tin</th><th>Mối đe dọa</th><th>Phương thức</th><th>Hành động</th></tr>
                </thead>
                <tbody>
                  {detections.map(d => (
                    <tr key={d.id}>
                      <td>{d.deviceId}</td>
                      <td>{d.fileName}</td>
                      <td><span className="badge badge-red">{d.threatName}</span></td>
                      <td><span className="badge badge-blue">{d.detectionMethod}</span></td>
                      <td><span className="badge badge-green">{d.actionTaken}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === 'endpoints' && (
          <div className="card">
            <h3 style={{ fontSize: 16 }}>Danh sách thiết bị Windows Endpoint</h3>
            <table>
              <thead>
                <tr><th>Device ID</th><th>Hostname</th><th>Hệ điều hành</th><th>CSDL</th><th>Trạng thái</th><th>Điều khiển</th></tr>
              </thead>
              <tbody>
                {devices.map(dev => (
                  <tr key={dev.deviceId}>
                    <td style={{ fontFamily: 'Consolas, monospace' }}>{dev.deviceId}</td>
                    <td>{dev.hostname}</td>
                    <td>{dev.osVersion}</td>
                    <td>{dev.dbVersion}</td>
                    <td><span className={`badge ${dev.realtimeEnabled ? 'badge-green' : 'badge-amber'}`}>{dev.status}</span></td>
                    <td><button className="btn btn-primary" onClick={() => void triggerRemoteScan(dev.deviceId)}>Quét từ xa</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'signatures' && (
          <div className="card">
            <h3 style={{ fontSize: 16, marginBottom: 12 }}>Quản lý CSDL chữ ký mã độc (SHA-256)</h3>
            <div className="form-row">
              <input className="input" placeholder="SHA-256 (64 ký tự hex)" value={newSha} onChange={e => setNewSha(e.target.value)} />
              <input className="input" placeholder="Tên mối đe dọa (vd: Trojan.Win64.Test)" value={newThreat} onChange={e => setNewThreat(e.target.value)} />
              <select className="input" value={newCat} onChange={e => setNewCat(e.target.value)}>
                <option>Trojan</option><option>Ransomware</option><option>Spyware</option><option>Worm</option><option>Backdoor</option><option>Adware</option><option>Other</option>
              </select>
              <select className="input" value={newSev} onChange={e => setNewSev(e.target.value)}>
                <option>Critical</option><option>High</option><option>Medium</option><option>Low</option>
              </select>
              <button className="btn btn-primary" onClick={() => void addSignature()}>+ Thêm</button>
            </div>
            <table>
              <thead><tr><th>Tên mã độc</th><th>Loại</th><th>Mức độ</th><th>SHA-256</th><th></th></tr></thead>
              <tbody>
                {signatures.map(s => (
                  <tr key={s.id}>
                    <td>{s.threatName}</td>
                    <td>{s.category}</td>
                    <td><span className="badge badge-red">{s.severity}</span></td>
                    <td style={{ fontFamily: 'Consolas, monospace', fontSize: 12 }}>{s.sha256.slice(0, 28)}...</td>
                    <td><button className="btn btn-danger" onClick={() => void deleteSignature(s.id)}>Xóa</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'yara' && (
          <div className="card">
            <h3 style={{ fontSize: 16, marginBottom: 12 }}>Quản lý quy tắc YARA</h3>
            <div style={{ display: 'grid', gap: 10, marginBottom: 16 }}>
              <input className="input" placeholder="Tên quy tắc YARA (vd: Kryvnix_Stealer_Strings)" value={yaraName} onChange={e => setYaraName(e.target.value)} />
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <select className="input" value={yaraCat} onChange={e => setYaraCat(e.target.value)}>
                  <option>Trojan</option><option>Ransomware</option><option>Spyware</option><option>Worm</option><option>Backdoor</option><option>Adware</option><option>Other</option>
                </select>
                <select className="input" value={yaraSev} onChange={e => setYaraSev(e.target.value)}>
                  <option>Critical</option><option>High</option><option>Medium</option><option>Low</option>
                </select>
              </div>
              <textarea className="input" rows={3} value={yaraSource} onChange={e => setYaraSource(e.target.value)} style={{ fontFamily: 'Consolas, monospace' }} />
              <div><button className="btn btn-primary" onClick={() => void addYara()}>+ Thêm luật YARA</button></div>
            </div>
            <table>
              <thead><tr><th>Quy tắc</th><th>Loại</th><th>Mức độ</th><th>Trạng thái</th><th>Thao tác</th></tr></thead>
              <tbody>
                {yaraRules.map(r => (
                  <tr key={r.id}>
                    <td style={{ fontWeight: 600 }}>{r.ruleName}</td>
                    <td>{r.category}</td>
                    <td><span className="badge badge-red">{r.severity}</span></td>
                    <td><span className={`badge ${r.enabled ? 'badge-green' : 'badge-amber'}`}>{r.enabled ? 'Đang bật' : 'Tạm tắt'}</span></td>
                    <td style={{ display: 'flex', gap: 8 }}>
                      <button className="btn" onClick={() => void toggleYara(r.id)}>Bật / Tắt</button>
                      <button className="btn btn-danger" onClick={() => void deleteYara(r.id)}>Xóa</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'audit' && (
          <div className="card">
            <h3 style={{ fontSize: 16 }}>Nhật ký kiểm toán (Audit Logs)</h3>
            <table>
              <thead><tr><th>Tác nhân</th><th>Hành động</th><th>Chi tiết</th><th>Thời gian</th></tr></thead>
              <tbody>
                {audits.map(a => (
                  <tr key={a.id}>
                    <td>{a.actor}</td>
                    <td><span className="badge badge-blue">{a.action}</span></td>
                    <td>{a.details}</td>
                    <td style={{ color: '#94a3b8' }}>{new Date(a.createdAt).toLocaleString('vi-VN')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </main>
    </div>
  );
}
