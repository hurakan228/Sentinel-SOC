import { useEffect, useState } from "react";
import {
  Shield, LayoutDashboard, Activity, Bell, AlertTriangle, Server, Network,
  ClipboardList, ShieldCheck, FileText, GitBranch, Database, Users, Lock,
  Settings, RefreshCw, PanelLeftClose, PanelLeftOpen, ChevronRight, Crosshair,
  ChartNoAxesCombined, Kanban, CircleHelp,
} from "lucide-react";
import { getHealth, getMe, login, logout, getUsers, getAudit, ApiError } from "./services/api";
import type { User, Account, Audit } from "./services/api";
import type { FormEvent } from "react";
import type { HealthResponse } from "./services/api";
import "./App.css";
import AssetsPage from "./pages/AssetsPage";
import ArchitecturePage from "./pages/ArchitecturePage";
import ThreatsPage from "./pages/ThreatsPage";
import RisksPage from "./pages/RisksPage";
import ControlsPage from "./pages/ControlsPage";
import MonitoringPage from "./pages/MonitoringPage";
import EngineeringPage from "./pages/EngineeringPage";
import PlansPage from "./pages/PlansPage";
import RecoveryPage from "./pages/RecoveryPage";
import IncidentsPage from "./pages/IncidentsPage";
import {getMonitoringSummary,getSecurityEvents} from "./services/api";
import type {MonitoringSummary,SecurityEvent} from "./services/api";

const groups = [
  { label: "Operations", items: [
    { name: "Overview", icon: LayoutDashboard },
    { name: "Security events", icon: Activity },
    { name: "Alerts", icon: Bell },
    { name: "Incidents", icon: AlertTriangle },
    { name: "Threat intelligence", icon: Crosshair },
  ] },
  { label: "Management", items: [
    { name: "Assets", icon: Server },
    { name: "Architecture", icon: Network },
    { name: "Risk register", icon: ClipboardList },
    { name: "Controls", icon: ShieldCheck },
    { name: "Compliance", icon: FileText },
    { name: "Maturity & KPIs", icon: ChartNoAxesCombined },
  ] },
  { label: "Engineering", items: [
    { name: "DevSecOps", icon: GitBranch },
    { name: "Backup & recovery", icon: Database },
    { name: "Project board", icon: Kanban },
  ] },
  { label: "System", items: [
    { name: "Users & permissions", icon: Users },
    { name: "Audit logs", icon: Lock },
    { name: "Settings", icon: Settings },
  ] },
];

type Status = "healthy" | "checking" | "unavailable" | "unknown";
type Check = { data: HealthResponse | null; at: Date | null; error: string | null; duration: number | null };
const initial: Check = { data: null, at: null, error: null, duration: null };
const statusNames: Record<Status, string> = { healthy: "Operational", checking: "Checking", unavailable: "Check failed", unknown: "Unknown" };

function StatusLabel({ status }: { status: Status }) {
  return <span className={`status ${status}`}><span className="dot" />{statusNames[status]}</span>;
}

function Workspace({ user, onLogout }: {user: User; onLogout: () => void}) {
  const [page, setPage] = useState("Overview");
  const [exitError, setExitError] = useState("");
  const [exiting, setExiting] = useState(false);
  const canMonitor = user.role !== "viewer";
  const [monitor,setMonitor]=useState<MonitoringSummary|null>(null);
  const [recent,setRecent]=useState<SecurityEvent[]>([]);
  useEffect(()=>{if(!canMonitor)return;let active=true;let timer:number|undefined;async function poll(){try{const [m,e]=await Promise.all([getMonitoringSummary(),getSecurityEvents()]);if(active){setMonitor(m);setRecent(e.slice(0,5));}}catch{if(active){setMonitor(null);setRecent([]);}}finally{if(active)timer=window.setTimeout(poll,10000);}}void poll();return()=>{active=false;window.clearTimeout(timer);};},[canMonitor]);
  const enabled = (name: string) => (canMonitor && ["Security events","Alerts","Incidents"].includes(name)) || name === "Overview" || name === "Assets" || name === "Architecture" || name === "Threat intelligence" || name === "Risk register" || ["Controls", "Compliance", "Maturity & KPIs", "DevSecOps", "Project board"].includes(name) || (user.role === "admin" && ["Users & permissions", "Audit logs", "Backup & recovery"].includes(name));
  async function signOut() {
    setExiting(true); setExitError("");
    try { await logout(); onLogout(); } catch (e) { if (e instanceof ApiError && e.status === 401) onLogout(); else setExitError("Sign-out failed. Retry when the API is available."); } finally { setExiting(false); }
  }
  const [collapsed, setCollapsed] = useState(false);
  const [check, setCheck] = useState<Check>(initial);
  const [refresh, setRefresh] = useState(0);
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    let active = true;
    let controller: AbortController | undefined;
    let timer: number | undefined;
    async function poll() {
      controller = new AbortController();
      const started = performance.now();
      const timeout = window.setTimeout(() => controller?.abort(), 5000);
      if (active) setChecking(true);
      try {
        const data = await getHealth(controller.signal);
        if (active) setCheck({ data, at: new Date(), error: null, duration: Math.round(performance.now() - started) });
      } catch (err) {
        if (active) setCheck({ data: null, at: new Date(), error: err instanceof Error ? err.message : "Health check failed", duration: null });
      } finally {
        window.clearTimeout(timeout);
        if (active) {
          setChecking(false);
          timer = window.setTimeout(poll, 10000);
        }
      }
    }
    void poll();
    return () => { active = false; controller?.abort(); window.clearTimeout(timer); };
  }, [refresh]);

  const api: Status = check.data?.api === "healthy" ? "healthy" : check.error || check.data ? "unavailable" : "checking";
  const db: Status = check.data?.database === "connected" ? "healthy" : check.data ? "unavailable" : check.error ? "unknown" : "checking";
  const overall: Status = api === "healthy" && db === "healthy" ? "healthy" : api === "checking" ? "checking" : "unavailable";
  const services: { name: string; target: string; status: Status; note: string }[] = [
    { name: "Web client", target: "Browser", status: "healthy", note: "Current page rendered" },
    { name: "Backend API", target: "GET /api/health", status: api, note: check.data ? `api: ${check.data.api}` : check.error ? "Request failed" : "Awaiting response" },
    { name: "PostgreSQL", target: "SELECT 1 via API", status: db, note: check.data ? `database: ${check.data.database}` : "Not independently verified" },
  ];

  return (
    <div className={`workspace ${collapsed ? "collapsed" : ""}`}>
      <aside className="sidebar" aria-label="Main navigation">
        <div className="brand"><Shield size={21} strokeWidth={1.8}/><span>Sentinel <b>SOC</b></span></div>
        <nav>
          {groups.map(group => <section className="nav-group" key={group.label}>
            <h2>{group.label}</h2>
            {group.items.map(({ name, icon: Icon }) => <button key={name} className={`nav-item ${name === page ? "selected" : ""}`} disabled={!enabled(name)} onClick={() => setPage(name)} title={enabled(name) ? name : `${name} — unavailable`} aria-label={name} aria-current={name === page ? "page" : undefined}>
              <Icon size={16} strokeWidth={1.7}/><span>{name}</span>
            </button>)}
          </section>)}
        </nav>
        <div className="side-footer"><span className="version">v0.13.0 · local</span><button className="icon-button" onClick={() => setCollapsed(v => !v)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"} title={collapsed ? "Expand sidebar" : "Collapse sidebar"}>{collapsed ? <PanelLeftOpen size={17}/> : <PanelLeftClose size={17}/>}</button></div>
      </aside>
      <div className="content">
        <header className="toolbar">
          <div className="breadcrumb"><span>Workspace</span><ChevronRight size={14}/><strong>{page}</strong></div>
          <div className="toolbar-right"><span className="environment">Local development</span><span className="toolbar-divider"/><StatusLabel status={overall}/><span className="toolbar-divider"/><span className="identity">{user.username} <small>{user.role}</small></span><button className="button" disabled={exiting} onClick={() => void signOut()}>Sign out</button></div>
        </header>
        {exitError && <div className="error-note" role="alert">{exitError}</div>}
        {["DevSecOps","Project board"].includes(page) ? <EngineeringPage key={page} page={page} user={user}/> : ["Security events","Alerts"].includes(page) ? <MonitoringPage key={page} page={page} user={user}/> : page === "Backup & recovery" ? <RecoveryPage/> : page === "Incidents" ? <IncidentsPage user={user}/> : page === "Assets" ? <AssetsPage user={user}/> : page === "Architecture" ? <ArchitecturePage user={user}/> : page === "Threat intelligence" ? <ThreatsPage user={user}/> : page === "Risk register" ? <RisksPage user={user}/> : page === "Maturity & KPIs" ? <><ControlsPage key={page} user={user} page={page}/><PlansPage user={user}/></> : ["Controls", "Compliance"].includes(page) ? <ControlsPage key={page} user={user} page={page}/> : page !== "Overview" ? <AdminPage key={page} page={page}/> : <main>
          <div className="page-heading"><div><h1>Overview</h1><p>System status and security operations</p></div><button className="button" disabled={checking} onClick={() => setRefresh(v => v + 1)}><RefreshCw size={14}/>{checking ? "Checking…" : "Refresh"}</button></div>
          <section className="summary" aria-label="Security metrics">
            {[{name:"Security events",value:monitor?.events},{name:"Open alerts",value:monitor?.open_alerts},{name:"Active incidents",value:monitor?.active_incidents},{name:"Registered risks",value:monitor?.risks}].map(item => <div className="summary-item" key={item.name}><div className="summary-name">{item.name}</div><div className="summary-value">{item.value ?? "—"}</div><div className="small muted">{item.value!==undefined?"Database":canMonitor?"Unavailable":"Restricted"}</div></div>)}
          </section>
          <section className="panel" aria-labelledby="health-title">
            <div className="panel-header"><h2 id="health-title">System health</h2><span className="small muted">Poll interval: 10s</span></div>
            <div className="table-wrap"><table><thead><tr><th>Service</th><th>Health check</th><th>Status</th><th>Result</th></tr></thead><tbody>
              {services.map(s => <tr key={s.name}><td className="service-name">{s.name}</td><td><code>{s.target}</code></td><td><StatusLabel status={s.status}/></td><td className="muted">{s.note}</td></tr>)}
            </tbody></table></div>
            <div className="panel-footer"><span>Last checked: <code>{check.at ? check.at.toISOString().replace("T", " ").slice(0, 19) + " UTC" : "—"}</code></span><span>API round trip: <code>{check.duration === null ? "—" : `${check.duration} ms`}</code></span></div>
            {check.error && <div className="error-note" role="status"><AlertTriangle size={15}/>Health endpoint unavailable: {check.error}. Database status cannot be confirmed.</div>}
          </section>
          <div className="lower-grid">
            <section className="panel" aria-labelledby="events-title"><div className="panel-header"><h2 id="events-title">Recent security events</h2><span className="small muted">Application audit</span></div><div className="table-wrap"><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Source</th><th>Severity</th></tr></thead><tbody>{recent.map(e=><tr key={e.id}><td><code>{new Date(e.occurred_at).toISOString().slice(0,19)}</code></td><td>{e.event}</td><td>{e.source_ip}</td><td>{e.severity}</td></tr>)}{!recent.length&&<tr><td colSpan={4} className="empty">{canMonitor?"No available events":"Restricted"}</td></tr>}</tbody></table></div></section>
            <section className="panel" aria-labelledby="coverage-title"><div className="panel-header"><h2 id="coverage-title">Module status</h2></div><div className="module-row"><span>Health endpoint</span><span className="module-status">Available</span></div><div className="module-row"><span>Asset inventory</span><span className="module-status">Available</span></div>{["Event collection", "Detection engine", "Incident management", "Risk register"].map(name => <div className="module-row" key={name}><span>{name}</span><span className="muted">{"Available"}</span></div>)}</section>
          </div>
          <div className="notice"><CircleHelp size={15}/><span>Local application telemetry only. Incident actions are manually recorded; independent log storage is planned.</span></div>
        </main>}
        <footer><span>Sentinel SOC</span><span>Development build · 0.13.0</span></footer>
      </div>
    </div>
  );
}
function AdminPage({page}: {page: string}) {
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [events, setEvents] = useState<Audit[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    let active = true;
    const work = page === "Users & permissions" ? getUsers().then(rows => {if (active) setAccounts(rows);}) : getAudit().then(rows => {if (active) setEvents(rows);});
    void work.catch(e => {if (active) setError(e instanceof Error ? e.message : "Request failed");}).finally(() => {if (active) setLoading(false);});
    return () => {active = false;};
  }, [page, refresh]);
  function reload() {setLoading(true); setError(""); setRefresh(v => v + 1);}
  return <main><div className="page-heading"><div><h1>{page}</h1><p>{page === "Users & permissions" ? "Local accounts and assigned roles" : "Latest 100 identity and access events"}</p></div><button className="button" onClick={reload} disabled={loading}><RefreshCw size={14}/>Refresh</button></div>
    <section className="panel">{loading ? <div className="empty">Loading…</div> : error ? <div className="error-note" role="alert">{error}</div> : <div className="table-wrap">{page === "Users & permissions" ? <table><thead><tr><th>Username</th><th>Role</th><th>Status</th><th>MFA</th><th>Created (UTC)</th></tr></thead><tbody>{accounts.map(a => <tr key={a.username}><td>{a.username}</td><td><code>{a.role}</code></td><td>{a.active ? "Active" : "Disabled"}</td><td>{a.mfa_enabled ? "Enabled" : a.role === "admin" ? "Required" : "Not enrolled"}</td><td><code>{new Date(a.created_at).toISOString()}</code></td></tr>)}</tbody></table> : <table><thead><tr><th>Time (UTC)</th><th>Actor</th><th>Event</th><th>Source</th><th>Result</th></tr></thead><tbody>{events.map(e => <tr key={e.id}><td><code>{new Date(e.occurred_at).toISOString().slice(0,19)}</code></td><td>{e.actor}</td><td><code>{e.event}</code></td><td><code>{e.source_ip}</code></td><td className={e.result === "success" ? "healthy" : "unavailable"}>{e.result}</td></tr>)}</tbody></table>}</div>}</section>
    <div className="notice">{page === "Users & permissions" ? "Account creation is restricted to the local administration CLI. TOTP is required for administrators; other accounts can enroll via the local CLI." : "Development audit store. Independent tamper-resistant storage and retention enforcement are planned."}</div>
  </main>;
}
function App() {
  const [user, setUser] = useState<User | null>(null);
  const [initializing, setInitializing] = useState(true);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    void getMe().then(u => {if (active) setUser(u);}).catch(e => {if (active && (!(e instanceof ApiError) || e.status !== 401)) setError("Cannot connect to the authentication API.");}).finally(() => {if (active) setInitializing(false);});
    return () => {active = false;};
  }, []);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault(); setBusy(true); setError("");
    try {setUser(await login(username.trim(), password, otp));} catch(e) {setError(e instanceof ApiError ? e.message : "Cannot connect to the authentication API.");} finally {setPassword(""); setOtp(""); setBusy(false);}
  }
  if (user) return <Workspace user={user} onLogout={() => {setUser(null); setPassword(""); setError("");}}/>;
  return <div className="login-shell"><section className="login-panel"><div className="login-brand"><Shield size={22}/><strong>Sentinel <span>SOC</span></strong></div><h1>Sign in</h1><p>Local security workspace</p>{initializing ? <p>Checking session…</p> : <form onSubmit={submit}><label htmlFor="username">Username</label><input id="username" autoComplete="username" required maxLength={64} value={username} onChange={e=>setUsername(e.target.value)}/><label htmlFor="password">Password</label><input id="password" type="password" autoComplete="current-password" required maxLength={256} value={password} onChange={e=>setPassword(e.target.value)}/><label htmlFor="otp">Authentication code (if enrolled)</label><input id="otp" inputMode="numeric" autoComplete="one-time-code" maxLength={6} pattern="[0-9]{6}" value={otp} onChange={e=>setOtp(e.target.value.replace(/[^0-9]/g, ""))}/>{error && <p className="login-error" role="alert">{error}</p>}<button type="submit" className="button login-submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button></form>}<div className="login-footer">Local development · v0.13.0</div></section></div>;
}
export default App;
