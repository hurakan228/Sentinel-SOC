const API_URL = (import.meta.env.VITE_API_URL || "http://localhost:8015").replace(/\/$/, "");

export interface HealthResponse {
  api: string;
  database: string;
}

export async function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  const response = await fetch(`${API_URL}/api/health`, {
    signal,
    cache: "no-store",
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const data: unknown = await response.json();
  if (!data || typeof data !== "object" || !("api" in data) || !("database" in data) || typeof data.api !== "string" || typeof data.database !== "string") {
    throw new Error("Invalid health response");
  }
  return { api: data.api, database: data.database };
}

export type User = { username: string; role: "admin" | "analyst" | "engineer" | "viewer" };
export type Account = User & { active: boolean; created_at: string; mfa_enabled: boolean };
export type Audit = { id: string; occurred_at: string; actor: string; event: string; source_ip: string; result: string; request_id: string };
export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}
async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API_URL}/api${path}`, { ...options, credentials: "include", cache: "no-store", signal: AbortSignal.timeout(10000) });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    const detail: unknown = body?.detail;
    let message = `HTTP ${response.status}`;
    if (typeof detail === "string") {
      message = detail;
    } else if (Array.isArray(detail)) {
      const issues = detail.map((entry: unknown) => {
        if (!entry || typeof entry !== "object") return "";
        const issue = entry as { loc?: unknown; msg?: unknown };
        const path = Array.isArray(issue.loc)
          ? issue.loc.filter(part => part !== "body").map(String).join(".")
          : "";
        return typeof issue.msg === "string" ? `${path ? `${path}: ` : ""}${issue.msg}` : "";
      }).filter(Boolean);
      if (issues.length) message = issues.join("; ");
    }
    throw new ApiError(response.status, message);
  }
  return response.json() as Promise<T>;
}
export const getMe = () => request<User>("/auth/me");
export const login = (username: string, password: string, otp: string) => request<User>("/auth/login", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({username,password,otp})});
export const logout = () => request<{status:string}>("/auth/logout", {method:"POST"});
export const getUsers = () => request<Account[]>("/users");
export const getAudit = () => request<Audit[]>("/audit");

export const categories = ["Hardware", "Operating systems", "Network segments", "Data stores", "Third-party services", "Collaboration tooling"] as const;
export const levels = ["Low", "Medium", "High", "Critical"] as const;
export type AssetInput = { name:string; category:typeof categories[number]; detail:string; owner:string; criticality:typeof levels[number]; impact:string; gap:string; review_date:string|null };
export type Asset = AssetInput & {id:number; archived:boolean; created_at:string; updated_at:string};
export const getAssets = () => request<Asset[]>("/assets");
export const saveAsset = (data:AssetInput,id?:number) => request<Asset>(id === undefined ? "/assets" : `/assets/${id}`, {method:id === undefined ? "POST" : "PUT", headers:{"Content-Type":"application/json"}, body:JSON.stringify(data)});
export const archiveAsset = (id:number) => request<Asset>(`/assets/${id}/archive`,{method:"POST"});

export type Zone = "external" | "edge" | "internal" | "data";
export type ZoneAssignment = {asset_id:number; zone:Zone; updated_at:string};
export const getZoneAssignments = () => request<ZoneAssignment[]>("/architecture/assignments");
export const assignZone = (id:number, zone:Zone|null) => request<{asset_id:number;zone:Zone|null}>(`/architecture/assignments/${id}`,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify({zone})});

export const techniques = [
  ["T1595","Active Scanning"],["T1190","Exploit Public-Facing Application"],["T1566","Phishing"],
  ["T1195","Supply Chain Compromise"],["T1078","Valid Accounts"],["T1110","Brute Force"],
  ["T1068","Exploitation for Privilege Escalation"],["T1021","Remote Services"],
  ["T1213","Data from Information Repositories"],["T1567","Exfiltration Over Web Service"],
  ["T1485","Data Destruction"],["T1486","Data Encrypted for Impact"]
] as const;
export type ThreatInput = {asset_id:number;name:string;technique:typeof techniques[number][0];actor:string;weakness:string;consequence:string;mitigation:string;owner:string;cia:"Confidentiality"|"Integrity"|"Availability"};
export type Threat = ThreatInput & {id:number;archived:boolean;created_at:string;updated_at:string;asset_name:string;asset_archived:boolean;zone:Zone|null};
export const getThreats = () => request<Threat[]>("/threats");
export const saveThreat = (data:ThreatInput,id?:number) => request<ThreatInput & {id:number}>(id===undefined?"/threats":`/threats/${id}`,{method:id===undefined?"POST":"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
export const archiveThreat = (id:number) => request<{id:number}>(`/threats/${id}/archive`,{method:"POST"});

export type RiskInput = {threat_id:number;likelihood:number;financial:number;operational:number;legal:number;reputational:number;safety:number;rationale:string;treatment:string;owner:string;review_date:string};
export type Risk = RiskInput & {id:number;archived:boolean;impact:number;inherent:number;residual:number;band:typeof levels[number];threat_name:string;technique:string;actor:string;weakness:string;consequence:string;asset_id:number;asset_name:string;asset_archived:boolean;threat_archived:boolean;zone:Zone|null};
export const getRisks = () => request<Risk[]>("/risks");
export const saveRisk = (data:RiskInput,id?:number) => request<{id:number}>(id===undefined?"/risks":`/risks/${id}`,{method:id===undefined?"POST":"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
export const archiveRisk = (id:number) => request<{id:number}>(`/risks/${id}/archive`,{method:"POST"});

export const clauses = [["A.5.9","Asset inventory"],["A.5.12","Information classification"],["A.5.18","Access rights"],["A.8.5","Secure authentication"],["A.8.13","Information backup"],["A.8.15","Logging"],["A.8.16","Monitoring activities"],["A.8.24","Cryptography"],["A.8.28","Secure coding"],["A.8.32","Change management"]] as const;
export type ControlInput = {risk_id:number;family:"Confidentiality"|"Integrity"|"Availability";clause:string;name:string;objective:string;scope_in:string;scope_out:string;implementation:string;owner:string;maturity:number;evidence:string;evidence_date:string|null;next_step:string;frequency:string;primary:boolean};
export type Control = ControlInput & {id:number;archived:boolean;risk_archived:boolean;threat_name:string};
export const getControls = () => request<Control[]>("/controls");
export const saveControl = (data:ControlInput,id?:number) => request<{id:number}>(id===undefined?"/controls":`/controls/${id}`,{method:id===undefined?"POST":"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
export const archiveControl = (id:number) => request<{id:number}>(`/controls/${id}/archive`,{method:"POST"});

export type SecurityEvent = Audit & {severity:string};
export type SecurityAlert = {id:number;rule_id:string;title:string;actor:string;severity:string;window_start:string;event_count:number;first_event:string;last_event:string;detected_at:string;owner:string;acknowledged_at:string|null;acknowledged_by:string|null};
export type MonitoringSummary = {events:number;open_alerts:number;risks:number;active_incidents:number};
export const getSecurityEvents = () => request<SecurityEvent[]>("/monitoring/events");
export const getAlerts = () => request<SecurityAlert[]>("/monitoring/alerts");
export const getMonitoringSummary = () => request<MonitoringSummary>("/monitoring/summary");
export const acknowledgeAlert = (id:number) => request<{id:number}>(`/monitoring/alerts/${id}/acknowledge`,{method:"POST"});

export type Incident = {id:number;alert_id:number;title:string;severity:string;actor:string;rule_id:string;detected_at:string;first_event:string;lead:string;responder:string;communicator:string;scenario:string;created_at:string;completed_steps:number;recovered_at:string|null;closed_at:string|null};
export type IncidentInput = {alert_id:number;lead:string;responder:string;communicator:string;scenario:string};
export type IncidentStep = {step:number;note:string;recorded_by:string;recorded_at:string};
export const getIncidents = () => request<Incident[]>("/incidents");
export const createIncident = (data:IncidentInput) => request<{id:number}>("/incidents",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
export const getIncidentTimeline = (id:number) => request<IncidentStep[]>(`/incidents/${id}/timeline`);
export const recordIncidentStep = (id:number,step:number,note:string) => request<{id:number}>(`/incidents/${id}/steps`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({step,note})});

export type RecoveryRecord = {backup_id:string;started_at:string;backup_seconds:number;encrypted_bytes:number;sha256:string;restore_status:"passed"|"failed";restore_seconds:number;counts:Record<string,number>;recorded_at:string};
export const getRecovery = () => request<RecoveryRecord[]>("/recovery");

export type PlanTask = {task:string;tool:string;owner:string;due:string;exit_criterion:string};
export type PlanInput = {control_id:number;target_level:number;design:string;tasks:PlanTask[];operation:string};
export type ImplementationPlan = PlanInput & {baseline_level:number;baseline_evidence:string;updated_at:string};
export type KPIInput = {control_id:number;name:string;source:string;cadence:string;target:number;comparison:">="|"<=";unit:string;consequence:string;owner:string;kind:"Leading"|"Lagging"};
export type KPI = KPIInput & {id:number;value:number|null;evidence:string|null;recorded_by:string|null;recorded_at:string|null};
export const getPlans = () => request<{plans:ImplementationPlan[];kpis:KPI[]}>("/plans");
export const savePlan = (data:PlanInput) => request<{control_id:number}>("/plans",{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
export const createKPI = (data:KPIInput) => request<{id:number}>("/plans/kpis",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
export const recordKPI = (id:number,value:number,evidence:string) => request<{id:number}>(`/plans/kpis/${id}/measurements`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({value,evidence})});

export const boardColumns = ['Backlog','Ready','Doing','Review','Done'] as const;
export const boardLanes = ['Product / BA','Frontend / QA','Backend / Data','Platform / Security'] as const;
export const boardEpics = ['Initial','Repeatable','Defined','Managed','Optimized'] as const;
export type BoardInput = {title:string;owner:string;lane:typeof boardLanes[number];epic:typeof boardEpics[number];status:typeof boardColumns[number];criterion:string;evidence:string};
export type BoardCard = BoardInput & {id:number;updated_at:string};
export type AssignmentInput = {owner:string;failure:string;override:string;evidence:string};
export type PipelineAssignment = AssignmentInput & {key:string;updated_at:string};
export const getEngineering = () => request<{cards:BoardCard[];assignments:PipelineAssignment[]}>("/engineering");
export const saveBoardCard = (body:BoardInput,id?:number) => request<{id:number}>(`/engineering/cards${id===undefined?'':`/${id}`}`,{method:id===undefined?'POST':'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
export const saveAssignment = (key:string,body:AssignmentInput) => request<{key:string}>(`/engineering/assignments/${encodeURIComponent(key)}`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
