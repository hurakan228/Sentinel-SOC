import {useEffect,useState} from "react";
import {RefreshCw, Monitor, Network, Server, Database, ArrowRight, AlertTriangle} from "lucide-react";
import {getAssets,getZoneAssignments,assignZone,getHealth} from "../services/api";
import type {Asset,User,Zone,ZoneAssignment} from "../services/api";
import "./ArchitecturePage.css";

const zones = [
  {id:"external", title:"Client / external", icon:Monitor, component:"Web browser", detail:"React UI · https://localhost:8443", boundary:"TLS, Secure session cookie, origin checks", note:"Local client only; no public deployment."},
  {id:"edge",title:"Edge / DMZ",icon:Network,component:"Caddy HTTPS gateway",detail:"127.0.0.1:8443 → gateway:8443",boundary:"Edge and internal application networks; reverse proxy",note:"Local CA TLS termination. No WAF or independently secured enterprise DMZ."},
  {id:"internal",title:"Application / internal",icon:Server,component:"FastAPI backend",detail:"Docker service · authentication and RBAC",boundary:"Backend bridges application and restricted data networks",note:"No published API port. Internal service traffic is HTTP."},
  {id:"data",title:"Data / restricted",icon:Database,component:"PostgreSQL 16",detail:"database:5432 · named volume",boundary:"No published database host port",note:"Restricted data network. Audit records still share this database."},
] as const;

export default function ArchitecturePage({user}:{user:User}) {
  const [assets,setAssets]=useState<Asset[]>([]);
  const [assignments,setAssignments]=useState<ZoneAssignment[]>([]);
  const [error,setError]=useState("");
  const [loading,setLoading]=useState(true);
  const [online,setOnline]=useState<boolean|null>(null);
  const [pending,setPending]=useState<number|null>(null);
  const [revision,setRevision]=useState(0);
  const canWrite=user.role==="admin"||user.role==="engineer";
  useEffect(()=>{
    let live=true;
    void Promise.all([getAssets(),getZoneAssignments()]).then(([a,z])=>{if(live){setAssets(a.filter(v=>!v.archived));setAssignments(z);setError("");}}).catch(e=>{if(live)setError(e instanceof Error?e.message:"Load failed");}).finally(()=>{if(live)setLoading(false);});
    const controller=new AbortController();
    const timer=window.setTimeout(()=>controller.abort(),5000);
    void getHealth(controller.signal).then(h=>{if(live)setOnline(h.api==="healthy"&&h.database==="connected");}).catch(()=>{if(live)setOnline(false);}).finally(()=>window.clearTimeout(timer));
    return ()=>{live=false;controller.abort();window.clearTimeout(timer);};
  },[revision]);
  async function change(id:number,zone:Zone|null){
    setPending(id);setError("");
    try{await assignZone(id,zone);setAssignments(await getZoneAssignments());}catch(e){setError(e instanceof Error?e.message:"Assignment failed");}finally{setPending(null);}
  }
  const assigned=assets.filter(a=>assignments.some(z=>z.asset_id===a.id)).length;
  return <main className="architecture-page">
    <div className="page-heading"><div><h1>Architecture</h1><p>Week 4 · System blueprint and trust boundaries</p></div><button className="button" disabled={loading||pending!==null} onClick={()=>{setLoading(true);setRevision(v=>v+1);}}><RefreshCw size={14}/>Refresh</button></div>
    {error&&<div className="error-note" role="alert">{error}</div>}
    <section className="panel arch-summary"><div><span className="muted">Environment</span><strong>Local development</strong></div><div><span className="muted">Logical security zones</span><strong>4</strong></div><div><span className="muted">Inventory mapped</span><strong>{loading?"—":`${assigned}/${assets.length}`}</strong></div><div><span className="muted">API / DB health</span><strong className={online===true?"healthy":""}>{online===null?"Checking":online?"Operational":"Check failed"}</strong></div></section>
    <section className="panel arch-panel"><div className="panel-head"><h2>Logical deployment diagram</h2><span className="muted">Documented topology · not network discovery</span></div><div className="arch-flow">{zones.map((z,i)=><div className="arch-step" key={z.id}><div className="arch-zone"><div className="arch-zone-title"><span className="muted">0{i+1}</span><b>{z.title}</b></div><div className="arch-component"><z.icon size={22}/><strong>{z.component}</strong><code>{z.detail}</code></div><div className="arch-zone-note">{z.note}</div><div className="arch-linked"><span className="muted">Linked assets</span>{assets.filter(a=>assignments.some(x=>x.asset_id===a.id&&x.zone===z.id)).map(a=><div key={a.id}><code>A-{String(a.id).padStart(3,"0")}</code> {a.name}</div>)}</div></div>{i<zones.length-1&&<div className="arch-arrow"><ArrowRight size={19}/></div>}</div>)}</div><div className="arch-caveat"><AlertTriangle size={16}/> Three Docker networks support four logical zones. This is local segmentation, not an independently secured enterprise DMZ. Internal traffic is not encrypted.</div></section>
    <section className="panel arch-panel"><div className="panel-head"><h2>Trust boundaries</h2></div><div className="table-wrap"><table><thead><tr><th>Boundary</th><th>Permitted connection</th><th>Current design / limitation</th></tr></thead><tbody>{zones.slice(0,3).map((z,i)=><tr key={z.id}><td>{z.title} → {zones[i+1].title}</td><td>{i===0?"HTTPS localhost:8443":i===1?"TCP container port 8000":"PostgreSQL TCP 5432"}</td><td>{z.boundary}</td></tr>)}<tr><td>External → Data</td><td>No published port</td><td>Database is attached only to the internal data network; gateway is not a member.</td></tr></tbody></table></div></section>
    <section className="panel arch-panel"><div className="panel-head"><h2>Asset-to-zone mapping</h2><span className="muted">{canWrite?"Changes saved and audited":"Read-only"}</span></div>{loading?<div className="empty">Loading…</div>:<div className="table-wrap"><table><thead><tr><th>Asset</th><th>Category</th><th>Owner</th><th>Primary zone</th></tr></thead><tbody>{assets.map(a=><tr key={a.id}><td><code>A-{String(a.id).padStart(3,"0")}</code> · {a.name}</td><td>{a.category}</td><td>{a.owner}</td><td><select aria-label={`Zone for ${a.name}`} disabled={!canWrite||pending!==null} value={assignments.find(z=>z.asset_id===a.id)?.zone||""} onChange={e=>void change(a.id,(e.target.value||null) as Zone|null)}><option value="">Unassigned</option>{zones.map(z=><option key={z.id} value={z.id}>{z.title}</option>)}</select></td></tr>)}{assets.length===0&&<tr><td colSpan={4} className="empty">No active assets. Register assets first.</td></tr>}</tbody></table></div>}</section>
    <p className="notice">Map each asset to its primary logical zone. This mapping does not modify firewall or network settings.</p>
  </main>;
}
