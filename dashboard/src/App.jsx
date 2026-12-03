import React, { useCallback, useEffect, useState } from "react";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api, setAdminKey } from "./api.js";
import Siem from "./Siem.jsx";

const fmtTime = (t) => new Date(t * 1000).toLocaleString([], { hour: "2-digit", minute: "2-digit", month: "short", day: "numeric" });
const hhmm = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

function useData(loader, deps = [], interval = 5000) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { setData(await loader()); setError(""); } catch (e) { setError(e.message); }
  }, deps); // eslint-disable-line
  useEffect(() => { load(); const id = setInterval(load, interval); return () => clearInterval(id); }, [load, interval]);
  return { data, error, reload: load };
}

const Badge = ({ value }) => <span className={`badge ${value}`}>{value}</span>;

function Stat({ label, value, tone }) {
  return (<div className={`stat ${tone || ""}`}><div className="stat-v">{value}</div><div className="stat-l">{label}</div></div>);
}

function Overview() {
  const [hours, setHours] = useState(24);
  const { data, error } = useData(() => api.stats(hours), [hours]);
  const clients = useData(() => api.clients(), []);
  if (error) return <p className="err">{error}</p>;
  if (!data) return <p>Loading…</p>;
  const t = data.totals;
  return (
    <>
      <div className="row between">
        <h2>Overview</h2>
        <select value={hours} onChange={(e) => setHours(+e.target.value)}>
          {[1, 6, 24, 72, 168].map((h) => <option key={h} value={h}>Last {h}h</option>)}
        </select>
      </div>
      <div className="stats">
        <Stat label="Requests" value={t.requests} />
        <Stat label="Blocked" value={t.blocked} tone="bad" />
        <Stat label="Redacted" value={t.redacted} tone="warn" />
        <Stat label="Throttled" value={t.throttled} />
        <Stat label="Clients" value={t.clients} />
        <Stat label="Latency p50 / p95" value={`${t.p50_ms} / ${t.p95_ms} ms`} />
        <Stat label="Open alerts" value={t.open_alerts} tone={t.open_alerts ? "bad" : ""} />
        <Stat label="Pending incidents" value={t.pending_incidents} tone={t.pending_incidents ? "warn" : ""} />
      </div>
      <div className="grid2">
        <div className="card">
          <h3>Traffic by action</h3>
          <ResponsiveContainer width="100%" height={260}>
            <AreaChart data={data.series}>
              <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
              <XAxis dataKey="t" tickFormatter={hhmm} minTickGap={30} />
              <YAxis allowDecimals={false} />
              <Tooltip labelFormatter={fmtTime} />
              <Legend />
              <Area type="monotone" dataKey="allow" stackId="1" stroke="#2e9e6b" fill="#2e9e6b" fillOpacity={0.5} />
              <Area type="monotone" dataKey="redact" stackId="1" stroke="#d99a1f" fill="#d99a1f" fillOpacity={0.6} />
              <Area type="monotone" dataKey="block" stackId="1" stroke="#d6453d" fill="#d6453d" fillOpacity={0.7} />
              <Area type="monotone" dataKey="throttle" stackId="1" stroke="#7a7f8a" fill="#7a7f8a" fillOpacity={0.6} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div className="card">
          <h3>Top triggered rules</h3>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={data.top_rules} layout="vertical" margin={{ left: 40 }}>
              <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
              <XAxis type="number" allowDecimals={false} />
              <YAxis type="category" dataKey="rule" width={150} />
              <Tooltip />
              <Bar dataKey="count" fill="#4f6df5" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
      <div className="card">
        <h3>Riskiest clients</h3>
        <table>
          <thead><tr><th>Client</th><th>Requests</th><th>Blocks</th><th>Risk</th></tr></thead>
          <tbody>
            {(clients.data || []).slice(0, 8).map((c) => (
              <tr key={c.client_id}><td>{c.client_id}</td><td>{c.n}</td><td>{c.blocks}</td>
                <td><div className="bar"><div style={{ width: `${c.risk * 100}%` }} className={c.risk > 0.6 ? "hi" : ""} /></div> {c.risk}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function Alerts({ onOpenIncident }) {
  const { data, error, reload } = useData(() => api.alerts(), []);
  const [msg, setMsg] = useState("");
  const investigate = async (id) => {
    const r = await api.investigate(id);
    onOpenIncident(r.incident_id);
  };
  const runAnomaly = async () => {
    const r = await api.runAnomaly();
    setMsg(r.status === "ok" ? `Scanned ${r.windows} windows, ${r.flagged} flagged, ${r.new_alerts.length} new alerts`
      : `Not enough data yet (${r.windows} windows, need 30). Run scripts/simulate_traffic.py for demo data.`);
    reload();
  };
  if (error) return <p className="err">{error}</p>;
  return (
    <>
      <div className="row between"><h2>Alerts</h2><button onClick={runAnomaly}>Run anomaly detection</button></div>
      {msg && <p className="note">{msg}</p>}
      <div className="card">
        <table>
          <thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Client</th><th>Title</th><th>Status</th><th /></tr></thead>
          <tbody>
            {(data || []).map((a) => (
              <tr key={a.id}>
                <td>{fmtTime(a.ts)}</td><td><Badge value={a.severity} /></td><td>{a.type}</td>
                <td>{a.client_id}</td><td>{a.title}</td><td>{a.status}</td>
                <td><button onClick={() => investigate(a.id)}>{a.status === "investigated" ? "View incident" : "Investigate"}</button></td>
              </tr>
            ))}
            {data && !data.length && <tr><td colSpan="7" className="muted">No alerts yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}

function Incidents({ selectedId, setSelectedId }) {
  const { data, error, reload } = useData(() => api.incidents(), []);
  const [err, setErr] = useState("");
  const list = data || [];
  const sel = list.find((i) => i.id === selectedId) || list[0];
  const act = async (fn) => { try { await fn(sel.id); setErr(""); reload(); } catch (e) { setErr(e.message); } };
  if (error) return <p className="err">{error}</p>;
  return (
    <>
      <h2>Incidents</h2>
      <div className="grid-inc">
        <div className="card list">
          {list.map((i) => (
            <div key={i.id} className={`item ${sel && sel.id === i.id ? "active" : ""}`} onClick={() => setSelectedId(i.id)}>
              <div><Badge value={i.severity} /> #{i.id}</div>
              <div className="small">{i.title}</div>
              <div className="small muted">{i.status} · {fmtTime(i.ts)}</div>
            </div>
          ))}
          {!list.length && <p className="muted">No incidents yet. Open an alert and click Investigate.</p>}
        </div>
        <div className="card">
          {sel ? (
            <>
              <div className="row between">
                <div><Badge value={sel.severity} /> <b>{sel.status}</b></div>
                {sel.status === "pending_approval" && (
                  <div className="row">
                    <button className="danger" onClick={() => act(api.approve)}>Approve &amp; execute</button>
                    <button onClick={() => act(api.reject)}>Reject</button>
                  </div>
                )}
              </div>
              {err && <p className="err">{err}</p>}
              <pre className="report">{sel.report_md}</pre>
            </>
          ) : <p className="muted">Select an incident.</p>}
        </div>
      </div>
    </>
  );
}

function Logs() {
  const { data, error } = useData(() => api.logs(), [], 3000);
  const blocks = useData(() => api.blocklist(), []);
  if (error) return <p className="err">{error}</p>;
  return (
    <>
      <h2>Live requests</h2>
      {blocks.data && blocks.data.length > 0 && (
        <div className="card">
          <h3>Active restrictions</h3>
          {blocks.data.map((b) => (
            <div key={b.client_id + b.kind} className="row between small">
              <span><b>{b.client_id}</b> — {b.kind} ({b.reason})</span>
              <button onClick={async () => { await api.unblock(b.client_id); blocks.reload(); }}>Remove</button>
            </div>
          ))}
        </div>
      )}
      <div className="card">
        <table>
          <thead><tr><th>Time</th><th>Client</th><th>Action</th><th>Risk</th><th>Rules</th><th>Response</th><th>ms</th></tr></thead>
          <tbody>
            {(data || []).map((r) => (
              <tr key={r.id}>
                <td>{hhmm(r.ts)}</td><td>{r.client_id}</td><td><Badge value={r.action} /></td>
                <td>{(r.risk_score ?? 0).toFixed(2)}</td><td className="small">{r.rules}</td>
                <td className="small">{r.response_action !== "allow" ? `${r.response_action}: ${r.response_rules}` : ""}</td>
                <td>{r.latency_ms ? r.latency_ms.toFixed(1) : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

export default function App() {
  const [tab, setTab] = useState("overview");
  const [incidentId, setIncidentId] = useState(null);
  const [key, setKey] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [user, setUser] = useState(null);
  const [authErr, setAuthErr] = useState("");
  const [ver, setVer] = useState(0);
  const openIncident = (id) => { setIncidentId(id); setTab("incidents"); };
  const tabs = ["overview", "alerts", "incidents", "siem", "logs"];

  const signIn = async (e) => {
    e.preventDefault();
    try {
      const res = await api.login(email, password, "kashish-aegisai");
      setUser(res.user);
      setPassword("");
      setAuthErr("");
      setVer((v) => v + 1);
    } catch (err) {
      setAuthErr(err.message);
    }
  };

  const signOut = async () => {
    await api.logout();
    setUser(null);
    setVer((v) => v + 1);
  };

  return (
    <div className="app">
      <header>
        <div className="logo">🛡️ AegisAI</div>
        <nav>{tabs.map((t) => <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>{t === "siem" ? "SIEM / SOC" : t}</button>)}</nav>
        {user ? (
          <div className="row small">
            <span><b>{user.email}</b> ({user.role} · {user.org_slug})</span>
            <button onClick={signOut}>Sign out</button>
          </div>
        ) : (
          <form className="row" onSubmit={signIn}>
            <input type="email" placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} />
            <input type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <button type="submit">Sign in</button>
            <input type="password" placeholder="Admin key (dev)" value={key}
              onChange={(e) => { setKey(e.target.value); setAdminKey(e.target.value); setVer((v) => v + 1); }} />
          </form>
        )}
      </header>
      <main key={ver}>
        {authErr && <p className="err">{authErr}</p>}
        {tab === "overview" && <Overview />}
        {tab === "alerts" && <Alerts onOpenIncident={openIncident} />}
        {tab === "incidents" && <Incidents selectedId={incidentId} setSelectedId={setIncidentId} />}
        {tab === "siem" && <Siem />}
        {tab === "logs" && <Logs />}
      </main>
    </div>
  );
}
