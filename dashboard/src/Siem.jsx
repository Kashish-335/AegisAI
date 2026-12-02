import React, { useCallback, useEffect, useState } from "react";
import { api } from "./api.js";

const fmt = (t) => new Date(t * 1000).toLocaleString([], { hour: "2-digit", minute: "2-digit", month: "short", day: "numeric" });
const Badge = ({ value }) => <span className={`badge ${value}`}>{value}</span>;

function usePoll(loader, deps, ms = 5000) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { setData(await loader()); setError(""); } catch (e) { setError(e.message); }
  }, deps); // eslint-disable-line
  useEffect(() => { load(); const id = setInterval(load, ms); return () => clearInterval(id); }, [load, ms]);
  return { data, error, reload: load };
}

function Detail({ id, onChanged }) {
  const { data, error, reload } = usePoll(() => api.siemAlert(id), [id], 4000);
  const [msg, setMsg] = useState("");
  if (error) return <p className="err">{error}</p>;
  if (!data) return <p>Loading…</p>;
  const { alert: a, incident: inc, audit } = data;
  const d = inc ? inc.details : null;
  const run = async (fn) => { try { await fn(); setMsg(""); reload(); onChanged(); } catch (e) { setMsg(e.message); } };
  const actionsList = inc ? inc.actions : [];
  return (
    <div className="card">
      <div className="row between">
        <div>
          <Badge value={a.severity} /> <b>{a.title}</b>
          {a.metadata.synthetic && <span className="badge medium" style={{ marginLeft: 8 }}>SYNTHETIC DEMO</span>}
        </div>
        <div className="small muted">{a.source} · rule {a.metadata.rule_id} · {fmt(a.ts)}</div>
      </div>
      <p className="small">
        Risk <b>{a.risk_score}</b> · host <b>{a.host || "n/a"}</b> · user <b>{a.username || "n/a"}</b> · src <b>{a.source_ip || "n/a"}</b>
        {a.destination_ip && <> · dst <b>{a.destination_ip}</b></>} · occurrences {a.occurrences}
      </p>

      {!inc && (
        <div className="note">
          No incident: risk is below the incident threshold (stored as low-risk).{" "}
          <button onClick={() => run(() => api.siemInvestigate(a.id))}>Investigate anyway</button>
        </div>
      )}

      {inc && (
        <>
          <h3>Summary</h3>
          <p>{d.summary}</p>
          <p className="small muted">Severity {d.severity} · confidence {d.confidence_label} ({d.confidence}) — {d.confidence_note}</p>

          <h3>Evidence</h3>
          <ul className="small">{d.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>

          <h3>IOCs</h3>
          <table><thead><tr><th>Type</th><th>Value</th><th>Verdict</th><th>Provider</th><th>Note</th></tr></thead>
            <tbody>
              {d.iocs.map((i, k) => (
                <tr key={k}><td>{i.type}</td><td className="small" style={{ wordBreak: "break-all" }}>{i.value}</td>
                  <td><Badge value={i.verdict === "malicious" ? "high" : i.verdict === "suspicious" ? "medium" : "low"} /> {i.verdict}</td>
                  <td className="small">{(i.providers || []).join(", ") || "-"}</td><td className="small">{i.note}</td></tr>
              ))}
              {!d.iocs.length && <tr><td colSpan="5" className="muted">None extracted.</td></tr>}
            </tbody></table>

          <h3>MITRE ATT&amp;CK (Enterprise)</h3>
          <table><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Source</th></tr></thead>
            <tbody>
              {d.mitre.map((t) => (
                <tr key={t.id}><td>{t.id}</td><td>{t.name}</td><td className="small">{t.tactic}</td>
                  <td className="small">{t.source}{t.evidence ? ` — ${t.evidence}` : ""}</td></tr>
              ))}
              {!d.mitre.length && <tr><td colSpan="4" className="muted">No technique asserted (insufficient evidence).</td></tr>}
            </tbody></table>

          <h3>Recommended actions</h3>
          <p className="small muted">Investigation steps first, then containment. Only “on approval” actions can be executed by AegisAI.</p>
          <ul className="small">
            {actionsList.map((x, i) => (
              <li key={i}>
                <b>{x.action}</b> <span className={`badge ${x.executable ? "medium" : "low"}`}>
                  {x.executable ? "executes on approval" : "recommendation only"}</span> <span className="muted">({x.category})</span>
                <div>{x.reason}</div>
              </li>
            ))}
          </ul>

          <h3>Approval status</h3>
          <div className="row between">
            <div><b>{inc.status}</b>{inc.decided_by ? ` by ${inc.decided_by}` : ""} <span className="small muted">(incident #{inc.id})</span></div>
            {inc.status === "pending_approval" && (
              <div className="row">
                <button className="danger" onClick={() => run(() => api.approve(inc.id))}>Approve</button>
                <button onClick={() => run(() => api.reject(inc.id))}>Reject</button>
              </div>
            )}
          </div>
        </>
      )}
      {msg && <p className="err">{msg}</p>}

      <h3>Audit trail</h3>
      <table><thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Detail</th></tr></thead>
        <tbody>
          {audit.map((r) => (
            <tr key={r.id}><td className="small">{fmt(r.ts)}</td><td className="small">{r.actor}</td><td>{r.event}</td>
              <td className="small">{Object.keys(r.detail).length ? JSON.stringify(r.detail) : ""}</td></tr>
          ))}
        </tbody></table>
    </div>
  );
}

export default function Siem() {
  const { data, error, reload } = usePoll(() => api.siemAlerts(), []);
  const [sel, setSel] = useState(null);
  const [note, setNote] = useState("");
  const loadDemo = async () => {
    const r = await api.siemDemo();
    setNote(`Loaded ${r.results.length} SYNTHETIC alerts: ` + r.results.map((x) => `${x.scenario}=${x.status}`).join(", "));
    reload();
  };
  if (error) return <p className="err">{error}</p>;
  const list = data || [];
  return (
    <>
      <div className="row between">
        <h2>SIEM / SOC alerts</h2>
        <button onClick={loadDemo}>Load synthetic demo alerts</button>
      </div>
      {note && <p className="note">{note}</p>}
      <div className="card">
        <table>
          <thead><tr><th>Time</th><th>Source</th><th>Severity</th><th>Risk</th><th>Host</th><th>Source IP</th>
            <th>ATT&amp;CK</th><th>Incident</th><th>Title</th></tr></thead>
          <tbody>
            {list.map((a) => (
              <tr key={a.id} onClick={() => setSel(a.id)} style={{ cursor: "pointer", background: sel === a.id ? "var(--bg)" : "" }}>
                <td className="small">{fmt(a.ts)}</td><td>{a.source}</td><td><Badge value={a.severity} /></td>
                <td>{a.risk_score}</td><td>{a.host}</td><td>{a.source_ip}</td>
                <td className="small">{a.mitre.map((t) => t.id).join(", ") || "-"}</td>
                <td className="small">{a.incident_status || (a.status === "low_risk" ? "none (low risk)" : a.status)}</td>
                <td className="small">{a.title}</td>
              </tr>
            ))}
            {!list.length && <tr><td colSpan="9" className="muted">No SIEM alerts yet. POST to /api/siem/wazuh/alerts or load the synthetic demo alerts.</td></tr>}
          </tbody>
        </table>
      </div>
      {sel && <Detail id={sel} onChanged={reload} />}
    </>
  );
}
