import { Fragment, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';

const when = (t) => (t ? new Date(t * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '—');
const mb = (b) => (b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : b >= 1e3 ? `${(b / 1e3).toFixed(1)} kB` : `${b} B`);
const show = (v) => (Array.isArray(v) ? v.join(', ') : String(v));

function Chart({ minutes, alerts }) {
  if (!minutes.length) return <p className="muted">No captures read yet.</p>;
  const max = Math.max(...minutes.map((m) => m.bytes)) || 1;
  const hot = new Set(alerts.filter((a) => a.rule === 'NS004').map((a) => Math.floor(a.at / 60) * 60));
  const w = 100 / minutes.length;
  return (
    <svg className="chart" viewBox="0 0 100 40" preserveAspectRatio="none" role="img" aria-label="Bytes per minute">
      {minutes.map((m, i) => <rect key={m.minute} className={hot.has(m.minute) ? 'hot' : ''} x={i * w + w * 0.1} width={w * 0.8} y={40 - (m.bytes / max) * 38} height={(m.bytes / max) * 38}><title>{`${when(m.minute)}: ${mb(m.bytes)}`}</title></rect>)}
    </svg>
  );
}

function App() {
  const [s, setS] = useState(null);
  const [error, setError] = useState('');
  const [open, setOpen] = useState(null);
  const [state, setState] = useState('all');
  const load = () => fetch('/api/status').then((r) => r.json()).then((d) => { setS(d); setError(''); }).catch(() => setError('The dashboard needs the local server: python -m netsentinel serve'));
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t); }, []);
  const ack = (id) => fetch(`/api/alerts/${id}/ack`, { method: 'POST', headers: { 'X-NetSentinel': '1' } }).then(load);
  if (error) return <main className="wrap"><h1>🌐 NetSentinel</h1><p className="err">{error}</p></main>;
  if (!s) return <main className="wrap"><p>Loading…</p></main>;
  const flows = s.recentFlows.filter((f) => state === 'all' || f.state === state);
  return (
    <main className="wrap">
      <header><h1>🌐 NetSentinel</h1><p className="muted">{s.sources.length ? `Last read: ${s.sources[0].name} (${s.sources[0].kind})` : 'Nothing read yet: python -m netsentinel analyze FILE.pcap'}</p></header>
      <div className={`banner ${s.open ? 'bad' : 'good'}`}>{s.open ? <b>{s.open} alert{s.open > 1 ? 's' : ''} to review.</b> : <b>All quiet. No unacknowledged alerts.</b>}</div>
      <div className="tiles">
        <div><b>{s.flows}</b><span>flows</span></div><div><b>{s.open}</b><span>open alerts</span></div>
        <div><b>{(s.states.rejected || 0) + (s.states.unanswered || 0)}</b><span>failed connections</span></div><div><b>{s.known}</b><span>known destinations</span></div>
      </div>
      <div className="cols">
        <section className="card">
          <h2>Alerts</h2>
          {s.alerts.length === 0 && <p className="muted">None yet.</p>}
          <ul className="alerts">
            {s.alerts.map((a) => (
              <li key={a.id} className={a.acknowledged ? 'done' : a.severity}>
                <button className="row" onClick={() => setOpen(open === a.id ? null : a.id)} aria-expanded={open === a.id}>
                  <span className={`sev ${a.severity}`}>{a.severity}</span><strong>{a.title}</strong><span className="muted">{when(a.at)}</span>
                </button>
                {open === a.id && <div className="detail"><p>{a.detail}</p>
                  <div className="kv"><span className="muted">Rule</span><span>{a.rule}</span><span className="muted">From</span><span><code>{a.src}</code></span>
                    {a.target && <><span className="muted">Target</span><span><code>{a.target}</code></span></>}
                    {Object.entries(a.evidence).map(([k, v]) => <Fragment key={k}><span className="muted">{k}</span><span><code>{show(v)}</code></span></Fragment>)}</div>
                  {!a.acknowledged ? <button onClick={() => ack(a.id)}>Acknowledge</button> : <p className="muted">Acknowledged {new Date(a.acknowledged).toLocaleString()}</p>}</div>}
              </li>
            ))}
          </ul>
        </section>
        <div style={{ display: 'grid', gap: 16, alignContent: 'start' }}>
          <section className="card"><h2>Traffic per minute</h2><Chart minutes={s.minutes} alerts={s.alerts} /></section>
          <section className="card"><h2>Top talkers</h2><table><thead><tr><th>Host</th><th>Sent</th><th>Received</th><th>Flows</th></tr></thead>
            <tbody>{s.talkers.map((t) => <tr key={t.host}><td><code>{t.host}</code></td><td>{mb(t.out)}</td><td>{mb(t.inb)}</td><td>{t.flows}</td></tr>)}</tbody></table></section>
          <section className="card"><h2>Read so far</h2><table><thead><tr><th>File</th><th>Kind</th><th>Items</th><th>Alerts</th></tr></thead>
            <tbody>{s.sources.map((x) => <tr key={x.id}><td>{x.name}</td><td>{x.kind}</td><td>{x.items}</td><td>{x.alerts}</td></tr>)}</tbody></table></section>
        </div>
        <section className="card full">
          <div className="bar"><h2>Recent flows</h2>
            <select value={state} onChange={(e) => setState(e.target.value)} aria-label="State">{['all', 'established', 'closed', 'half-open', 'rejected', 'unanswered', 'partial', 'udp', 'icmp'].map((k) => <option key={k}>{k}</option>)}</select></div>
          <div className="scroll"><table><thead><tr><th>Start</th><th>Proto</th><th>From</th><th>To</th><th>State</th><th>Packets</th><th>Out / in</th></tr></thead>
            <tbody>{flows.map((f) => <tr key={f.id}><td>{when(f.start)}</td><td>{f.proto}</td><td><code>{f.src}:{f.sport}</code></td><td><code>{f.dst}:{f.dport}</code></td>
              <td><span className={`st ${f.state}`}>{f.state}</span></td><td>{f.packets}</td><td>{mb(f.bytes_out)} / {mb(f.bytes_in)}</td></tr>)}</tbody></table></div>
        </section>
      </div>
    </main>
  );
}
createRoot(document.getElementById('root')).render(<App />);
