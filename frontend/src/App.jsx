import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { api, request } from './api'
import DomainReport from './DomainReport'
import './style.css'

const TABS = [
  { name: 'DNS lookup', icon: '01' },
  { name: 'Bulk lookup', icon: '02' },
  { name: 'Propagation', icon: '03' },
  { name: 'SSL check', icon: '04' },
  { name: 'IP calculator', icon: '05' },
  { name: 'Diagnostics', icon: '06' },
  { name: 'Monitoring', icon: '07' },
  { name: 'History', icon: '08' }
]

const TOOL_COPY = [
  ['Resolve with clarity.', 'Query DNS records and inspect answers, TTLs, and resolver response times.'],
  ['Scale your lookups.', 'Check many domains at once and export the results when you are done.'],
  ['Compare the global view.', 'See how public resolvers answer and spot propagation differences.'],
  ['Know your certificate health.', 'Review certificate trust, issuer, expiry date, and remaining validity.'],
  ['Make subnet math simple.', 'Explore address ranges, network boundaries, and usable capacity.']
]

function csv(rows) {
  const cell = v => `"${String(v).replace(/^[=+\-@]/, "'$&").replaceAll('"', '""')}"`
  const text = [['name', 'type', 'status', 'ttl', 'records'], ...rows.map(r => [r.name, r.type, r.status, r.ttl ?? '', r.records.join(' | ')])]
    .map(row => row.map(cell).join(',')).join('\n')
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv' }))
  a.download = 'dns.csv'
  a.click()
}

function Table({ rows }) {
  return <div className="scroll"><table>
    <thead><tr><th>{rows[0].resolver ? 'Resolver' : 'Name'}</th><th>Type</th><th>Records</th><th>TTL</th><th>ms</th></tr></thead>
    <tbody>{rows.map((r, i) => <tr key={i}>
      <td>{r.resolver || r.name}</td><td>{r.type}</td>
      <td className={r.status === 'OK' ? '' : 'bad'}>{r.status === 'OK' ? r.records.map((x, j) => <div key={j}>{x}</div>) : r.status}</td>
      <td>{r.ttl}</td><td>{r.ms}</td>
    </tr>)}</tbody>
  </table></div>
}

const CHECKS = ['DNSSEC validation', 'Email health', 'Delegation trace', 'Authoritative compare', 'Dangling CNAME', 'Blacklist', 'IP info', 'SMTP test', 'HTTP headers', 'Domain registration']

function Diagnostics() {
  const [tool, setTool] = useState(CHECKS[0])
  const [target, setTarget] = useState('')
  const [extra, setExtra] = useState('')
  const [out, setOut] = useState('')
  const [busy, setBusy] = useState(false)
  async function run(e) {
    e.preventDefault(); setBusy(true); setOut('')
    try {
      const result = tool === 'DNSSEC validation'
        ? await api(`/api/dnssec?name=${encodeURIComponent(target)}`)
        : await api(`/api/tools/${encodeURIComponent(tool)}?target=${encodeURIComponent(target)}&extra=${encodeURIComponent(extra)}`)
      setOut(JSON.stringify(result, null, 2))
    }
    catch (err) { setOut(err.message) }
    setBusy(false)
  }
  return <>
    <div className="section-intro tool-intro">
      <div><span className="section-kicker">DIAGNOSTICS TOOLKIT</span><h2>Find the signal in the noise.</h2><p>Run targeted checks across DNS, email, TLS, and web infrastructure.</p></div>
      <span className="tool-badge"><span className="status-dot"></span> 10 checks</span>
    </div>
    <form onSubmit={run}>
      <select aria-label="Check" value={tool} onChange={e => { setTool(e.target.value); setExtra(''); setOut('') }}>{CHECKS.map(c => <option key={c}>{c}</option>)}</select>
      <input required value={target} onChange={e => setTarget(e.target.value)} placeholder="example.com" />
      <input value={extra} onChange={e => setExtra(e.target.value)} placeholder="DKIM selector or record type (optional)" />
      <button disabled={busy}>{busy ? 'Checking…' : 'Check'}</button>
    </form>
    <pre>{out}</pre>
  </>
}

function Monitors() {
  const [kind, setKind] = useState('dns')
  const [target, setTarget] = useState('')
  const [recordType, setRecordType] = useState('A')
  const [interval, setInterval] = useState('300')
  const [monitors, setMonitors] = useState([])
  const [alerts, setAlerts] = useState([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function refresh() {
    try {
      const [monitorRows, alertRows] = await Promise.all([
        api('/api/monitors'),
        api('/api/alerts?limit=20')
      ])
      setMonitors(monitorRows)
      setAlerts(alertRows)
      setError('')
    } catch (err) { setError(err.message) }
  }

  useEffect(() => {
    refresh()
    const timer = window.setInterval(refresh, 15000)
    return () => window.clearInterval(timer)
  }, [])

  async function add(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api('/api/monitors', {
        kind, target, record_type: recordType, interval_seconds: Number(interval)
      })
      setTarget('')
      await refresh()
    } catch (err) { setError(err.message) }
    setBusy(false)
  }

  async function remove(id) {
    try {
      await request(`/api/monitors/${encodeURIComponent(id)}`, { method: 'DELETE' })
      await refresh()
    } catch (err) { setError(err.message) }
  }

  return <>
    <div className="section-intro">
      <h2>Keep an eye on your services</h2>
      <p>Checks run on this server at the interval you choose. Monitors and alerts clear when the backend restarts.</p>
    </div>
    <form onSubmit={add}>
      <select aria-label="Monitor type" value={kind} onChange={e => setKind(e.target.value)}>
        <option value="dns">DNS records</option>
        <option value="dnssec">DNSSEC</option>
        <option value="ssl">SSL certificate</option>
        <option value="uptime">Website uptime</option>
      </select>
      <input required value={target} onChange={e => setTarget(e.target.value)} placeholder="example.com" />
      {kind === 'dns' && <select aria-label="Monitored record type" value={recordType} onChange={e => setRecordType(e.target.value)}>
        {['A', 'AAAA', 'CNAME', 'MX', 'TXT'].map(value => <option key={value}>{value}</option>)}
      </select>}
      <select aria-label="Check interval" value={interval} onChange={e => setInterval(e.target.value)}>
        <option value="60">Every minute</option>
        <option value="300">Every 5 minutes</option>
        <option value="900">Every 15 minutes</option>
        <option value="3600">Every hour</option>
        <option value="86400">Every day</option>
      </select>
      <button disabled={busy}>{busy ? 'Adding…' : 'Add monitor'}</button>
    </form>
    {error && <p className="bad">{error}</p>}
    <div className="content-grid">
      <section className="data-panel">
        <h2>Monitors <span>{monitors.length}</span></h2>
        {monitors.length === 0 ? <p className="empty-state">No monitors yet. Add one above to start tracking.</p> : monitors.map(item =>
          <article className="monitor-row" key={item.id}>
            <div className="monitor-main">
              <span className={`pill ${item.last_status || 'pending'}`}>{item.last_status || 'scheduled'}</span>
              <strong>{item.target}</strong>
              <span className="muted">{item.kind}{item.kind === 'dns' ? ` · ${item.record_type}` : ''} · every {Math.round(item.interval_seconds / 60)} min</span>
              {item.last_result && <code>{JSON.stringify(item.last_result)}</code>}
            </div>
            <button className="button-quiet" onClick={() => remove(item.id)}>Remove</button>
          </article>
        )}
      </section>
      <section className="data-panel">
        <h2>Alerts <span>{alerts.length}</span></h2>
        {alerts.length === 0 ? <p className="empty-state">Status changes will show up here.</p> : alerts.map(alert =>
          <article className="alert-row" key={alert.id}>
            <span className="status-dot"></span>
            <div><strong>{alert.target}</strong><p>{alert.message}</p><time>{new Date(alert.created_at).toLocaleString()}</time></div>
          </article>
        )}
      </section>
    </div>
  </>
}

function History() {
  const [scans, setScans] = useState([])
  const [error, setError] = useState('')
  const [copied, setCopied] = useState('')

  useEffect(() => {
    api('/api/history?limit=100').then(setScans).catch(err => setError(err.message))
  }, [])

  async function copyReport(id) {
    try {
      await navigator.clipboard.writeText(`${window.location.origin}/api/reports/${encodeURIComponent(id)}`)
      setCopied(id)
    } catch {
      setError('Could not copy the report link. Open the report to copy its URL.')
    }
  }

  return <>
    <div className="section-intro">
      <h2>Recent scans</h2>
      <p>Lookups and report links stay available until the backend restarts. Reports are read-only and shareable.</p>
    </div>
    {error && <p className="bad">{error}</p>}
    <section className="data-panel">
      {scans.length === 0 ? <p className="empty-state">Your completed lookups and diagnostics will appear here.</p> : scans.map(scan =>
        <article className="history-row" key={scan.id}>
          <div><strong>{scan.kind}</strong><p>{scan.target}</p><time>{new Date(scan.created_at).toLocaleString()}</time></div>
          <div className="history-actions">
            <a href={`/api/reports/${encodeURIComponent(scan.id)}`} target="_blank" rel="noreferrer">Open report</a>
            <button className="button-quiet" onClick={() => copyReport(scan.id)}>{copied === scan.id ? 'Copied' : 'Copy link'}</button>
          </div>
        </article>
      )}
    </section>
  </>
}

function ApiKeySettings({ onSave }) {
  const [open, setOpen] = useState(false)
  const [value, setValue] = useState(() => sessionStorage.getItem('netkit-api-key') || '')

  function save(e) {
    e.preventDefault()
    const key = value.trim()
    if (key) sessionStorage.setItem('netkit-api-key', key)
    else sessionStorage.removeItem('netkit-api-key')
    onSave(key)
    setOpen(false)
  }

  return <div className="api-key-control">
    <button className="key-toggle" onClick={() => setOpen(!open)} aria-expanded={open}>API key</button>
    {open && <form className="api-key-form" onSubmit={save}>
      <label htmlFor="api-key">Backend API key</label>
      <input id="api-key" type="password" autoComplete="current-password" value={value} onChange={e => setValue(e.target.value)} placeholder="Optional" />
      <div><button type="submit">Save for this tab</button><button type="button" className="button-quiet" onClick={() => { setValue(''); sessionStorage.removeItem('netkit-api-key'); onSave(''); setOpen(false) }}>Clear</button></div>
      <small>Kept only in this browser tab session.</small>
    </form>}
  </div>
}

function Snapshot({ rows }) {
  const [note, setNote] = useState('')
  const now = JSON.stringify(rows.map(r => [r.name, r.type, r.status, r.records]))
  const key = 'snap:' + rows.map(r => r.name + r.type).join()
  function save() { try { localStorage.setItem(key, now); setNote('Snapshot saved') } catch { setNote('Could not save') } }
  function compare() {
    let old = null
    try { old = localStorage.getItem(key) } catch {}
    if (!old) return setNote('No snapshot saved for this lookup')
    const before = new Set(JSON.parse(old).map(x => JSON.stringify(x)))
    const changed = JSON.parse(now).filter(x => !before.has(JSON.stringify(x)))
    setNote(changed.length ? 'Changed: ' + changed.map(x => `${x[0]} ${x[1]}`).join(', ') : 'No changes')
  }
  return <p><button onClick={save}>Save snapshot</button> <button onClick={compare}>Compare</button> <button onClick={() => window.print()}>Print or save PDF</button> {note}</p>
}

function Tool({ tab, meta }) {
  const [host, setHost] = useState('')
  const [type, setType] = useState('A')
  const [server, setServer] = useState('1.1.1.1')
  const [custom, setCustom] = useState('')
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const dnsTab = tab < 3, bulk = tab === 1

  const [toolTitle, toolDescription] = TOOL_COPY[tab]

  async function run(e) {
    e.preventDefault()
    setBusy(true); setError(''); setData(null)
    const q = encodeURIComponent(host.trim())
    try {
      setData(await (tab < 2
        ? api('/api/lookup', { domains: bulk ? host.split('\n') : [host], type, server: server || custom.trim() })
        : api(tab === 2 ? `/api/propagation?name=${q}&type=${type}` : tab === 3 ? `/api/ssl?host=${q}` : `/api/subnet?cidr=${q}`)))
    } catch (err) { setError(err.message) }
    setBusy(false)
  }

  const answers = tab === 2 && data ? new Set(data.filter(r => r.status === 'OK').map(r => r.records.join())) : null
  return <>
    <div className="section-intro tool-intro">
      <div><span className="section-kicker">NETWORK TOOLKIT</span><h2>{toolTitle}</h2><p>{toolDescription}</p></div>
      <span className="tool-badge"><span className="status-dot"></span> Live check</span>
    </div>
    <form onSubmit={run}>
      {bulk
        ? <textarea rows="6" required value={host} onChange={e => setHost(e.target.value)} placeholder="One domain per line, up to 100" />
        : <input required value={host} onChange={e => setHost(e.target.value)} placeholder={tab === 4 ? '192.168.1.10/24' : 'example.com'} />}
      {dnsTab && <select aria-label="Record type" value={type} onChange={e => setType(e.target.value)}>
        {tab < 2 && <option value="ALL">All common</option>}
        {meta.types.map(t => <option key={t}>{t}</option>)}
      </select>}
      {tab < 2 && <select aria-label="Name server" value={server} onChange={e => setServer(e.target.value)}>
        {Object.entries(meta.resolvers).map(([n, ip]) => <option key={ip} value={ip}>{n} {ip}</option>)}
        <option value="">Custom…</option>
      </select>}
      {tab < 2 && !server && <input required value={custom} onChange={e => setCustom(e.target.value)} placeholder="Name server IP" />}
      <button disabled={busy}>{busy ? 'Checking…' : 'Check'}</button>
    </form>
    {error && <p className="bad">{error}</p>}
    {data && dnsTab && <>
      {answers && <p>{data.filter(r => r.status === 'OK').length} of {data.length} resolvers answered with {answers.size} different result(s). CDNs can differ by design.</p>}
      <Table rows={data} />
      {tab !== 2 && <><button onClick={() => csv(data)}>Download CSV</button><Snapshot rows={data} /></>}
    </>}
    {data && !dnsTab && <dl>{Object.entries(data).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{String(v)}</dd></div>)}</dl>}
  </>
}

function App() {
  const [tab, setTab] = useState(0)
  const [meta, setMeta] = useState({ types: ['A'], resolvers: {} })
  const [backendStatus, setBackendStatus] = useState('checking')
  const [apiKey, setApiKey] = useState(() => sessionStorage.getItem('netkit-api-key') || '')
  useEffect(() => {
    api('/api/meta').then(value => {
      setMeta(value)
      setBackendStatus('online')
    }).catch(() => setBackendStatus('offline'))
  }, [apiKey])
  return <div className="app-shell">
    <aside className="sidebar">
      <button className="brand" onClick={() => setTab(0)} aria-label="NetKit home">
        <span className="brand-mark">N</span>
        <span>NetKit</span>
      </button>
      <nav aria-label="Network tools">
        <p className="nav-label">Tools</p>
        {TABS.map((item, i) => <button
          key={item.name}
          className="nav-item"
          aria-current={i === tab ? 'page' : undefined}
          onClick={() => setTab(i)}
        >
          <span className="nav-icon">{item.icon}</span>
          <span>{item.name}</span>
        </button>)}
      </nav>
      <div className={`backend-status ${backendStatus}`}>
        <span className="status-dot"></span>
        <span>{backendStatus === 'online' ? 'API connected' : backendStatus === 'offline' ? 'API unavailable' : 'Connecting...'}</span>
      </div>
    </aside>
    <main>
      <header className="topbar">
        <div>
          <p className="eyebrow">Network operations</p>
          <h1>{TABS[tab].name}</h1>
        </div>
        <div className="topbar-actions">
          <span className="environment">Local workspace</span>
          <ApiKeySettings onSave={setApiKey} />
        </div>
      </header>
      <section className="workspace">
        {tab === 0 ? <DomainReport meta={meta} /> : tab === 5 ? <Diagnostics /> : tab === 6 ? <Monitors /> : tab === 7 ? <History /> : <Tool key={tab} tab={tab} meta={meta} />}
      </section>
    </main>
  </div>
}

createRoot(document.getElementById('root')).render(<App />)
