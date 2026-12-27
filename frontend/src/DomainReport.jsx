import { Fragment, useEffect, useMemo, useState } from 'react'
import { api } from './api'

const QUICK_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA']
const RESOLVER_CHOICES = [
  ['Cloudflare', '1.1.1.1'],
  ['Google', '8.8.8.8'],
  ['Quad9', '9.9.9.9'],
  ['OpenDNS', '208.67.222.222']
]
const VIEWS = [
  ['records', 'Records'],
  ['terminal', 'Terminal'],
  ['analysis', 'Insights'],
  ['graph', 'DNS graph']
]
const CDN_ASNS = {
  '13335': 'Cloudflare',
  '16509': 'Amazon',
  '15169': 'Google',
  '54113': 'Fastly',
  '20940': 'Akamai',
  '8075': 'Microsoft'
}

function nameserverProvider(nameServers) {
  const names = nameServers.map(value => value.toLowerCase())
  if (names.some(value => value.includes('awsdns-'))) return 'Amazon Route 53'
  if (names.some(value => value.endsWith('.ns.cloudflare.com.'))) return 'Cloudflare DNS'
  if (names.some(value => value.includes('googledomains.com') || value.includes('ns-cloud-'))) return 'Google Cloud DNS'
  if (names.some(value => /^ns[1-4]\.google\.com\.$/.test(value))) return 'Google authoritative DNS'
  if (names.some(value => value.includes('azure-dns.'))) return 'Azure DNS'
  if (names.some(value => value.endsWith('.domaincontrol.com.'))) return 'GoDaddy DNS'
  if (names.some(value => value.includes('digitalocean.com'))) return 'DigitalOcean DNS'
  if (names.some(value => value.includes('registrar-servers.com'))) return 'Namecheap DNS'
  return null
}

function parseNsReferral(records = []) {
  return records.flatMap(record => {
    const match = record.match(/^(\S+)\s+NS\s+(\S+)$/i)
    return match ? [{ zone: match[1], server: match[2] }] : []
  })
}

function parseAsnAttribution(ipInfo) {
  const asnRecord = ipInfo?.['asn (number | prefix | country)']?.[0] || ''
  const fields = asnRecord.split('|').map(value => value.trim())
  const asn = fields[0]?.match(/(?:AS)?(\d+)/i)?.[1]
  const organization = fields.slice(5).join(' | ').replace(/,\s*[A-Z]{2}$/, '').trim()
  return {
    ip: ipInfo?.ip || '',
    asn,
    network: fields[1] || '',
    country: fields[2] || '',
    organization: (asn && CDN_ASNS[asn]) || organization
  }
}

function securityChecks(report) {
  const email = report.email || {}
  const dnssec = report.dnssec || {}
  const spf = Array.isArray(email.spf) ? email.spf : []
  const dmarc = Array.isArray(email.dmarc) ? email.dmarc : []
  const dkim = Array.isArray(email.dkim) ? email.dkim : []
  const caa = (report.records || []).find(row => row.type === 'CAA')
  const cnameMessage = report.cname?.result || ''
  const policy = (dmarc[0] || '').replace(/\s/g, '').toLowerCase()
  const hasRejectPolicy = /(?:^|;)p=reject(?:;|$)/.test(policy)
  const hasQuarantinePolicy = /(?:^|;)p=quarantine(?:;|$)/.test(policy)
  const spfPolicy = spf[0]?.match(/(?:^|\s)([-~?+])all\s*$/i)?.[1]
  const cnameLower = cnameMessage.toLowerCase()
  const scoreChecks = []
  const addScore = (label, points, max) => scoreChecks.push({ label, points, max })

  if (!dnssec.error && typeof dnssec.authenticated === 'boolean') {
    addScore('DNSSEC', dnssec.authenticated ? 25 : 0, 25)
  }
  if (!email.error) {
    const spfPoints = !spf.length ? 0 : spfPolicy === '-' ? 20 : spfPolicy === '~' ? 12 : spfPolicy === '?' ? 6 : spfPolicy === '+' ? 0 : 10
    addScore('SPF record', spfPoints, 20)
  }
  if (!email.error) {
    addScore('DMARC', hasRejectPolicy ? 20 : hasQuarantinePolicy ? 15 : dmarc.length ? 8 : 0, 20)
  }
  if (caa) {
    if (caa.status === 'OK') addScore('CAA records', caa.records?.length ? 15 : 0, 15)
    else if (['NoAnswer', 'NXDOMAIN'].includes(caa.status)) addScore('CAA records', 0, 15)
  }
  if (!email.error && dkim.length) {
    addScore('DKIM', 10, 10)
  }
  if (!report.cname?.error && cnameLower.includes('target name exists')) {
    addScore('Dangling CNAME', 10, 10)
  } else if (!report.cname?.error && cnameLower.includes('target does not exist')) {
    addScore('Dangling CNAME', 0, 10)
  }

  const rows = [
    {
      label: 'DNSSEC',
      value: dnssec.error ? 'CHECK FAILED' : dnssec.responseCode === 'SERVFAIL' ? 'VALIDATION FAILED' : dnssec.authenticated ? 'AUTHENTICATED' : 'NOT AUTHENTICATED',
      tone: dnssec.error ? 'unknown' : dnssec.authenticated ? 'good' : 'bad'
    },
    {
      label: 'SPF record',
      value: email.error ? 'CHECK FAILED' : !spf.length ? 'NOT FOUND' : spfPolicy === '-' ? 'STRICT' : spfPolicy === '~' ? 'SOFTFAIL' : spfPolicy === '?' ? 'NEUTRAL' : spfPolicy === '+' ? 'PERMISSIVE' : 'PRESENT',
      tone: email.error ? 'unknown' : !spf.length || spfPolicy === '+' ? 'bad' : spfPolicy === '-' ? 'good' : 'warn'
    },
    {
      label: 'DMARC',
      value: email.error ? 'CHECK FAILED' : dmarc.length ? (hasRejectPolicy ? 'REJECT' : hasQuarantinePolicy ? 'QUARANTINE' : 'MONITOR') : 'NOT FOUND',
      tone: email.error ? 'unknown' : hasRejectPolicy ? 'good' : dmarc.length ? 'warn' : 'bad'
    },
    { label: 'DKIM', value: email.error ? 'CHECK FAILED' : dkim.length ? 'FOUND (DEFAULT)' : 'NOT FOUND (DEFAULT)', tone: email.error ? 'unknown' : dkim.length ? 'good' : 'warn' },
    {
      label: 'CAA records',
      value: caa?.status === 'OK' ? caa.records?.length ? 'FOUND' : 'NOT FOUND' : caa && ['NoAnswer', 'NXDOMAIN'].includes(caa.status) ? 'NOT FOUND' : 'CHECK FAILED',
      tone: caa?.status === 'OK' && caa.records?.length ? 'good' : caa && ['NoAnswer', 'NXDOMAIN'].includes(caa.status) ? 'warn' : 'unknown'
    },
    {
      label: 'Dangling CNAME',
      value: report.cname?.error ? 'CHECK FAILED' : cnameLower.includes('target does not exist') ? 'POTENTIAL RISK' : cnameLower.includes('target name exists') ? 'NO ISSUE FOUND' : cnameMessage ? 'NOT APPLICABLE' : 'CHECK FAILED',
      tone: report.cname?.error || !cnameMessage ? 'unknown' : cnameLower.includes('target does not exist') ? 'bad' : cnameLower.includes('target name exists') ? 'good' : 'unknown'
    }
  ]

  const points = scoreChecks.reduce((sum, check) => sum + check.points, 0)
  const possible = scoreChecks.reduce((sum, check) => sum + check.max, 0)
  return {
    rows,
    scoreChecks,
    score: possible ? Math.round(points / possible * 100) : null
  }
}

function ResultTabs({ view, onChange }) {
  return <div className="report-tabs" role="tablist" aria-label="Domain report views">
    {VIEWS.map(([key, label]) => <button
      key={key}
      type="button"
      role="tab"
      aria-selected={view === key}
      className={view === key ? 'selected' : ''}
      onClick={() => onChange(key)}
    >{label}</button>)}
  </div>
}

function RecordTable({ rows }) {
  const answerCount = rows.reduce((count, row) => count + (row.status === 'OK' ? row.records.length : 0), 0)
  return <>
    <div className="report-table-wrap"><table className="report-table">
      <thead><tr><th>Name</th><th>TTL</th><th>Type</th><th>Data</th></tr></thead>
      <tbody>{rows.map((row, index) => row.records.length
        ? row.records.map((record, recordIndex) => <tr key={`${index}-${recordIndex}`}>
          <td className="mono">{row.name}</td>
          <td className="mono">{row.ttl == null ? '—' : `${row.ttl}s`}</td>
          <td><span className="record-type">{row.type}</span></td>
          <td className="record-data mono">{record}</td>
        </tr>)
        : <tr key={`${index}-empty`}>
          <td className="mono">{row.name}</td>
          <td>—</td>
          <td><span className="record-type">{row.type}</span></td>
          <td className={row.status === 'OK' ? 'muted' : 'report-error'}>{row.status === 'OK' ? 'No records' : row.status}</td>
        </tr>
      )}</tbody>
    </table></div>
    <p className="report-footnote">{answerCount} record{answerCount === 1 ? '' : 's'} found</p>
  </>
}

function DohResolverPanel({ resolvers }) {
  return <section className="report-panel resolver-panel">
    <div className="report-panel-heading compact">
      <div><span className="section-kicker">GLOBAL RESOLVER TESTING</span><h2>DNS over HTTPS</h2></div>
      <span className="panel-metric">{resolvers.length} providers</span>
    </div>
    <p className="panel-description">Encrypted DNS queries from this backend; response times are not geographic probes.</p>
    {resolvers.length
      ? <div className="global-resolver-list">{resolvers.map(row => {
        const answered = ['OK', 'NXDOMAIN'].includes(row.status)
        const result = row.error || `${row.rcode || row.status} · ${row.records.length} answer(s)`
        return <article key={row.resolver}>
          <span className={`probe-mark ${answered ? 'good' : 'bad'}`}>{answered ? '✓' : '!'}</span>
          <div><strong>{row.resolver}</strong><small>{result}</small></div>
          <span className={`latency ${answered ? '' : 'failed'}`}>{row.ms == null ? '—' : `${row.ms}ms`}</span>
        </article>
      })}</div>
      : <p className="panel-description">DoH results are unavailable. Restart the backend to load the updated resolver checks.</p>}
  </section>
}

function ResolutionFlow({ report }) {
  const [traceResult, setTraceResult] = useState({ status: 'loading', steps: [], error: '' })
  const queryType = report.query.type === 'ALL' ? 'A' : report.query.type
  const params = new URLSearchParams({ target: report.target, extra: queryType })
  const nameServers = report.records.find(row => row.type === 'NS')?.records || []
  const dnsProvider = nameserverProvider(nameServers)
  const cnameRecords = report.records.find(row => row.type === 'CNAME')?.records || []
  const recordSetRows = report.records.filter(row => row.status === 'OK' && row.records?.length)
  const recordSetCount = recordSetRows.reduce((count, row) => count + row.records.length, 0)
  const addressRecords = ['A', 'AAAA'].flatMap(type =>
    (report.records.find(row => row.type === type)?.records || []).map(value => ({ type, value }))
  )
  const attribution = parseAsnAttribution(report.ipInfo)
  const resolverName = RESOLVER_CHOICES.find(([, ip]) => ip === report.query.server)?.[0] || 'Custom resolver'

  useEffect(() => {
    let active = true
    setTraceResult({ status: 'loading', steps: [], error: '' })
    api(`/api/tools/${encodeURIComponent('Delegation trace')}?${params}`)
      .then(steps => {
        if (!Array.isArray(steps)) throw new Error('Delegation trace returned an unexpected response.')
        if (active) setTraceResult({ status: 'loaded', steps, error: '' })
      })
      .catch(error => {
        if (active) setTraceResult({ status: 'error', steps: [], error: error.message })
      })
    return () => { active = false }
  }, [report.target, queryType])

  const traceSteps = traceResult.steps.map((step, index) => {
    const incoming = index ? parseNsReferral(traceResult.steps[index - 1].referral) : []
    const zone = incoming[0]?.zone
    const referrals = parseNsReferral(step.referral)
    return {
      ...step,
      index,
      serverName: incoming[0]?.server || (index === 0 ? '198.41.0.4 · a.root-servers.net' : 'Delegated server'),
      title: index === 0 ? 'Root nameserver' : index === 1 ? `TLD nameserver · ${zone || ''}` : index === 2 ? `Authoritative nameserver · ${zone || ''}` : `Child-zone nameserver · ${zone || ''}`,
      records: step.referral?.length ? step.referral : step.answer || [],
      recordsLabel: step.answer?.length ? 'Answer records' : referrals.length ? 'Delegation records' : 'Authority records',
      summary: referrals.length
        ? `Referral to ${referrals[0].zone}`
        : step.answer?.length ? 'Answer returned' : step.referral?.length ? 'Authority data returned · no NS referral observed' : 'No answer or referral returned'
    }
  })
  const traceComplete = traceSteps.length > 0 && traceSteps[traceSteps.length - 1].answer?.length > 0

  return <section className="resolution-simulator" aria-label={`DNS resolution flow for ${report.target}`}>
    <header className="resolution-heading">
      <div>
        <span className="section-kicker">LIVE DNS DELEGATION TRACE</span>
        <h3>{report.target}</h3>
      </div>
      <span className={`resolution-mode ${traceResult.status}`}><i aria-hidden="true" />
        {traceResult.status === 'loading' ? 'TRACING' : traceResult.status === 'loaded' ? traceComplete ? 'TRACE COMPLETE' : 'PARTIAL TRACE' : 'TRACE UNAVAILABLE'}
      </span>
    </header>
    <p className="resolution-explainer">
      Live iterative queries follow referrals from the root to the domain’s authoritative DNS.
      Resolver answers and network attribution below are separate evidence sources.
    </p>
    <div className="resolution-diagram">
      <article className="resolution-trace-origin">
        <span className="resolution-node-kind">LOOKUP TARGET</span>
        <strong>{report.target}</strong>
        <small>{queryType} query · recursive resolver: {resolverName} ({report.query.server})</small>
      </article>
      <div className="resolution-branch-link" aria-hidden="true"><i /></div>
      {traceResult.status === 'loading' && <p className="resolution-trace-message">Contacting DNS hierarchy and collecting live referrals…</p>}
      {traceResult.status === 'error' && <p className="resolution-trace-message error">Live delegation trace unavailable: {traceResult.error}</p>}
      {traceResult.status === 'loaded' && traceSteps.length === 0 && <p className="resolution-trace-message">No delegation steps were returned for this name.</p>}
      {traceSteps.length > 0 && <ol className="resolution-trace-list">
        {traceSteps.map((step, index) => <Fragment key={`${step.server}-${index}`}>
          {index > 0 && <li className="resolution-live-connector" aria-hidden="true"><i /></li>}
          <li className={`resolution-live-node ${index === 0 ? 'root' : index === 1 ? 'tld' : 'authority'}`}>
            <header>
              <span className="resolution-trace-number">{String(index + 1).padStart(2, '0')}</span>
              <span><strong>{step.title}</strong><small>{step.serverName}</small></span>
              <span className="resolution-server-ip">QUERY SERVER · {step.server}</span>
            </header>
            <p>{step.summary}</p>
            {step.records.length > 0 && <details>
              <summary>{step.recordsLabel} · {step.records.length}</summary>
              <ul>{step.records.map((record, recordIndex) => <li className="mono" key={`${record}-${recordIndex}`}>{record}</li>)}</ul>
            </details>}
          </li>
        </Fragment>)}
      </ol>}

      <div className="resolution-branch-link" aria-hidden="true"><i /></div>
      <section className="resolution-zone-data">
        <header><span className="resolution-node-kind">DOMAIN ZONE</span><strong>{report.target}</strong></header>
        <div className="resolution-zone-provider">
          <span className="resolution-mini-icon" aria-hidden="true">NS</span>
          <span><strong>Authoritative DNS</strong><small>{dnsProvider ? `${dnsProvider} · inferred from nameserver hostnames` : 'Provider not identified from nameserver hostnames'}</small></span>
        </div>
        {nameServers.length > 0
          ? <ul className="resolution-ns-list">{nameServers.map(value => <li className="mono" key={value}>{value}</li>)}
          </ul>
          : <p className="resolution-trace-message">Nameserver records are not available in this report.</p>}
        <details className="resolution-record-sets">
          <summary>Observed record sets · {recordSetCount} records</summary>
          <div>{recordSetRows.map(row => <article key={row.type}>
            <strong>{row.type}</strong>
            <ul>{row.records.map((value, index) => <li className="mono" key={`${row.type}-${index}`}>{value}</li>)}</ul>
          </article>)}</div>
        </details>
      </section>

      <div className="resolution-branch-link" aria-hidden="true"><i /></div>
      <section className="resolution-record-path" aria-label="Resolved DNS records and endpoint addresses">
        <header><span className="resolution-node-kind">RECORD PATH</span><strong>DNS records → endpoint addresses</strong></header>
        {cnameRecords.length > 0 && <div className="resolution-record-node cname">
          <span className="resolution-record-type">CNAME</span>
          <span><strong>{report.target}</strong><small>aliases to</small></span>
          <span className="mono resolution-record-value">{cnameRecords.join(', ')}</span>
        </div>}
        {addressRecords.length > 0
          ? <div className="resolution-address-grid">{addressRecords.map((record, index) =>
            <article className="resolution-record-node address" key={`${record.type}-${record.value}-${index}`}>
              <span className="resolution-record-type">{record.type}</span>
              <span className="mono resolution-record-value">{record.value}</span>
            </article>
          )}</div>
          : <p className="resolution-trace-message">No A or AAAA endpoint addresses were returned.</p>}
        <div className="resolution-branch-link address-link" aria-hidden="true"><i /></div>
        <section className="resolution-network-attribution">
          <span className="resolution-mini-icon" aria-hidden="true">IP</span>
          <span><strong>Network attribution sample</strong>
            <small>{attribution.ip
              ? `${attribution.ip}${attribution.asn ? ` · AS${attribution.asn}` : ''}${attribution.organization ? ` · ${attribution.organization}` : ''}${attribution.country ? ` · ${attribution.country}` : ''}`
              : report.ipInfo?.error || 'IP/ASN attribution unavailable'}</small>
          </span>
        </section>
        <p className="resolution-attribution-note">
          The A/AAAA records above came from the selected DNS resolver. The ASN sample is resolved separately by the backend and indicates network ownership, not guaranteed application hosting.
        </p>
      </section>
    </div>
    <section className="resolution-answers" aria-label="DNS answer section">
      <header>
        <h4>QUERY ANSWER · {queryType}</h4>
        <span>{report.records.find(row => row.type === queryType)?.records?.length || 0} records in selected resolver report</span>
      </header>
      {(report.records.find(row => row.type === queryType)?.records || []).length
        ? <div className="resolution-answer-grid">{(report.records.find(row => row.type === queryType)?.records || []).map((value, index) =>
          <article className="resolution-answer" key={`${queryType}-${value}-${index}`}>
            <strong>{queryType}</strong>
            <span>{value}</span>
          </article>
        )}</div>
        : <p className="resolution-no-answer">
          No answer records returned{report.records.find(row => row.type === queryType)?.status ? ` · ${report.records.find(row => row.type === queryType).status}` : ''}.
        </p>}
    </section>
    <p className="resolution-footnote">
      DNS provider hints are based on nameserver hostnames. Network ownership can differ from the service hosting the application (for example with CDNs, proxies, and anycast); registrar and exhaustive subdomain discovery are not included.
    </p>
  </section>
}

function DomainReport({ meta }) {
  const [domain, setDomain] = useState('google.com')
  const [type, setType] = useState('A')
  const [server, setServer] = useState('1.1.1.1')
  const [customServer, setCustomServer] = useState('')
  const [report, setReport] = useState(null)
  const [view, setView] = useState('records')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [checkedAt, setCheckedAt] = useState(0)
  const [now, setNow] = useState(Date.now())
  const [showAllResolvers, setShowAllResolvers] = useState(false)
  const [copied, setCopied] = useState('')

  useEffect(() => {
    if (!report) return undefined
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [report])

  const checks = useMemo(() => report ? securityChecks(report) : null, [report])
  const recordRows = useMemo(() => {
    if (!report) return []
    return report.query.type === 'ALL'
      ? report.records
      : report.records.filter(row => row.type === report.query.type)
  }, [report])
  const ttlRow = recordRows.find(row => row.status === 'OK' && row.ttl != null)
    || report?.records.find(row => row.type === 'A' && row.ttl != null)
  const ttl = ttlRow?.ttl || 0
  const remaining = ttl ? Math.max(0, ttl - Math.floor((now - checkedAt) / 1000)) : 0
  const progress = ttl ? (remaining / ttl) * 100 : 0

  async function run(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setReport(null)
    const target = domain.trim()
    const resolver = server === 'custom' ? customServer.trim() : server
    try {
      const params = new URLSearchParams({ name: target, type, server: resolver })
      const result = await api(`/api/domain-report?${params}`)
      setReport(result)
      setCheckedAt(Date.now())
      setNow(Date.now())
      setView('records')
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function copyText(label, text) {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(label)
      window.setTimeout(() => setCopied(''), 1800)
    } catch {
      setError('Clipboard access is unavailable in this browser.')
    }
  }

  function terminalOutput() {
    const output = recordRows.flatMap(row => row.records.map(value =>
      `${row.name} ${row.ttl ?? 0} IN ${row.type} ${value}`
    ))
    return [
      `$ dig @${report.query.server} ${report.target} ${report.query.type}`,
      ...output,
      `;; ${output.length} answer${output.length === 1 ? '' : 's'}`
    ].join('\n')
  }

  const resolverRows = report?.propagation || []
  const shownResolvers = showAllResolvers ? resolverRows : resolverRows.slice(0, 6)
  const aRecords = report?.records.find(row => row.type === 'A')?.records || []
  const aaaaRecords = report?.records.find(row => row.type === 'AAAA')?.records || []
  const nsRecords = report?.records.find(row => row.type === 'NS')?.records || []
  const cnameRecords = report?.records.find(row => row.type === 'CNAME')?.records || []
  const asnRecord = report?.ipInfo?.['asn (number | prefix | country)']?.[0] || ''
  const asn = asnRecord.match(/(?:AS)?(\d+)\s*\|/i)?.[1]
  const providerHint = asn ? CDN_ASNS[asn] || `AS${asn}` : report?.ipInfo?.error ? 'Lookup unavailable' : 'Not identified'

  return <div className="domain-explorer">
    <form className="dig-form" onSubmit={run}>
      <label className="dns-name-label" htmlFor="domain-query">DNS name</label>
      <input
        id="domain-query"
        className="domain-input mono"
        required
        value={domain}
        onChange={event => setDomain(event.target.value)}
        placeholder="example.com"
      />
      <select aria-label="DNS record type" value={type} onChange={event => setType(event.target.value)}>
        <option value="ALL">ALL</option>
        {(meta.types || []).map(value => <option key={value}>{value}</option>)}
      </select>
      <button className="dig-submit" disabled={busy}>{busy ? 'Checking…' : 'Lookup'}</button>
      <div className="resolver-toolbar">
        <span className="toolbar-label">@server</span>
        {RESOLVER_CHOICES.map(([label, ip]) => <button
          type="button"
          key={ip}
          className={`resolver-choice ${server === ip ? 'active' : ''}`}
          onClick={() => setServer(ip)}
        >{label} <span>{ip}</span></button>)}
        <button type="button" className={`resolver-choice ${server === 'custom' ? 'active' : ''}`} onClick={() => setServer('custom')}>Custom</button>
        {server === 'custom' && <input
          aria-label="Custom DNS server IP"
          className="custom-resolver"
          value={customServer}
          onChange={event => setCustomServer(event.target.value)}
          placeholder="Public DNS server IP"
          required
        />}
        <span className="resolver-current">Using: {server === 'custom' ? customServer || 'Custom' : RESOLVER_CHOICES.find(([, ip]) => ip === server)?.[0] || server}</span>
      </div>
      <div className="quick-types">
        <span className="toolbar-label">Quick</span>
        {QUICK_TYPES.map(value => <button
          type="button"
          key={value}
          className={`quick-type ${type === value ? 'active' : ''}`}
          onClick={() => setType(value)}
        >{value}</button>)}
      </div>
    </form>
    {error && <p className="bad">{error}</p>}
    {!report && !busy && <div className="explorer-empty">
      <span className="empty-orbit">N</span>
      <strong>One domain. The whole picture.</strong>
      <p>Run a lookup to inspect DNS records, resolver consistency, email posture, and network details together.</p>
    </div>}
    {busy && <div className="report-loading"><span className="loading-pulse"></span><span>Resolving records and running domain checks…</span></div>}
    {report && checks && <div className="domain-report-grid">
      <div className="report-main-column">
        <section className="report-panel results-panel">
          <div className="report-panel-heading">
            <div className="panel-title"><span className="live-indicator"></span><div><span className="section-kicker">DNS LOOKUP RESULTS</span><h2>{report.target}</h2></div></div>
            <div className="report-meta"><span>dig</span><span>@ {report.query.server}</span><time>{new Date(checkedAt).toLocaleTimeString()}</time></div>
          </div>
          <ResultTabs view={view} onChange={setView} />
          <div className="report-view">
            {view === 'records' && <RecordTable rows={recordRows} />}
            {view === 'terminal' && <pre className="terminal-output">{terminalOutput()}</pre>}
            {view === 'analysis' && <div className="insight-list">
              {checks.rows.filter(row => row.tone !== 'good').map(row =>
                <article key={row.label}><span className={`insight-mark ${row.tone}`}></span><div><strong>{row.label}: {row.value}</strong><p>{row.label === 'DKIM' ? 'Only the common default selector was checked; your domain may use a different selector.' : row.label === 'DNSSEC' ? 'This reflects the recursive resolver response, not an independent DNSSEC chain audit.' : `Review the ${row.label} result when assessing this domain.`}</p></div></article>
              )}
              {report.email?.advice?.map((tip, index) => <article key={`tip-${index}`}><span className="insight-mark warn"></span><div><strong>Mail configuration</strong><p>{tip}</p></div></article>)}
              {!checks.rows.some(row => row.tone !== 'good') && !report.email?.advice?.length && <p className="empty-state">No issues found by these DNS hygiene checks.</p>}
            </div>}
            {view === 'graph' && <ResolutionFlow report={report} />}
          </div>
          <div className="report-actions">
            <span>{recordRows.reduce((sum, row) => sum + row.records.length, 0)} answer(s)</span>
            <button type="button" onClick={() => copyText('url', `${window.location.origin}/api/reports/${report.reportId}`)}>{copied === 'url' ? 'Copied link' : 'Copy report URL'}</button>
            <button type="button" onClick={() => copyText('output', terminalOutput())}>{copied === 'output' ? 'Copied output' : 'Copy output'}</button>
          </div>
        </section>

        <section className="report-panel propagation-panel">
          <div className="report-panel-heading compact">
            <div><span className="section-kicker">DNS PROPAGATION TRACKER</span><h2>Resolver comparison</h2></div>
            <span className="panel-metric">{report.query.type === 'ALL' ? 'A' : report.query.type} · {resolverRows.length} resolvers</span>
          </div>
          <div className="propagation-list">{shownResolvers.map(row => <article key={row.resolver}>
            <div className="resolver-name"><strong>{row.resolver}</strong><span>{row.server}</span></div>
            <span className={row.status === 'OK' ? 'resolver-answer mono' : 'resolver-answer report-error'}>{row.status === 'OK' ? row.records.slice(0, 2).join(', ') || 'No answer' : row.status}</span>
            <span className={`latency ${row.status === 'OK' ? '' : 'failed'}`}>{row.ms}ms</span>
            <span className={`probe-mark ${row.status === 'OK' ? 'good' : 'bad'}`}>{row.status === 'OK' ? '✓' : '!'}</span>
          </article>)}</div>
          {resolverRows.length > 6 && <button className="show-resolvers" type="button" onClick={() => setShowAllResolvers(!showAllResolvers)}>{showAllResolvers ? 'Show fewer resolvers' : `Show all ${resolverRows.length} resolvers`}</button>}
          <div className="ttl-tracker">
            <div className="ttl-caption"><span>TTL countdown · cache refresh estimate</span><strong>{ttl ? `${remaining}s remaining` : 'TTL unavailable'}</strong></div>
            <div className="ttl-track"><span style={{ width: `${progress}%` }} /></div>
            <div className="ttl-scale"><span>0s</span><span>{ttl || 0}s</span></div>
          </div>
        </section>
      </div>

      <aside className="report-side-column">
        <section className="report-panel security-panel">
          <div className="report-panel-heading compact">
            <div><span className="section-kicker">SECURITY SCANNER</span><h2>DNS hygiene</h2></div>
            <span className="panel-metric">Heuristic</span>
          </div>
          <div className="security-score-row">
            <div className="score-ring" style={{ '--score': `${checks.score ?? 0}%` }}><strong>{checks.score ?? '—'}</strong><span>SCORE</span></div>
            <p>Evidence-weighted estimate.<br />Not a full security audit.</p>
          </div>
          <div className="security-checks">{checks.rows.map(row => <article key={row.label}>
            <span className="security-label">{row.label}</span>
            <span className="security-result">
              <span className={`security-value ${row.tone}`}>{row.value}</span>
              <small className="security-points">{checks.scoreChecks.find(check => check.label === row.label)?.points ?? '—'}/{checks.scoreChecks.find(check => check.label === row.label)?.max ?? '—'}</small>
            </span>
          </article>)}</div>
          <p className="security-note">Points appear only for checks with usable evidence. SPF ~all gets partial credit; a missing default DKIM selector and no CNAME are not scored. DNSSEC uses Google Public DNS over HTTPS, not independent chain validation.</p>
        </section>

        <DohResolverPanel resolvers={report.dohResolvers || []} />

        <section className="report-panel infrastructure-panel">
          <div className="report-panel-heading compact">
            <div><span className="section-kicker">INFRASTRUCTURE</span><h2>Domain footprint</h2></div>
          </div>
          <div className="infrastructure-list">
            <article><span>IPv4</span><strong>{aRecords.length ? `${aRecords.length} address(es)` : 'Not configured'}</strong></article>
            <article><span>IPv6</span><strong>{aaaaRecords.length ? `${aaaaRecords.length} address(es)` : 'Not configured'}</strong></article>
            <article><span>Name servers</span><strong>{nsRecords.length || 'Not found'}</strong></article>
            <article><span>Alias</span><strong>{cnameRecords[0] || 'Direct / none'}</strong></article>
            <article><span>Network hint</span><strong>{providerHint}</strong></article>
          </div>
          {report.ipInfo?.error && <p className="panel-description">IP/ASN lookup unavailable: {report.ipInfo.error}</p>}
        </section>
      </aside>
    </div>}
  </div>
}

export default DomainReport
