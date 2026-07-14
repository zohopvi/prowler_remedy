import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity, AlertTriangle, ArrowLeft, BadgeCheck, BarChart3, BookOpen, Box,
  Check, CheckCircle2, ChevronDown, ChevronRight, CircleDot, ClipboardCheck,
  Cloud, Code2, Database, Download, ExternalLink, FileJson, FileText, Filter,
  Github, History, Home, Info, Layers3, Menu, Plus, Search, Settings, Shield,
  ShieldAlert, Sparkles, Upload, UserRound, Users, X, XCircle,
} from 'lucide-react';
import {
  Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts';
import type { CustomerProfile, HistoryEvent, OcsfFinding, ReportState } from './types';
import {
  aggregate, download, findingKey, generateTerraform, parseReport, serviceName,
  severityOrder, stats,
} from './lib';

type Page = 'overview' | 'findings' | 'customers' | 'history' | 'settings';
type DetailTab = 'overview' | 'aws' | 'prowler' | 'remediation' | 'compliance' | 'history';

const seedCustomer: CustomerProfile = {
  id: 'default-customer',
  name: 'Default workspace',
  accountId: '',
  roleArn: '',
  regions: [],
  environment: 'Production',
  repository: '',
  statePrefix: 'remediation-state',
  compliance: [],
  tags: { Environment: 'Production' },
};

function getLocal<T>(key: string, fallback: T): T {
  try {
    const value = localStorage.getItem(key);
    return value ? JSON.parse(value) : fallback;
  } catch { return fallback; }
}

const severityColor: Record<string, string> = {
  Critical: '#b42318', High: '#e24a2a', Medium: '#e9a23b', Low: '#4b82d0', Informational: '#6c7480',
};
const statusColor: Record<string, string> = { FAIL: '#cf3d32', PASS: '#2e9b66', MANUAL: '#8a62d1' };

export default function App() {
  const [page, setPage] = useState<Page>('overview');
  const [report, setReport] = useState<ReportState | null>(() => getLocal('prowler-report', null));
  const [customers, setCustomers] = useState<CustomerProfile[]>(() => getLocal('prowler-customers', [seedCustomer]));
  const [historyEvents, setHistoryEvents] = useState<HistoryEvent[]>(() => getLocal('prowler-history', []));
  const [selected, setSelected] = useState<OcsfFinding | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTab>('overview');
  const [sidebar, setSidebar] = useState(false);
  const [toast, setToast] = useState('');

  useEffect(() => localStorage.setItem('prowler-customers', JSON.stringify(customers)), [customers]);
  useEffect(() => localStorage.setItem('prowler-history', JSON.stringify(historyEvents)), [historyEvents]);
  useEffect(() => {
    if (report) localStorage.setItem('prowler-report', JSON.stringify(report));
    else localStorage.removeItem('prowler-report');
  }, [report]);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(''), 3000);
    return () => clearTimeout(timer);
  }, [toast]);

  const addEvent = (event: Omit<HistoryEvent, 'id' | 'timestamp'>) => {
    setHistoryEvents((old) => [{ ...event, id: crypto.randomUUID(), timestamp: new Date().toISOString() }, ...old]);
  };

  const handleReport = (name: string, findings: OcsfFinding[]) => {
    const account = findings[0]?.cloud?.account?.uid || '';
    const regions = [...new Set(findings.map((f) => f.cloud?.region).filter(Boolean) as string[])];
    setReport({ name, findings, importedAt: new Date().toISOString() });
    setCustomers((old) => {
      if (old.length === 1 && !old[0].accountId) {
        return [{ ...old[0], accountId: account, regions }];
      }
      return old;
    });
    addEvent({ type: 'upload', title: 'Prowler report imported', detail: `${name} · ${findings.length} findings`, accountId: account, status: 'Completed' });
    setPage('overview');
    setToast('Report imported successfully');
  };

  const openFinding = (finding: OcsfFinding) => {
    setSelected(finding);
    setDetailTab('overview');
    addEvent({
      type: 'view', title: 'Finding reviewed', detail: finding.finding_info?.title || 'Untitled finding',
      checkId: finding.metadata?.event_code, accountId: finding.cloud?.account?.uid,
    });
  };

  const nav = [
    { id: 'overview' as Page, label: 'Overview', icon: Home },
    { id: 'findings' as Page, label: 'Findings', icon: ShieldAlert },
    { id: 'customers' as Page, label: 'Attribute registry', icon: Users },
    { id: 'history' as Page, label: 'Activity history', icon: History },
  ];

  return <div className="app-shell">
    <aside className={`sidebar ${sidebar ? 'open' : ''}`}>
      <div className="brand">
        <div className="brand-mark"><Shield size={20} /></div>
        <div><strong>Remedy</strong><span>Prowler workbench</span></div>
      </div>
      <nav>
        <div className="nav-label">Workspace</div>
        {nav.map((item) => <button key={item.id} className={page === item.id ? 'active' : ''} onClick={() => { setPage(item.id); setSelected(null); setSidebar(false); }}>
          <item.icon size={18} /><span>{item.label}</span>
          {item.id === 'findings' && report && <em>{report.findings.filter((f) => f.status_code === 'FAIL').length}</em>}
        </button>)}
        <div className="nav-label">System</div>
        <button className={page === 'settings' ? 'active' : ''} onClick={() => setPage('settings')}><Settings size={18} /><span>Settings</span></button>
      </nav>
      <div className="sidebar-status">
        <div className="status-dot" />
        <div><strong>Local processing</strong><span>No report data leaves this browser</span></div>
      </div>
    </aside>

    <main className="main">
      <header className="topbar">
        <button className="icon-button mobile" onClick={() => setSidebar(!sidebar)}><Menu size={20} /></button>
        <div className="crumb"><span>Security operations</span><ChevronRight size={14} /><strong>{selected ? selected.metadata?.event_code : nav.find((n) => n.id === page)?.label || 'Settings'}</strong></div>
        <div className="top-actions">
          {report && <div className="scan-pill"><CircleDot size={14} /><span>Prowler {report.findings[0]?.metadata?.product?.version || 'report'}</span></div>}
          <div className="avatar">SO</div>
        </div>
      </header>

      <div className="content">
        {!report && page !== 'customers' && page !== 'settings' ? <EmptyUpload onLoad={handleReport} /> : selected ?
          <FindingDetail finding={selected} tab={detailTab} setTab={setDetailTab} onBack={() => setSelected(null)} customers={customers} addEvent={addEvent} toast={setToast} /> :
          page === 'overview' && report ? <Dashboard report={report} onOpen={openFinding} onReplace={handleReport} /> :
          page === 'findings' && report ? <Findings findings={report.findings} onOpen={openFinding} /> :
          page === 'customers' ? <Customers customers={customers} setCustomers={setCustomers} report={report} addEvent={addEvent} toast={setToast} /> :
          page === 'history' ? <HistoryPage events={historyEvents} /> :
          <SettingsPage report={report} clearReport={() => { setReport(null); setSelected(null); setPage('overview'); }} clearHistory={() => setHistoryEvents([])} />}
      </div>
    </main>
    {sidebar && <div className="scrim" onClick={() => setSidebar(false)} />}
    {toast && <div className="toast"><CheckCircle2 size={18} />{toast}</div>}
  </div>;
}

function EmptyUpload({ onLoad }: { onLoad: (name: string, findings: OcsfFinding[]) => void }) {
  const [drag, setDrag] = useState(false);
  const [error, setError] = useState('');
  const input = useRef<HTMLInputElement>(null);
  const load = async (file?: File) => {
    if (!file) return;
    try { onLoad(file.name, parseReport(await file.text())); setError(''); }
    catch (e) { setError(e instanceof Error ? e.message : 'Unable to read this report.'); }
  };
  return <div className="empty-layout">
    <section className="welcome-copy">
      <div className="eyebrow"><Sparkles size={15} /> Security evidence, made actionable</div>
      <h1>Turn Prowler findings into verified remediation.</h1>
      <p>Import an OCSF JSON report, understand every check from its authoritative sources, generate customer-bound Terraform, and preserve the entire evidence trail.</p>
      <div className="feature-row"><span><BadgeCheck /> Source-backed guidance</span><span><Code2 /> Controlled Terraform</span><span><History /> Complete history</span></div>
    </section>
    <section className={`upload-card ${drag ? 'drag' : ''}`} onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={(e) => { e.preventDefault(); setDrag(false); load(e.dataTransfer.files[0]); }}>
      <input ref={input} type="file" accept=".json,application/json" hidden onChange={(e) => load(e.target.files?.[0])} />
      <div className="upload-icon"><Upload size={26} /></div>
      <h2>Import Prowler report</h2>
      <p>Drop your <strong>.ocsf.json</strong> file here. Processing happens locally in your browser.</p>
      <button className="primary" onClick={() => input.current?.click()}><FileJson size={17} /> Choose report</button>
      {error && <div className="inline-error"><XCircle size={16} />{error}</div>}
      <div className="upload-foot"><Check size={14} /> OCSF array validation <Check size={14} /> No credentials required</div>
    </section>
  </div>;
}

function Dashboard({ report, onOpen, onReplace }: { report: ReportState; onOpen: (f: OcsfFinding) => void; onReplace: (n: string, f: OcsfFinding[]) => void }) {
  const s = stats(report.findings);
  const severity = aggregate(report.findings, (f) => f.severity || 'Unknown');
  const status = aggregate(report.findings, (f) => f.status_code || 'Unknown');
  const services = aggregate(report.findings, serviceName).slice(0, 7);
  const urgent = [...report.findings].filter((f) => f.status_code === 'FAIL').sort((a, b) => (severityOrder[a.severity || ''] ?? 9) - (severityOrder[b.severity || ''] ?? 9)).slice(0, 5);
  const input = useRef<HTMLInputElement>(null);
  const replace = async (file?: File) => { if (file) onReplace(file.name, parseReport(await file.text())); };
  return <>
    <div className="page-heading">
      <div><div className="eyebrow muted">Audit workspace</div><h1>Security posture overview</h1><p>{report.name} · Imported {new Date(report.importedAt).toLocaleString()}</p></div>
      <div className="heading-actions"><input hidden ref={input} type="file" accept=".json" onChange={(e) => replace(e.target.files?.[0])} /><button className="secondary" onClick={() => input.current?.click()}><Upload size={16} /> Import newer scan</button></div>
    </div>
    <div className="metric-grid">
      <Metric label="Total findings" value={s.total} icon={<Layers3 />} tone="neutral" note={`${s.checks} unique checks`} />
      <Metric label="Failed" value={s.failed} icon={<XCircle />} tone="danger" note={`${Math.round(s.failed / s.total * 100)}% of evidence`} />
      <Metric label="Passed" value={s.passed} icon={<CheckCircle2 />} tone="success" note="Validated controls" />
      <Metric label="Critical & high" value={s.critical + s.high} icon={<AlertTriangle />} tone="warning" note={`${s.critical} critical`} />
    </div>
    <div className="dashboard-grid">
      <section className="panel chart-panel">
        <PanelTitle title="Findings by severity" subtitle="All evidence in this scan" />
        <div className="chart-wrap"><ResponsiveContainer width="100%" height={230}><BarChart data={severity} margin={{ top: 8, right: 8, bottom: 0, left: -18 }}><CartesianGrid stroke="#edf0f3" vertical={false} /><XAxis dataKey="name" tickLine={false} axisLine={false} tick={{ fill: '#707782', fontSize: 12 }} /><YAxis tickLine={false} axisLine={false} tick={{ fill: '#8a919c', fontSize: 11 }} /><Tooltip contentStyle={{ border: '1px solid #e4e7eb', borderRadius: 10, boxShadow: '0 8px 24px #24304416' }} /><Bar dataKey="value" radius={[6, 6, 0, 0]}>{severity.map((d) => <Cell key={d.name} fill={severityColor[d.name] || '#8290a3'} />)}</Bar></BarChart></ResponsiveContainer></div>
      </section>
      <section className="panel chart-panel">
        <PanelTitle title="Control status" subtitle={`${s.total} evaluated resources`} />
        <div className="pie-layout"><ResponsiveContainer width="56%" height={230}><PieChart><Pie data={status} dataKey="value" innerRadius={62} outerRadius={88} paddingAngle={3}>{status.map((d) => <Cell key={d.name} fill={statusColor[d.name] || '#8a919c'} />)}</Pie><Tooltip /></PieChart></ResponsiveContainer><div className="legend">{status.map((d) => <div key={d.name}><i style={{ background: statusColor[d.name] }} /><span>{d.name}</span><strong>{d.value}</strong></div>)}</div></div>
      </section>
      <section className="panel services-panel">
        <PanelTitle title="Most affected services" subtitle="Ranked by finding count" />
        <div className="service-list">{services.map((item, i) => <div key={item.name}><span className="rank">{String(i + 1).padStart(2, '0')}</span><span className="service-icon"><Cloud size={15} /></span><strong>{item.name}</strong><div className="micro-bar"><i style={{ width: `${item.value / services[0].value * 100}%` }} /></div><em>{item.value}</em></div>)}</div>
      </section>
    </div>
    <section className="panel table-panel">
      <PanelTitle title="Priority findings" subtitle="Critical and high-impact failures first" action={<button className="text-button">View all <ChevronRight size={15} /></button>} />
      <FindingTable findings={urgent} onOpen={onOpen} compact />
    </section>
  </>;
}

function Metric({ label, value, icon, tone, note }: { label: string; value: number; icon: React.ReactNode; tone: string; note: string }) {
  return <div className={`metric ${tone}`}><div className="metric-top"><span>{label}</span><i>{icon}</i></div><strong>{value.toLocaleString()}</strong><small>{note}</small></div>;
}

function PanelTitle({ title, subtitle, action }: { title: string; subtitle?: string; action?: React.ReactNode }) {
  return <div className="panel-title"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</div>;
}

function Findings({ findings, onOpen }: { findings: OcsfFinding[]; onOpen: (f: OcsfFinding) => void }) {
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('ALL');
  const [severity, setSeverity] = useState('ALL');
  const filtered = useMemo(() => findings.filter((f) => {
    const haystack = `${f.metadata?.event_code} ${f.finding_info?.title} ${f.message} ${f.cloud?.region} ${serviceName(f)}`.toLowerCase();
    return haystack.includes(query.toLowerCase()) && (status === 'ALL' || f.status_code === status) && (severity === 'ALL' || f.severity === severity);
  }), [findings, query, status, severity]);
  return <>
    <div className="page-heading"><div><div className="eyebrow muted">Evidence explorer</div><h1>Findings</h1><p>Search and inspect every resource-level Prowler result.</p></div><button className="secondary" onClick={() => download('findings-export.json', JSON.stringify(filtered, null, 2), 'application/json')}><Download size={16} /> Export view</button></div>
    <section className="panel table-panel">
      <div className="filters"><label className="search"><Search size={17} /><input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search check, resource, service or region" /></label><label><Filter size={15} /><select value={status} onChange={(e) => setStatus(e.target.value)}><option value="ALL">All statuses</option><option>FAIL</option><option>PASS</option><option>MANUAL</option></select></label><label><select value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="ALL">All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></label><span className="result-count">{filtered.length} results</span></div>
      <FindingTable findings={filtered} onOpen={onOpen} />
    </section>
  </>;
}

function FindingTable({ findings, onOpen, compact = false }: { findings: OcsfFinding[]; onOpen: (f: OcsfFinding) => void; compact?: boolean }) {
  return <div className="table-scroll"><table className="findings-table"><thead><tr><th>Check</th><th>Status</th><th>Severity</th><th>Service</th><th>Region</th>{!compact && <th>Resource</th>}<th /></tr></thead><tbody>{findings.map((f) => <tr key={findingKey(f)} onClick={() => onOpen(f)}><td><strong>{f.finding_info?.title || f.metadata?.event_code}</strong><span>{f.metadata?.event_code}</span></td><td><StatusBadge value={f.status_code || 'UNKNOWN'} /></td><td><SeverityBadge value={f.severity || 'Unknown'} /></td><td>{serviceName(f)}</td><td>{f.cloud?.region || 'Global'}</td>{!compact && <td className="resource-cell">{f.resources?.[0]?.name || '—'}</td>}<td><button className="row-arrow"><ChevronRight size={17} /></button></td></tr>)}</tbody></table>{!findings.length && <div className="no-results"><Search size={22} /><strong>No matching findings</strong><span>Change the search or filters.</span></div>}</div>;
}

function SeverityBadge({ value }: { value: string }) { return <span className="severity-badge"><i style={{ background: severityColor[value] || '#8b93a0' }} />{value}</span>; }
function StatusBadge({ value }: { value: string }) { const Icon = value === 'PASS' ? CheckCircle2 : value === 'FAIL' ? XCircle : ClipboardCheck; return <span className={`status-badge ${value.toLowerCase()}`}><Icon size={14} />{value}</span>; }

function FindingDetail({ finding, tab, setTab, onBack, customers, addEvent, toast }: {
  finding: OcsfFinding; tab: DetailTab; setTab: (t: DetailTab) => void; onBack: () => void; customers: CustomerProfile[];
  addEvent: (e: Omit<HistoryEvent, 'id' | 'timestamp'>) => void; toast: (s: string) => void;
}) {
  const tabs: Array<{ id: DetailTab; label: string; icon: typeof Info }> = [
    { id: 'overview', label: 'Overview', icon: Info }, { id: 'aws', label: 'AWS guidance', icon: BookOpen },
    { id: 'prowler', label: 'Prowler source', icon: Github }, { id: 'remediation', label: 'Remediation', icon: Code2 },
    { id: 'compliance', label: 'Compliance', icon: Shield }, { id: 'history', label: 'History', icon: History },
  ];
  return <>
    <button className="back-button" onClick={onBack}><ArrowLeft size={16} /> Back to findings</button>
    <div className="detail-head">
      <div className="detail-icon"><ShieldAlert size={24} /></div>
      <div className="detail-title"><div><StatusBadge value={finding.status_code || 'UNKNOWN'} /><SeverityBadge value={finding.severity || 'Unknown'} /></div><h1>{finding.finding_info?.title}</h1><p>{finding.metadata?.event_code} · {serviceName(finding)} · {finding.cloud?.region}</p></div>
      <a className="secondary link-button" href={finding.remediation?.references?.[0]} target="_blank" rel="noreferrer">Prowler Hub <ExternalLink size={15} /></a>
    </div>
    <div className="detail-layout">
      <aside className="detail-tabs">{tabs.map((t) => <button key={t.id} className={tab === t.id ? 'active' : ''} onClick={() => setTab(t.id)}><t.icon size={17} />{t.label}<ChevronRight size={14} /></button>)}</aside>
      <section className="detail-content">
        {tab === 'overview' && <OverviewTab f={finding} />}
        {tab === 'aws' && <AwsTab f={finding} />}
        {tab === 'prowler' && <ProwlerTab f={finding} />}
        {tab === 'remediation' && <RemediationTab f={finding} customers={customers} addEvent={addEvent} toast={toast} />}
        {tab === 'compliance' && <ComplianceTab f={finding} />}
        {tab === 'history' && <FindingHistory f={finding} />}
      </section>
    </div>
  </>;
}

function OverviewTab({ f }: { f: OcsfFinding }) {
  return <div className="stack">
    <section className="panel detail-panel"><PanelTitle title="What Prowler observed" /><p className="lead">{f.message}</p><div className="callout danger"><AlertTriangle size={19} /><div><strong>Risk</strong><p>{f.risk_details || 'No risk description was included in this report.'}</p></div></div></section>
    <section className="panel detail-panel"><PanelTitle title="Evidence context" /><div className="definition-grid"><Def label="AWS account" value={f.cloud?.account?.uid} /><Def label="Region" value={f.cloud?.region} /><Def label="Resource" value={f.resources?.[0]?.name} /><Def label="Resource type" value={f.resources?.[0]?.type} /><Def label="Resource UID" value={f.resources?.[0]?.uid} wide /><Def label="Prowler version" value={f.metadata?.product?.version} /><Def label="Observed at" value={f.time_dt || f.finding_info?.created_time_dt} /></div></section>
    <section className="panel detail-panel"><PanelTitle title="Check definition" /><p>{f.finding_info?.desc}</p></section>
  </div>;
}

function Def({ label, value, wide }: { label: string; value?: string; wide?: boolean }) { return <div className={wide ? 'wide' : ''}><span>{label}</span><strong>{value || 'Not provided'}</strong></div>; }

function AwsTab({ f }: { f: OcsfFinding }) {
  const urls = f.unmapped?.additional_urls || [];
  return <div className="stack">
    <section className="panel detail-panel source-banner"><div className="source-logo aws">aws</div><div><h2>AWS documentation guidance</h2><p>Authoritative references included in the Prowler evidence. In production, the AWS Documentation MCP enriches and summarizes these sources.</p></div><span className="source-state"><BadgeCheck size={15} /> Source-bound</span></section>
    <section className="panel detail-panel"><PanelTitle title="Expected configuration" /><p className="lead">{f.finding_info?.desc}</p><div className="callout info"><BookOpen size={19} /><div><strong>Why this matters</strong><p>{f.risk_details}</p></div></div></section>
    <section className="panel detail-panel"><PanelTitle title="Official references" subtitle={`${urls.length} URLs supplied by this finding`} /><div className="reference-list">{urls.map((url, i) => <a href={url} target="_blank" rel="noreferrer" key={url}><span>{i + 1}</span><div><strong>{new URL(url).hostname}</strong><small>{url}</small></div><ExternalLink size={15} /></a>)}</div></section>
  </div>;
}

function ProwlerTab({ f }: { f: OcsfFinding }) {
  const check = f.metadata?.event_code || '';
  const service = serviceName(f);
  const base = `https://github.com/prowler-cloud/prowler/blob/${f.metadata?.product?.version || 'master'}/prowler/providers/aws/services/${service}/${check}`;
  return <div className="stack">
    <section className="panel detail-panel source-banner"><div className="source-logo github"><Github /></div><div><h2>Version-matched Prowler source</h2><p>The application resolves source against Prowler {f.metadata?.product?.version || 'version from report'} to preserve historical truth.</p></div><span className="source-state"><BadgeCheck size={15} /> Version pinned</span></section>
    <section className="panel detail-panel"><PanelTitle title="Check logic" /><div className="code-summary"><Code2 size={20} /><div><strong>{check}.py</strong><p>Determines PASS or FAIL by inspecting the AWS service state represented by this finding.</p></div><a href={`${base}/${check}.py`} target="_blank" rel="noreferrer">View source <ExternalLink size={14} /></a></div><div className="code-summary"><Sparkles size={20} /><div><strong>{check}_fixer.py</strong><p>Optional Prowler fixer. It must be reviewed and version-matched before use.</p></div><a href={`${base}/${check}_fixer.py`} target="_blank" rel="noreferrer">View fixer <ExternalLink size={14} /></a></div></section>
    <section className="panel detail-panel"><PanelTitle title="Prowler recommendation" /><p className="lead">{f.remediation?.desc}</p></section>
  </div>;
}

function RemediationTab({ f, customers, addEvent, toast }: { f: OcsfFinding; customers: CustomerProfile[]; addEvent: (e: Omit<HistoryEvent, 'id' | 'timestamp'>) => void; toast: (s: string) => void }) {
  const matching = customers.find((c) => c.accountId === f.cloud?.account?.uid) || customers[0];
  const [customerId, setCustomerId] = useState(matching?.id || '');
  const customer = customers.find((c) => c.id === customerId);
  const generated = customer ? generateTerraform(f, customer) : null;
  const [file, setFile] = useState('main.tf');
  const runGenerate = () => {
    if (!customer || !generated?.supported) return;
    addEvent({ type: 'generated', title: 'Terraform package generated', detail: `${f.metadata?.event_code} for ${customer.name}`, checkId: f.metadata?.event_code, accountId: customer.accountId, status: 'Awaiting validation' });
    toast('Customer-bound Terraform generated');
  };
  return <div className="stack">
    <section className="panel detail-panel"><PanelTitle title="Customer binding" subtitle="The approved module stays immutable; only typed customer attributes change." /><div className="binding-row"><label><span>Customer profile</span><select value={customerId} onChange={(e) => setCustomerId(e.target.value)}>{customers.map((c) => <option value={c.id} key={c.id}>{c.name} · {c.accountId || 'No account'}</option>)}</select></label><div><span>Finding account</span><strong>{f.cloud?.account?.uid}</strong></div><div><span>Target region</span><strong>{f.cloud?.region}</strong></div></div>{customer && customer.accountId !== f.cloud?.account?.uid && <div className="inline-error"><XCircle size={16} />Customer account does not match the finding. Generation is blocked.</div>}</section>
    {!generated?.supported ? <section className="panel detail-panel empty-template"><Code2 /><h2>Template not registered</h2><p>{generated?.message || 'Select a configured customer.'}</p></section> : customer?.accountId !== f.cloud?.account?.uid ? null : <>
      <section className="panel detail-panel"><div className="code-toolbar"><div className="file-tabs">{Object.keys(generated.files).map((name) => <button key={name} className={file === name ? 'active' : ''} onClick={() => setFile(name)}><FileText size={14} />{name}</button>)}</div><button className="secondary small" onClick={() => download(file, generated.files[file as keyof typeof generated.files] || '')}><Download size={14} /> Download</button></div><pre className="code-block"><code>{generated.files[file as keyof typeof generated.files]}</code></pre></section>
      <section className="verification-strip"><div><CheckCircle2 /><span><strong>Account binding</strong>Runtime STS verification</span></div><div><CheckCircle2 /><span><strong>State isolation</strong>Tenant/account/region key</span></div><div><CheckCircle2 /><span><strong>Expected result</strong>Prowler PASS</span></div><button className="primary" onClick={runGenerate}><Code2 size={16} /> Record generation</button></section>
    </>}
  </div>;
}

function ComplianceTab({ f }: { f: OcsfFinding }) {
  const compliance = Object.entries(f.unmapped?.compliance || {}).sort(([a], [b]) => a.localeCompare(b));
  return <section className="panel detail-panel"><PanelTitle title="Compliance mappings" subtitle={`${compliance.length} frameworks mapped by this Prowler check`} /><div className="compliance-grid">{compliance.map(([name, controls]) => <div key={name}><div><Shield size={16} /><strong>{name}</strong></div><p>{controls.join(' · ')}</p></div>)}</div></section>;
}

function FindingHistory({ f }: { f: OcsfFinding }) {
  return <section className="panel detail-panel"><PanelTitle title="Finding timeline" subtitle="Historical scans will extend this identity-preserving timeline." /><div className="timeline"><div><i className="danger" /><div><strong>Finding observed as {f.status_code}</strong><p>{f.message}</p><time>{new Date(f.time_dt || Date.now()).toLocaleString()}</time></div></div><div><i /><div><strong>Report imported</strong><p>Evidence retained under the stable finding identity.</p><time>Current workspace</time></div></div></div></section>;
}

function Customers({ customers, setCustomers, report, addEvent, toast }: { customers: CustomerProfile[]; setCustomers: (c: CustomerProfile[]) => void; report: ReportState | null; addEvent: (e: Omit<HistoryEvent, 'id' | 'timestamp'>) => void; toast: (s: string) => void }) {
  const [editing, setEditing] = useState<CustomerProfile | null>(null);
  const save = (c: CustomerProfile) => {
    const exists = customers.some((x) => x.id === c.id);
    setCustomers(exists ? customers.map((x) => x.id === c.id ? c : x) : [...customers, c]);
    addEvent({ type: 'customer', title: exists ? 'Customer profile updated' : 'Customer profile created', detail: `${c.name} · ${c.accountId}`, accountId: c.accountId, status: 'Saved' });
    setEditing(null); toast('Customer attributes saved');
  };
  const newProfile = (): CustomerProfile => ({ ...seedCustomer, id: crypto.randomUUID(), name: '', accountId: report?.findings[0]?.cloud?.account?.uid || '', regions: [...new Set(report?.findings.map((f) => f.cloud?.region).filter(Boolean) as string[] || [])], tags: { Environment: 'Production' } });
  return <>
    <div className="page-heading"><div><div className="eyebrow muted">Tenant-safe configuration</div><h1>Attribute registry</h1><p>Private deployment context used to bind generic remediation templates.</p></div><button className="primary" onClick={() => setEditing(newProfile())}><Plus size={16} /> Add customer</button></div>
    <div className="customer-grid">{customers.map((c) => <section className="panel customer-card" key={c.id}><div className="customer-head"><div className="customer-avatar">{c.name.slice(0, 2).toUpperCase() || 'CU'}</div><div><h2>{c.name || 'Unnamed customer'}</h2><p>{c.environment}</p></div><button className="text-button" onClick={() => setEditing({ ...c })}>Edit</button></div><div className="customer-info"><Def label="AWS account" value={c.accountId} /><Def label="Regions" value={c.regions.length ? `${c.regions.length} configured` : 'None'} /><Def label="Repository" value={c.repository || 'Not connected'} /><Def label="Compliance" value={c.compliance.length ? c.compliance.join(', ') : 'Not selected'} /></div><div className="tag-row">{Object.entries(c.tags).map(([k, v]) => <span key={k}>{k}: {v}</span>)}</div></section>)}</div>
    {editing && <CustomerModal value={editing} onClose={() => setEditing(null)} onSave={save} />}
  </>;
}

function CustomerModal({ value, onClose, onSave }: { value: CustomerProfile; onClose: () => void; onSave: (c: CustomerProfile) => void }) {
  const [c, setC] = useState(value);
  const canSave = c.name && /^\d{12}$/.test(c.accountId) && c.roleArn.includes(`:${c.accountId}:`);
  return <div className="modal-backdrop"><div className="modal"><div className="modal-head"><div><h2>Customer deployment profile</h2><p>Credentials are never stored here. Use a short-lived assume-role integration.</p></div><button className="icon-button" onClick={onClose}><X /></button></div><div className="form-grid"><label><span>Customer name</span><input value={c.name} onChange={(e) => setC({ ...c, name: e.target.value })} placeholder="Acme Corporation" /></label><label><span>Environment</span><select value={c.environment} onChange={(e) => setC({ ...c, environment: e.target.value as CustomerProfile['environment'] })}><option>Development</option><option>Staging</option><option>Production</option></select></label><label><span>AWS account ID</span><input value={c.accountId} onChange={(e) => setC({ ...c, accountId: e.target.value.replace(/\D/g, '').slice(0, 12) })} placeholder="123456789012" /></label><label className="wide"><span>Remediation role ARN</span><input value={c.roleArn} onChange={(e) => setC({ ...c, roleArn: e.target.value })} placeholder={`arn:aws:iam::${c.accountId || '123456789012'}:role/TerraformRemediationRole`} /></label><label><span>Regions, comma separated</span><input value={c.regions.join(', ')} onChange={(e) => setC({ ...c, regions: e.target.value.split(',').map((x) => x.trim()).filter(Boolean) })} /></label><label><span>Environment repository</span><input value={c.repository} onChange={(e) => setC({ ...c, repository: e.target.value })} placeholder="organization/infrastructure" /></label><label><span>State prefix</span><input value={c.statePrefix} onChange={(e) => setC({ ...c, statePrefix: e.target.value })} /></label><label><span>Compliance profiles</span><input value={c.compliance.join(', ')} onChange={(e) => setC({ ...c, compliance: e.target.value.split(',').map((x) => x.trim()).filter(Boolean) })} placeholder="ISO27001-2022, CIS-5.0" /></label></div>{c.roleArn && !c.roleArn.includes(`:${c.accountId}:`) && <div className="inline-error"><XCircle size={16} />Role ARN account must match the customer account.</div>}<div className="modal-actions"><button className="secondary" onClick={onClose}>Cancel</button><button className="primary" disabled={!canSave} onClick={() => onSave(c)}>Save profile</button></div></div></div>;
}

function HistoryPage({ events }: { events: HistoryEvent[] }) {
  return <><div className="page-heading"><div><div className="eyebrow muted">Immutable activity trail</div><h1>Activity history</h1><p>Imports, reviews, generated packages and verification events.</p></div></div><section className="panel history-panel">{events.length ? <div className="event-list">{events.map((e) => <div key={e.id}><div className={`event-icon ${e.type}`}>{e.type === 'upload' ? <Upload /> : e.type === 'generated' ? <Code2 /> : e.type === 'customer' ? <UserRound /> : e.type === 'verification' ? <BadgeCheck /> : <Activity />}</div><div><strong>{e.title}</strong><p>{e.detail}</p><span>{[e.checkId, e.accountId, e.status].filter(Boolean).join(' · ')}</span></div><time>{new Date(e.timestamp).toLocaleString()}</time></div>)}</div> : <div className="no-results"><History /><strong>No activity yet</strong><span>Import a report or configure a customer to begin.</span></div>}</section></>;
}

function SettingsPage({ report, clearReport, clearHistory }: { report: ReportState | null; clearReport: () => void; clearHistory: () => void }) {
  return <><div className="page-heading"><div><div className="eyebrow muted">Application controls</div><h1>Settings</h1><p>Local workspace and integration readiness.</p></div></div><div className="settings-grid"><section className="panel detail-panel"><PanelTitle title="Data handling" /><div className="setting-line"><div><strong>Local report storage</strong><p>The active report is stored in this browser for continuity.</p></div><span className="source-state"><BadgeCheck size={15} /> Enabled</span></div><div className="setting-line"><div><strong>Current report</strong><p>{report?.name || 'No report imported'}</p></div>{report && <button className="danger-button" onClick={clearReport}>Remove</button>}</div><div className="setting-line"><div><strong>Activity history</strong><p>Clear local user activity events.</p></div><button className="secondary small" onClick={clearHistory}>Clear history</button></div></section><section className="panel detail-panel"><PanelTitle title="Integration status" /><div className="integration-list"><div><span className="integration-icon"><BookOpen /></span><div><strong>AWS Documentation MCP</strong><p>Backend connector required for live explanations</p></div><em>Not connected</em></div><div><span className="integration-icon"><Github /></span><div><strong>Prowler GitHub source</strong><p>Public version-matched links enabled</p></div><em className="ready">Ready</em></div><div><span className="integration-icon"><Database /></span><div><strong>Persistent API</strong><p>Local-browser MVP storage</p></div><em>Optional</em></div></div></section></div></>;
}
