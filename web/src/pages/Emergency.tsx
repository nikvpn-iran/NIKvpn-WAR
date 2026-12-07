import { useState } from 'react'
import type { FormEvent } from 'react'
import { ArrowLeft, FlaskConical, Globe2, ListChecks, ShieldCheck, Sparkles, Timer, Zap } from 'lucide-react'
import { api } from '../api'
import type { EmergencyResponse, ProbeRequest } from '../types'
import { isTunnelHealthy, number } from '../utils'
import { useWorkspace } from '../workspace'
import { Badge, Button, CardHeader, EmptyState, Field, Notice, PageHeader, ResultRow } from '../components/ui'

export function Emergency() {
  const { state, perform, pending } = useWorkspace()
  const [batch, setBatch] = useState<EmergencyResponse | null>(null)
  const [request, setRequest] = useState<ProbeRequest>({ kind: 'https', url: state?.settings.probeUrl || '', proxyUrl: '' })
  const [resultFilter, setResultFilter] = useState('all')
  const [visible, setVisible] = useState(30)
  if (!state) return null
  const enabledCount = state.profiles.filter(profile => profile.enabled).length
  const results = [...state.results].sort((a, b) => Date.parse(b.testedAt) - Date.parse(a.testedAt)).filter(result => resultFilter === 'all' || resultFilter === 'tunnel' && isTunnelHealthy(result) || resultFilter === 'failed' && ['failed', 'error', 'unhealthy', 'timeout', 'unreachable', 'blocked'].includes(result.status))
  const selected = batch?.selectedProfileId && batch.results.some(result => result.profileId === batch.selectedProfileId && isTunnelHealthy(result)) ? state.profiles.find(profile => profile.id === batch.selectedProfileId) : undefined
  const patch = <K extends keyof ProbeRequest>(key: K, value: ProbeRequest[K]) => setRequest(old => ({ ...old, [key]: value }))
  async function emergency() {
    const result = await perform('emergency', api.emergency)
    if (result) setBatch(result)
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const body: ProbeRequest = request.kind === 'profile' ? { kind: 'profile', profileId: request.profileId }
      : request.kind === 'tcp' ? { kind: 'tcp', host: request.host?.trim(), port: request.port }
      : request.kind === 'dns' ? { kind: 'dns', domain: request.domain?.trim(), resolver: request.resolver?.trim() }
      : { kind: 'https', url: request.url?.trim(), proxyUrl: request.proxyUrl?.trim() }
    await perform('manual-probe', () => api.probe(body))
  }
  return <div className="page"><PageHeader eyebrow="پاسخ روشن، در لحظهٔ نیاز" title="آزمون و حالت اضطراری" description="مسیرها را با ترافیک واقعی بسنجید؛ سلامت تونل از روی حدس تعیین نمی‌شود." />
    <section className="emergency-hero"><div className="emergency-emblem"><Zap size={35} strokeWidth={1.5} /></div><div><span className="eyebrow">وقتی مسیر فعلی پاسخ نمی‌دهد</span><h2>مسیر قابل استفاده را پیدا کنید</h2><p>پروفایل‌های فعال، با زمان و هم‌زمانی محدود آزمایش می‌شوند. فقط عبور تأییدشدهٔ HTTPS از پراکسی می‌تواند مبنای انتخاب خودکار باشد.</p><div className="emergency-facts"><span><ListChecks size={14} />{number(enabledCount)} پروفایل فعال</span><span><Timer size={14} />مهلت هر آزمون: {number(state.settings.timeoutSeconds)} ثانیه</span><span><ShieldCheck size={14} />انتخاب خودکار: {state.settings.autoFailover ? 'روشن' : 'خاموش'}</span></div></div><Button variant="primary" busy={pending.has('emergency')} disabled={!enabledCount} onClick={() => void emergency()}><Zap size={18} />{pending.has('emergency') ? 'در حال بررسی مسیرها' : 'شروع آزمون اضطراری'}<ArrowLeft size={16} /></Button></section>
    {!enabledCount && <Notice tone="amber">برای آزمون اضطراری، حداقل یک پروفایل بسازید و گزینهٔ شرکت در آزمون اضطراری را برای آن روشن کنید.</Notice>}
    {batch && <Notice tone={selected ? 'good' : 'amber'} icon={selected ? ShieldCheck : FlaskConical}>{selected ? <>مسیر «{selected.name}» با عبور واقعی تأیید و برای درگاه انتخاب شد.</> : !state.settings.autoFailover ? 'آزمون تمام شد. انتخاب خودکار خاموش است؛ نتیجه‌ها را بررسی و مسیر دلخواه را از پروفایل‌ها انتخاب کنید.' : 'آزمون تمام شد؛ هیچ انتخاب جدیدی با عبور تونلی تأییدشده گزارش نشد.'}<p>{number(batch.results.length)} نتیجه در این نوبت ثبت شد.</p></Notice>}
    <div className="diagnostics-grid"><section className="card manual-probe"><CardHeader title="آزمون دقیق یک مسیر" description="از میزبان برنامه اجرا می‌شود؛ مسیر آزمون را مشخص کنید." /><form onSubmit={event => void submit(event)}><fieldset className="stack" disabled={pending.has('manual-probe')}><Field label="نوع آزمون"><select value={request.kind} onChange={event => setRequest(old => ({ ...old, kind: event.target.value as ProbeRequest['kind'] }))}><option value="https">HTTPS — عبور ترافیک واقعی</option><option value="profile">پروفایل ذخیره‌شده</option><option value="dns">DNS — فقط حل نام</option><option value="tcp">TCP — فقط دسترسی به پورت</option></select></Field>
      {request.kind === 'profile' && <Field label="پروفایل"><select required value={request.profileId || ''} onChange={event => patch('profileId', event.target.value)}><option value="" disabled>یک پروفایل انتخاب کنید</option>{state.profiles.map(profile => <option key={profile.id} value={profile.id}>{profile.name}</option>)}</select></Field>}
      {request.kind === 'https' && <><Field label="نشانی HTTPS"><input required type="url" dir="ltr" pattern="https://.+" title="نشانی باید با https:// شروع شود" value={request.url || ''} onChange={event => patch('url', event.target.value)} placeholder="https://example.com/" spellCheck={false} autoComplete="off" /></Field><Field label="نشانی پراکسی" hint="خالی: آزمون مستقیم؛ پاسخ مستقیم، سلامت تونل را تأیید نمی‌کند."><input dir="ltr" value={request.proxyUrl || ''} onChange={event => patch('proxyUrl', event.target.value)} placeholder="socks5://127.0.0.1:1080" spellCheck={false} autoComplete="off" /></Field></>}
      {request.kind === 'dns' && <><Field label="دامنهٔ مورد آزمون"><input required dir="ltr" value={request.domain || ''} onChange={event => patch('domain', event.target.value)} placeholder="example.com" spellCheck={false} /></Field><Field label="نشانی حل‌کننده" hint="خالی: از حل‌کنندهٔ سیستم میزبان استفاده شود."><input dir="ltr" value={request.resolver || ''} onChange={event => patch('resolver', event.target.value)} placeholder="127.0.0.1:53" spellCheck={false} /></Field></>}
      {request.kind === 'tcp' && <><Field label="نام میزبان یا IP"><input required dir="ltr" value={request.host || ''} onChange={event => patch('host', event.target.value)} placeholder="server.example.com" spellCheck={false} /></Field><Field label="پورت"><input required type="number" min={1} max={65535} dir="ltr" value={request.port || ''} onChange={event => patch('port', Number(event.target.value))} placeholder="443" /></Field></>}
      <Button type="submit" variant="primary" busy={pending.has('manual-probe')} disabled={request.kind === 'profile' && !state.profiles.length}><FlaskConical size={17} />اجرای آزمون</Button>
    </fieldset></form><div className="manual-probe-note"><Globe2 size={15} />تأیید TLS فعال است؛ موفقیت TCP یا DNS به معنی عبور HTTPS نیست.</div></section>
    <section className="card results-card"><CardHeader title="نتیجه‌های واقعی" description="زمان پاسخ و حجم، فقط از آزمون‌های انجام‌شده" action={<Badge>{number(state.results.length)} آزمون</Badge>} /><div className="results-filter segmented">{[{ id: 'all', label: 'همه' }, { id: 'tunnel', label: 'تونل تأییدشده' }, { id: 'failed', label: 'ناموفق' }].map(filter => <button key={filter.id} aria-pressed={resultFilter === filter.id} className={resultFilter === filter.id ? 'selected' : ''} onClick={() => { setResultFilter(filter.id); setVisible(30) }}>{filter.label}</button>)}</div>{!results.length ? <EmptyState icon={FlaskConical} title="نتیجه‌ای برای نمایش نیست" description={state.results.length ? 'فیلتر دیگری را انتخاب کنید.' : 'یک آزمون اجرا کنید تا نتیجه، مسیر و زمان پاسخ واقعی اینجا نمایش داده شوند.'} /> : <div className="results-list">{results.slice(0, visible).map(result => <ResultRow key={result.id} result={result} name={state.profiles.find(profile => profile.id === result.profileId)?.name} />)}{results.length > visible && <Button className="load-more" onClick={() => setVisible(count => count + 30)}>نمایش نتیجه‌های بیشتر</Button>}</div>}</section></div>
    <Notice icon={Sparkles}>«عبور تونلی تأیید شد» نتیجهٔ همان آزمون در زمان ثبت‌شده است؛ تضمینی برای پایداری آیندهٔ شبکه نیست.</Notice>
  </div>
}
