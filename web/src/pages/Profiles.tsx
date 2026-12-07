import { useState } from 'react'
import { Check, Cable, Download, FlaskConical, Import, Pencil, Play, Plus, Search, Square, Trash2 } from 'lucide-react'
import { api } from '../api'
import type { Profile } from '../types'
import { endpoint, latestResult, number, running, runtimeLabel, supportPresentation } from '../utils'
import { useWorkspace } from '../workspace'
import { Badge, Button, Confirm, EmptyState, IconButton, Notice, PageHeader, ResultBadge } from '../components/ui'
import { ConfigDialog } from '../components/dialogs'
import { GatewayCard } from '../components/gateway'

export function Profiles({ openProfile, openImport }: { openProfile: (profile?: Profile) => void; openImport: () => void }) {
  const { state, perform, pending } = useWorkspace()
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('all')
  const [deleting, setDeleting] = useState<Profile | null>(null)
  const [exporting, setExporting] = useState<Profile | null>(null)
  if (!state) return null
  const filtered = state.profiles.filter(profile => {
    const runtime = state.runtimes.find(item => item.profileId === profile.id)
    return `${profile.name} ${profile.host} ${profile.engine}`.toLowerCase().includes(search.toLowerCase())
      && (filter === 'all' || filter === 'enabled' && profile.enabled || filter === 'running' && running(runtime?.state))
  })
  async function remove() {
    if (!deleting) return
    const result = await perform(`delete-profile-${deleting.id}`, () => api.deleteProfile(deleting.id), { success: 'پروفایل حذف شد.' })
    if (result) setDeleting(null)
  }
  return <div className="page"><PageHeader eyebrow="مسیرهای شخصی" title="پروفایل‌های اتصال" description="مسیرها را بسازید، آزمون کنید و یکی را برای درگاه محلی انتخاب کنید." actions={<><Button onClick={openImport}><Import size={17} />وارد کردن</Button><Button variant="primary" onClick={() => openProfile()}><Plus size={18} />پروفایل تازه</Button></>} />
    <GatewayCard compact />
    <div className="list-toolbar"><div className="segmented" aria-label="فیلتر پروفایل‌ها">{[{ id: 'all', label: 'همه', count: state.profiles.length }, { id: 'enabled', label: 'فعال برای آزمون', count: state.profiles.filter(profile => profile.enabled).length }, { id: 'running', label: 'در حال اجرا', count: state.runtimes.filter(runtime => running(runtime.state)).length }].map(item => <button key={item.id} aria-pressed={filter === item.id} className={filter === item.id ? 'selected' : ''} onClick={() => setFilter(item.id)}>{item.label}<span>{number(item.count)}</span></button>)}</div><label className="search-field"><Search size={17} /><input aria-label="جست‌وجوی پروفایل" value={search} onChange={event => setSearch(event.target.value)} placeholder="جست‌وجو در پروفایل‌ها…" /></label></div>
    {!filtered.length ? <section className="card"><EmptyState icon={Cable} title={state.profiles.length ? 'پروفایلی پیدا نشد' : 'هنوز مسیری ساخته نشده'} description={state.profiles.length ? 'عبارت جست‌وجو یا فیلتر را تغییر دهید.' : 'یک لینک اتصال وارد کنید یا تنظیمات اولین پروفایل را خودتان بسازید.'}>{!state.profiles.length && <><Button variant="primary" onClick={openImport}><Import size={17} />وارد کردن پیکربندی</Button><Button onClick={() => openProfile()}><Plus size={17} />ساخت دستی</Button></>}</EmptyState></section> : <div className="profile-grid">{filtered.map(profile => {
      const engine = state.engines.find(item => item.id === profile.engine)
      const runtime = state.runtimes.find(item => item.profileId === profile.id)
      const isRunning = running(runtime?.state)
      const active = state.settings.activeProfileId === profile.id
      const managed = engine?.support === 'managed'
      const canStart = profile.role !== 'server' && managed && (engine.installed || !!profile.binaryPath)
      const support = supportPresentation(engine?.support || '')
      return <article className={`card profile-card ${active ? 'profile-active' : ''}`} key={profile.id}>
        <header className="profile-card-header"><span className="square-icon"><Cable size={21} /></span><div><h2>{profile.name}</h2><span className="engine-name" dir="ltr">{engine?.name || profile.engine}</span></div>{active && <Badge tone="cyan" dot>مسیر درگاه</Badge>}<div className="card-menu"><IconButton label={`ویرایش ${profile.name}`} disabled={isRunning} title={isRunning ? 'ابتدا موتور را متوقف کنید.' : `ویرایش ${profile.name}`} onClick={() => openProfile(profile)}><Pencil size={16} /></IconButton><IconButton label={`حذف ${profile.name}`} className="danger-hover" onClick={() => setDeleting(profile)}><Trash2 size={16} /></IconButton></div></header>
        <div className="profile-card-body"><div className="profile-endpoint"><span>مقصد / میزبان</span><code dir="ltr">{endpoint(profile)}</code></div><div className="profile-tags"><Badge>{profile.role === 'server' ? 'سرور' : profile.role === 'client' ? 'کلاینت' : profile.role}</Badge><Badge tone={support.tone}>{support.label}</Badge><Badge>{profile.enabled ? 'فعال برای آزمون' : 'خارج از آزمون گروهی'}</Badge></div><div className="profile-state"><div><span className={`runtime-dot ${isRunning ? 'runtime-running' : ''}`} /><span>{runtimeLabel(runtime?.state)}</span>{runtime?.pid ? <code>PID {runtime.pid}</code> : null}</div><ResultBadge result={latestResult(state.results, profile.id)} /></div>{runtime?.message && <p className="runtime-message" dir="auto">{runtime.message}</p>}</div>
        <div className="profile-primary-actions"><Button variant={active ? 'secondary' : 'primary'} disabled={active || !profile.enabled || profile.role === 'server'} busy={pending.has(`activate-${profile.id}`)} onClick={() => void perform(`activate-${profile.id}`, () => api.activateProfile(profile.id), { success: 'مسیر درگاه تغییر کرد. این کار موتور را اجرا نمی‌کند.' })}>{active ? <Check size={16} /> : <Cable size={16} />}{active ? 'انتخاب‌شده برای درگاه' : 'انتخاب برای درگاه'}</Button><Button busy={pending.has(`probe-${profile.id}`)} onClick={() => void perform(`probe-${profile.id}`, () => api.probeProfile(profile.id))}><FlaskConical size={16} />آزمون</Button></div>
        <footer className="profile-card-footer"><Button variant="ghost" className="small-button" disabled={!isRunning && !canStart} title={!isRunning && !canStart ? managed ? 'ابتدا فایل اجرایی را در کاتالوگ تأیید کنید.' : support.description : undefined} busy={pending.has(`runtime-${profile.id}`)} onClick={() => void perform(`runtime-${profile.id}`, () => isRunning ? api.stopProfile(profile.id) : api.startProfile(profile.id), { success: isRunning ? 'درخواست توقف انجام شد.' : 'درخواست اجرا انجام شد؛ سلامت اتصال را جداگانه آزمایش کنید.' })}>{isRunning ? <Square size={14} /> : <Play size={14} />}{isRunning ? 'توقف موتور' : managed ? 'اجرای موتور' : 'اجرای مستقل'}</Button><Button variant="ghost" className="small-button" onClick={() => setExporting(profile)}><Download size={15} />پیکربندی</Button></footer>
      </article>
    })}</div>}
    <Notice>اجرای پردازش به معنی سلامت تونل نیست. برای تأیید عبور واقعی، آزمون HTTPS از مسیر پراکسی باید موفق باشد. انتخاب مسیر هم موتور را خودکار اجرا نمی‌کند.</Notice>
    {deleting && <Confirm title={`حذف ${deleting.name}؟`} description="اطلاعات این پروفایل حذف می‌شود. اگر به آن نیاز دارید، ابتدا پشتیبان یا خروجی پیکربندی بگیرید." busy={pending.has(`delete-profile-${deleting.id}`)} onClose={() => setDeleting(null)} onConfirm={() => void remove()} />}
    {exporting && <ConfigDialog profile={exporting} onClose={() => setExporting(null)} />}
  </div>
}
