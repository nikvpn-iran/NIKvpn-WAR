import { Activity, ArrowLeft, ArrowUpLeft, Cable, CircleDot, FilePlus2, Fingerprint, FolderOpen, Import, Layers3, Network, Plus, Radio, Server, Shield, ShieldCheck, Sparkles, Zap } from 'lucide-react'
import type { Page, Profile } from '../types'
import { dateTime, isTunnelHealthy, latestResult, number, running } from '../utils'
import { useWorkspace } from '../workspace'
import { Button, CardHeader, EmptyState, ResultBadge } from '../components/ui'
import { GatewayCard } from '../components/gateway'

export function Dashboard({ navigate, openProfile, openImport }: { navigate: (page: Page) => void; openProfile: (profile?: Profile) => void; openImport: () => void }) {
  const { state } = useWorkspace()
  if (!state) return null
  const { profiles, nodes, engines, runtimes, results, events } = state
  const active = profiles.find(profile => profile.id === state.settings.activeProfileId)
  const activeResult = active ? latestResult(results, active.id) : undefined
  const healthy = isTunnelHealthy(activeResult)
  const runningCount = runtimes.filter(runtime => running(runtime.state)).length
  const recentEvents = [...events].sort((a, b) => Date.parse(b.time) - Date.parse(a.time)).slice(0, 4)
  const stats = [
    { title: 'پروفایل‌های اتصال', value: number(profiles.length), detail: `${number(profiles.filter(profile => profile.enabled).length)} پروفایل برای آزمون فعال است`, icon: Layers3, tone: 'cyan' },
    { title: 'پردازش‌های فعال', value: number(runningCount), detail: 'اجرای پردازش ≠ تأیید اتصال', icon: Activity, tone: 'blue' },
    { title: 'نودهای شما', value: number(nodes.length), detail: 'سرورها و دستگاه‌های ثبت‌شده', icon: Server, tone: 'violet' },
    { title: 'آزمون آخرِ مسیر فعال', value: !activeResult ? '—' : healthy ? 'تأیید شد' : 'بررسی شود', detail: activeResult ? dateTime(activeResult.testedAt, true) : 'هنوز عبور ترافیک آزمایش نشده', icon: ShieldCheck, tone: 'amber' },
  ]
  return <div className="page dashboard-page">
    <div className="dashboard-intro"><div><span className="eyebrow">فضای اتصال شما</span><h1>سلام، به فضای خودتان خوش آمدید<span className="greeting-dot">.</span></h1><p>مسیرها را بسازید، واقعی آزمایش کنید و کنترل اتصال را در دست بگیرید.</p></div><span className="date-label">{new Intl.DateTimeFormat('fa-IR', { weekday: 'long', day: 'numeric', month: 'long' }).format(new Date())}</span></div>
    <section className="hero-card">
      <div className="hero-content"><span className="hero-kicker"><span className="tiny-diamond" />ابزارهای حرفه‌ای. کنترل شخصی.</span><h2>یک فضای آرام،<br /><span>برای مسیرهای باز.</span></h2><p>پروفایل‌ها و ابزارهای اتصال، کنار هم و در یک پنل محلی. همه‌چیز از یک مسیر مطمئن شروع می‌شود.</p><div className="hero-actions"><Button variant="primary" onClick={profiles.length ? () => navigate('emergency') : openImport}>{profiles.length ? <Zap size={18} /> : <Import size={18} />}{profiles.length ? 'آزمایش مسیرها' : 'وارد کردن اولین پروفایل'}<ArrowLeft size={17} /></Button><Button variant="ghost" onClick={() => openProfile()}><Plus size={17} />ساخت پروفایل</Button></div><div className="hero-caption"><Shield size={13} />داده‌ها در میزبان برنامه نگه‌داری می‌شوند؛ بدون حساب ابری</div></div>
      <div className="hero-art" aria-hidden="true"><div className="orbit orbit-one" /><div className="orbit orbit-two" /><div className="orbit orbit-three" /><div className="orbit-axis axis-one" /><div className="orbit-axis axis-two" /><div className="orbit-axis axis-three" /><div className="orbit-core"><Shield size={49} strokeWidth={1.2} /><span className="core-dot" /></div><span className="orbit-point point-one"><Network size={20} /></span><span className="orbit-point point-two"><Fingerprint size={21} /></span><span className="orbit-point point-three"><Cable size={19} /></span><span className="orbit-spark spark-one" /><span className="orbit-spark spark-two" /><span className="art-caption">YOUR CONNECTION. YOUR CONTROL.</span></div>
      <div className="hero-corner">N / W</div>
    </section>
    <div className="stats-grid">{stats.map(stat => <article className="stat-card" key={stat.title}><div className="stat-top"><span>{stat.title}</span><span className={`stat-icon stat-${stat.tone}`}><stat.icon size={18} aria-hidden="true" /></span></div><strong className="stat-value">{stat.value}</strong><p>{stat.detail}</p></article>)}</div>
    <div className="dashboard-columns"><section className="card profiles-overview"><CardHeader title="مسیرهای اتصال" description="پروفایل‌های شخصی شما، در یک نگاه" action={<Button variant="ghost" className="small-button" onClick={() => navigate('profiles')}>همهٔ پروفایل‌ها<ArrowLeft size={15} /></Button>} />
      {!profiles.length ? <EmptyState icon={FolderOpen} title="اولین مسیرتان را اضافه کنید" description="لینک اتصال دارید؟ واردش کنید. یا یک پروفایل با تنظیمات دلخواه بسازید." compact><Button onClick={openImport}><Import size={16} />وارد کردن پیکربندی</Button></EmptyState> : <div className="overview-profile-list">{profiles.slice(0, 3).map(profile => <button className="overview-profile" key={profile.id} onClick={() => navigate('profiles')}><span className="profile-mini-icon"><Cable size={20} /></span><span className="overview-profile-info"><strong>{profile.name}{profile.id === active?.id && <span className="active-inline">فعال در درگاه</span>}</strong><span dir="ltr">{engines.find(engine => engine.id === profile.engine)?.name || profile.engine}</span></span><ResultBadge result={latestResult(results, profile.id)} /><ArrowUpLeft size={16} className="muted" /></button>)}</div>}
      <div className="card-bottom-note"><CircleDot size={13} />وضعیت اتصال فقط از نتیجهٔ آخرین آزمون واقعی گزارش می‌شود.</div>
    </section><GatewayCard /></div>
    <div className="dashboard-columns lower-columns"><section className="card"><CardHeader title="ابزار مناسبِ مسیر شما" description={`${number(engines.length)} ابزار در کاتالوگ؛ با محدودهٔ پشتیبانی روشن`} /><div className="tool-shortcuts"><button onClick={() => navigate('dns')}><span className="shortcut-icon cyan"><Network size={22} /></span><span><strong>راه‌های DNS</strong><small>حل نام و مسیرهای مبتنی بر DNS</small></span><ArrowUpLeft size={17} /></button><button onClick={() => navigate('tunnels')}><span className="shortcut-icon blue"><Radio size={22} /></span><span><strong>تونل‌ها و پراکسی‌ها</strong><small>پروتکل مناسب زیرساخت شما</small></span><ArrowUpLeft size={17} /></button><button onClick={() => navigate('spoofing')}><span className="shortcut-icon amber"><Sparkles size={22} /></span><span><strong>ابزارهای مقابله با DPI</strong><small>قابلیت‌های محدود و مشخص</small></span><ArrowUpLeft size={17} /></button></div></section>
      <section className="card"><CardHeader title="رویدادهای اخیر" description="آنچه واقعاً در فضای کار رخ داده" action={<Button variant="ghost" className="small-button" onClick={() => navigate('events')}><ArrowLeft size={16} aria-label="مشاهدهٔ همهٔ رویدادها" /></Button>} />{!recentEvents.length ? <EmptyState icon={Activity} title="فضای کار تازه است" description="با افزودن پروفایل یا اجرای آزمون، رویدادهای واقعی اینجا دیده می‌شوند." compact /> : <div className="recent-events">{recentEvents.map(event => <div key={event.id} className="recent-event"><span className={`event-dot event-${event.level}`} /><div><p dir="auto">{event.message}</p><time dateTime={event.time}>{dateTime(event.time, true)}</time></div></div>)}</div>}</section>
    </div><div className="workspace-footnote"><FilePlus2 size={14} />برای قطعی آماده باشید؛ فایل‌ها و راهنماهای لازم را از بخش بستهٔ آفلاین ذخیره کنید.<Button variant="ghost" className="small-button" onClick={() => navigate('offline')}>آماده‌سازی<ArrowLeft size={14} /></Button></div>
  </div>
}
