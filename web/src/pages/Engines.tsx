import { useState } from 'react'
import { ArrowUpRight, Box, CheckCircle2, Cloud, ExternalLink, Fingerprint, Network, Plus, Radio, Search, Shield, SlidersHorizontal, Wrench } from 'lucide-react'
import type { Engine, Page } from '../types'
import { engineInCategory, number, safeExternalUrl, supportPresentation } from '../utils'
import { useWorkspace } from '../workspace'
import { Badge, Button, EmptyState, Notice, PageHeader } from '../components/ui'
import { VerifyDialog } from '../components/dialogs'
import { CloudExport } from '../components/exports'

const categories = [
  { id: 'dns' as const, title: 'DNS و حل نام', icon: Network, eyebrow: 'لایهٔ نام‌ها', description: 'حل‌کننده‌ها و ابزارهای مبتنی بر DNS، با نیازمندی‌ها و محدودیت‌های واقعی.' },
  { id: 'tunnels' as const, title: 'تونل‌ها و پراکسی‌ها', icon: Radio, eyebrow: 'مسیرهای ارتباطی', description: 'موتورهای اتصال، ساخت پیکربندی و اجرای محلی ابزارهای پشتیبانی‌شده.' },
  { id: 'spoofing' as const, title: 'مقابله با DPI', icon: Shield, eyebrow: 'رفتار ترافیک', description: 'ابزارهای تغییر رفتار ترافیک؛ وابسته به سیستم‌عامل و شرایط واقعی شبکه.' },
  { id: 'clouds' as const, title: 'ابزارهای ابری', icon: Cloud, eyebrow: 'زیرساخت و استقرار', description: 'راهکارهای مبتنی بر زیرساخت ابری، بدون ورود ابری یا استقرار خودکار از این پنل.' },
]

export function Engines({ category, navigate, openProfile }: { category: 'dns' | 'tunnels' | 'spoofing' | 'clouds'; navigate: (page: Page) => void; openProfile: (engineId: string) => void }) {
  const { state } = useWorkspace()
  const [search, setSearch] = useState('')
  const [support, setSupport] = useState('all')
  const [verifying, setVerifying] = useState<Engine | null>(null)
  if (!state) return null
  const selected = categories.find(item => item.id === category)!
  const available = state.engines.filter(engine => engineInCategory(engine, category))
  const filtered = available.filter(engine => `${engine.name} ${engine.description} ${engine.capabilities.join(' ')}`.toLowerCase().includes(search.toLowerCase()) && (support === 'all' || engine.support === support))
  return <div className="page"><PageHeader eyebrow={selected.eyebrow} title={selected.title} description={selected.description} actions={<Badge>{number(available.length)} ابزار در کاتالوگ</Badge>} />
    <nav className="catalog-tabs" aria-label="دسته‌بندی ابزارها">{categories.map(item => <button key={item.id} className={category === item.id ? 'selected' : ''} aria-current={category === item.id ? 'page' : undefined} onClick={() => { setSearch(''); setSupport('all'); navigate(item.id) }}><item.icon size={18} />{item.title}<span>{number(state.engines.filter(engine => engineInCategory(engine, item.id)).length)}</span></button>)}</nav>
    {category === 'clouds' && <CloudExport />}
    <div className="catalog-note"><span className="square-icon"><Box size={23} /></span><div><h2>ابزار اصلی، با نام و هویت اصلی</h2><p>این کاتالوگ محدودهٔ پشتیبانی هر پروژه را مشخص می‌کند. معرفی ابزار به معنی نصب بودن یا تضمین عبور از محدودیت شبکه نیست.</p></div></div>
    <div className="list-toolbar"><label className="search-field"><Search size={17} /><input aria-label="جست‌وجوی ابزار" value={search} onChange={event => setSearch(event.target.value)} placeholder="جست‌وجو در نام یا قابلیت‌ها…" /></label><label className="select-filter"><SlidersHorizontal size={16} /><select aria-label="نوع پشتیبانی" value={support} onChange={event => setSupport(event.target.value)}><option value="all">همهٔ انواع پشتیبانی</option><option value="managed">مدیریت محلی</option><option value="generated">تولید پیکربندی</option><option value="external">اجرای مستقل</option><option value="experimental">آزمایشی</option></select></label></div>
    {!filtered.length ? <section className="card"><EmptyState icon={Wrench} title={available.length ? 'ابزاری پیدا نشد' : 'ابزاری در این دسته ثبت نشده'} description={available.length ? 'فیلتر پشتیبانی یا عبارت جست‌وجو را تغییر دهید.' : 'کاتالوگ موجود در برنامه در این دسته هنوز ورودی ندارد.'} /></section> : <div className="engine-grid">{filtered.map(engine => {
      const info = supportPresentation(engine.support)
      const repository = safeExternalUrl(engine.repository)
      const Icon = selected.icon
      return <article className="card engine-card" key={engine.id}><header className="engine-card-header"><span className="engine-symbol"><Icon size={25} strokeWidth={1.6} /></span><div><h2 dir="ltr">{engine.name}</h2><span className="engine-id" dir="ltr">{engine.id}</span></div><Badge tone={info.tone}>{info.label}</Badge></header><p className="engine-description" dir="auto">{engine.description}</p>
        <div className="engine-capabilities">{engine.capabilities?.map(capability => <span key={capability} dir="auto">{capability}</span>)}</div><p className="engine-support-note">{info.description}</p>
        {engine.requirements?.length > 0 && <details className="engine-requirements"><summary>نیازمندی‌ها و محدودیت‌ها</summary><ul>{engine.requirements.map((requirement, index) => <li key={index} dir="auto">{requirement}</li>)}</ul></details>}
        <div className="engine-metadata"><span><span className="muted">مجوز</span><bdi>{engine.license || 'در مخزن اصلی بررسی شود'}</bdi></span><span><span className="muted">سیستم‌ها</span><bdi>{engine.platforms?.join(' / ') || 'در راهنمای اصلی'}</bdi></span></div>
        {engine.support === 'managed' && <div className={`engine-installation ${engine.installed ? 'installed' : ''}`}><CheckCircle2 size={15} /><span>{engine.installed ? 'فایل اجرایی محلی موجود است' : 'فایل اجرایی محلی معرفی نشده'}</span>{engine.binaryPath && <code dir="ltr" title={engine.binaryPath}>{engine.binaryPath}</code>}</div>}
        <footer className="engine-card-footer"><div>{engine.support === 'managed' ? <Button className="small-button" onClick={() => setVerifying(engine)}><Fingerprint size={15} />{engine.installed ? 'بررسی فایل' : 'معرفی فایل محلی'}</Button> : <Button className="small-button" onClick={() => openProfile(engine.id)}><Plus size={15} />ساخت پروفایل</Button>}{engine.support === 'managed' && <Button variant="ghost" className="small-button" onClick={() => openProfile(engine.id)}><Plus size={15} />پروفایل</Button>}</div>{repository && <a className="repository-link" href={repository} target="_blank" rel="noopener noreferrer" aria-label={`مخزن اصلی ${engine.name} (در پنجرهٔ جدید)`}><ExternalLink size={15} /><span>منبع اصلی</span><ArrowUpRight size={12} /></a>}</footer>
      </article>
    })}</div>}
    <Notice tone={category === 'spoofing' ? 'amber' : 'neutral'}>{category === 'dns' ? 'پاسخ موفق DNS فقط حل نام را نشان می‌دهد و نشانهٔ سلامت تونل یا عبور HTTPS نیست.' : category === 'spoofing' ? 'این ابزارها ممکن است به دسترسی مدیر سیستم یا تغییرات شبکه نیاز داشته باشند. پنل، فایروال میزبان را خودکار تغییر نمی‌دهد.' : category === 'clouds' ? 'فایل‌ها و راهنمای سرویس‌های ابری را پیش از قطعی آماده کنید. این پنل برای کارکرد محلی به ورود راه‌دور وابسته نیست.' : 'پیش از قطعی، فایل اجرایی معتبر و تنظیمات مورد نیاز را آماده کنید. شروع پردازش، به‌تنهایی دسترسی به اینترنت را تأیید نمی‌کند.'}</Notice>
    {verifying && <VerifyDialog engine={verifying} onClose={() => setVerifying(null)} />}
  </div>
}
