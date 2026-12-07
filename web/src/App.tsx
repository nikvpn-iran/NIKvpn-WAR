import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { Activity, ArrowLeft, ArrowUpLeft, ChevronLeft, Cloud, Command, Download, House, KeyRound, Layers3, LockKeyhole, Menu, Moon, Network, Radio, RefreshCw, Search, Server, Settings2, Shield, Sun, WifiOff, X, Zap } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { api } from './api'
import type { Page, Profile } from './types'
import { useWorkspace } from './workspace'
import { Badge, Button, IconButton, LoadingPage, Modal, Notice, PasswordField, ToastRegion } from './components/ui'
import { ImportDialog, ProfileDialog } from './components/dialogs'
import { Dashboard } from './pages/Dashboard'
import { Profiles } from './pages/Profiles'
import { Nodes } from './pages/Nodes'
import { Engines } from './pages/Engines'
import { Emergency } from './pages/Emergency'
import { Offline } from './pages/Offline'
import { Events } from './pages/Events'
import { Settings } from './pages/Settings'

const navigation: { id: Page; title: string; icon: LucideIcon; section: string }[] = [
  { id: 'dashboard', title: 'نمای کلی', icon: House, section: 'فضای کار' },
  { id: 'profiles', title: 'پروفایل‌های اتصال', icon: Layers3, section: 'فضای کار' },
  { id: 'emergency', title: 'آزمون و حالت اضطراری', icon: Zap, section: 'فضای کار' },
  { id: 'nodes', title: 'نودها و سرورها', icon: Server, section: 'ابزارهای شبکه' },
  { id: 'dns', title: 'DNS و حل نام', icon: Network, section: 'ابزارهای شبکه' },
  { id: 'tunnels', title: 'تونل‌ها و پراکسی‌ها', icon: Radio, section: 'ابزارهای شبکه' },
  { id: 'spoofing', title: 'مقابله با DPI', icon: Shield, section: 'ابزارهای شبکه' },
  { id: 'clouds', title: 'ابزارهای ابری', icon: Cloud, section: 'ابزارهای شبکه' },
  { id: 'offline', title: 'بستهٔ آفلاین و پشتیبان', icon: Download, section: 'مدیریت' },
  { id: 'events', title: 'رویدادها', icon: Activity, section: 'مدیریت' },
  { id: 'settings', title: 'تنظیمات', icon: Settings2, section: 'مدیریت' },
]

function getPage(): Page {
  const name = window.location.hash.replace(/^#\/?/, '')
  return navigation.find(item => item.id === name)?.id || 'dashboard'
}

function Brand() {
  return <div className="brand"><span className="brand-mark" aria-hidden="true"><svg viewBox="0 0 40 40" fill="none"><path d="M10 29V12l10 15V11M20 27l10-16v18" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round" /></svg></span><span><strong>نیک‌وی‌پی‌ان</strong><small dir="ltr">NIKVPN <span>WAR</span></small></span></div>
}

function SidebarContent({ page, navigate }: { page: Page; navigate: (page: Page) => void }) {
  const { state, error, loading, unauthorized } = useWorkspace()
  const sections = ['فضای کار', 'ابزارهای شبکه', 'مدیریت']
  return <><a className="brand-link" href="#/dashboard" onClick={event => { event.preventDefault(); navigate('dashboard') }} aria-label="نیک‌وی‌پی‌ان، نمای کلی"><Brand /></a><div className="sidebar-subtitle">جعبه‌ابزار شخصی اتصال</div><nav className="sidebar-nav" aria-label="منوی اصلی">{sections.map(section => <div className="nav-section" key={section}><span className="nav-section-label">{section}</span>{navigation.filter(item => item.section === section).map(item => <a key={item.id} href={`#/${item.id}`} className={`nav-link ${page === item.id ? 'active' : ''} ${item.id === 'emergency' ? 'emergency-link' : ''}`} aria-current={page === item.id ? 'page' : undefined} onClick={event => { event.preventDefault(); navigate(item.id) }}><item.icon size={18} strokeWidth={1.7} aria-hidden="true" /><span>{item.title}</span>{page === item.id && <span className="nav-active-dot" />}</a>)}</div>)}</nav><div className="sidebar-bottom"><div className="local-panel-status"><span className={`panel-status-dot ${error ? 'disconnected' : loading ? 'loading' : ''}`} /><div><strong>{loading ? 'در حال دریافت پنل' : unauthorized ? 'ورود به پنل لازم است' : error ? 'ارتباط پنل برقرار نیست' : 'فضای کار در دسترس است'}</strong><small>{state?.system?.localOnly ? 'روی میزبان محلی شما' : 'مدیریت اتصال‌های شخصی'}</small></div><LockKeyhole size={14} /></div><div className="sidebar-version"><span>ساخته‌شده برای کنترل شخصی</span><bdi>{state?.system?.version ? `v${state.system.version}` : 'N / W'}</bdi></div></div></>
}

function CommandPalette({ navigate, openProfile, onClose }: { navigate: (page: Page) => void; openProfile: (profile?: Profile) => void; onClose: () => void }) {
  const { state } = useWorkspace()
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState(0)
  const listId = 'workspace-command-results'
  const normalized = query.trim().toLowerCase()
  const results = [
    ...navigation.filter(item => item.title.toLowerCase().includes(normalized)).map(item => ({ id: item.id, label: item.title, detail: 'رفتن به صفحه', icon: item.icon, action: () => navigate(item.id) })),
    ...(state?.profiles || []).filter(profile => `${profile.name} ${profile.engine}`.toLowerCase().includes(normalized)).slice(0, 8).map(profile => ({ id: profile.id, label: profile.name, detail: 'ویرایش پروفایل', icon: Layers3, action: () => { navigate('profiles'); openProfile(profile) } })),
  ]
  const choose = (index: number) => { const result = results[index]; if (result) { onClose(); result.action() } }
  return <Modal title="کجا می‌خواهید بروید؟" description="صفحه یا پروفایل مورد نظرتان را پیدا کنید." onClose={onClose}><div className="modal-body command-body"><label className="command-input"><Search size={21} /><input autoFocus role="combobox" aria-label="جست‌وجو در فضای کار" aria-controls={listId} aria-expanded="true" aria-autocomplete="list" aria-activedescendant={results[selected] ? `command-result-${selected}` : undefined} value={query} placeholder="نام صفحه یا پروفایل…" onChange={event => { setQuery(event.target.value); setSelected(0) }} onKeyDown={event => { if (event.key === 'ArrowDown') { event.preventDefault(); setSelected(index => results.length ? (index + 1) % results.length : 0) } else if (event.key === 'ArrowUp') { event.preventDefault(); setSelected(index => results.length ? (index - 1 + results.length) % results.length : 0) } else if (event.key === 'Enter') { event.preventDefault(); choose(selected) } }} /></label><div id={listId} className="command-results" role="listbox" aria-label="نتیجه‌های جست‌وجو">{results.map((result, index) => <button type="button" role="option" aria-selected={selected === index} id={`command-result-${index}`} className={selected === index ? 'selected' : ''} key={`${result.id}-${index}`} onClick={() => choose(index)} onMouseMove={() => setSelected(index)}><result.icon size={19} /><span><strong>{result.label}</strong><small>{result.detail}</small></span><ArrowUpLeft size={16} /></button>)}{!results.length && <p className="command-empty">موردی پیدا نشد.</p>}</div></div><div className="command-footer"><span><kbd>↑</kbd><kbd>↓</kbd> پیمایش</span><span><kbd>Enter</kbd> انتخاب</span><span><kbd>Esc</kbd> بستن</span></div></Modal>
}

function Login() {
  const { perform, pending, error } = useWorkspace()
  const [password, setPassword] = useState('')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const result = await perform('login', () => api.login(password))
    if (result) setPassword('')
  }
  return <div className="access-page"><section className="card access-card"><span className="access-icon"><KeyRound size={30} /></span><Badge tone="amber">مدیریت محافظت‌شده</Badge><h1>به فضای خودتان وارد شوید</h1><p>رمز مدیریت تعریف‌شده روی میزبان برنامه را وارد کنید.</p>{error && <Notice tone="amber">{error}</Notice>}<form onSubmit={event => void submit(event)} className="stack"><PasswordField autoFocus label="رمز مدیریت" required autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} /><Button type="submit" variant="primary" busy={pending.has('login')}><LockKeyhole size={17} />ورود به فضای کار<ArrowLeft size={16} /></Button></form><small>اعتبار ورود با کوکی امن برنامه نگه‌داری می‌شود.</small></section></div>
}

function Unavailable() {
  const { error, refresh, refreshing } = useWorkspace()
  return <div className="access-page"><section className="card access-card"><span className="access-icon"><WifiOff size={31} /></span><h1>ارتباط با برنامه برقرار نشد</h1><p>مطمئن شوید برنامهٔ نیک‌وی‌پی‌ان روی میزبان اجرا شده و پنل را از نشانی درست باز کرده‌اید.</p><Notice tone="amber">{error || 'دریافت اطلاعات فضای کار ناموفق بود.'}</Notice><Button variant="primary" busy={refreshing} onClick={() => void refresh()}><RefreshCw size={17} />تلاش دوباره</Button></section></div>
}

export function App() {
  const workspace = useWorkspace()
  const { state, loading, unauthorized, error, pending, refresh, refreshing, perform } = workspace
  const [page, setPage] = useState<Page>(getPage)
  const [drawer, setDrawer] = useState(false)
  const [command, setCommand] = useState(false)
  const [profileDialog, setProfileDialog] = useState<{ profile?: Profile; engineId?: string } | null>(null)
  const [importDialog, setImportDialog] = useState(false)
  const drawerRef = useRef<HTMLDialogElement>(null)
  const pageName = navigation.find(item => item.id === page)!.title
  const navigate = (next: Page) => { setPage(next); window.location.hash = `/${next}`; setDrawer(false); window.scrollTo({ top: 0, behavior: 'instant' }) }
  const openProfile = (profile?: Profile, engineId?: string) => setProfileDialog({ profile, engineId })

  useEffect(() => {
    const change = () => { setPage(getPage()); setDrawer(false) }
    window.addEventListener('hashchange', change)
    return () => window.removeEventListener('hashchange', change)
  }, [])
  useEffect(() => { document.title = `${pageName} · نیک‌وی‌پی‌ان` }, [pageName])
  useEffect(() => {
    const listener = (event: KeyboardEvent) => { if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k' && state) { event.preventDefault(); if (!document.querySelector('dialog[open]')) setCommand(true) } }
    window.addEventListener('keydown', listener)
    return () => window.removeEventListener('keydown', listener)
  }, [state])
  useEffect(() => {
    const dialog = drawerRef.current
    if (drawer && !dialog?.open) dialog?.showModal()
    if (!drawer && dialog?.open) dialog.close()
  }, [drawer])

  let content
  if (loading) content = <LoadingPage />
  else if (unauthorized) content = <Login />
  else if (!state) content = <Unavailable />
  else if (page === 'dashboard') content = <Dashboard navigate={navigate} openProfile={openProfile} openImport={() => setImportDialog(true)} />
  else if (page === 'profiles') content = <Profiles openProfile={openProfile} openImport={() => setImportDialog(true)} />
  else if (page === 'nodes') content = <Nodes />
  else if (page === 'emergency') content = <Emergency />
  else if (page === 'offline') content = <Offline navigate={navigate} />
  else if (page === 'events') content = <Events />
  else if (page === 'settings') content = <Settings />
  else content = <Engines key={page} category={page} navigate={navigate} openProfile={engineId => openProfile(undefined, engineId)} />

  return <><a className="skip-link" href="#main-content">رفتن به محتوای اصلی</a><div className="app-shell"><aside className="sidebar"><SidebarContent page={page} navigate={navigate} /></aside><div className="main-shell"><header className="topbar"><div className="topbar-breadcrumb"><IconButton label="باز کردن منو" className="mobile-menu-button" onClick={() => setDrawer(true)}><Menu size={22} /></IconButton><span className="breadcrumb-home">فضای کار</span><ChevronLeft size={13} className="breadcrumb-chevron" /><strong>{pageName}</strong><span className="topbar-divider" /><Badge tone={error ? 'amber' : 'cyan'} dot>{loading ? 'در حال دریافت' : error ? 'پنل در دسترس نیست' : 'پنل محلی'}</Badge></div><div className="topbar-actions"><button className="global-search" disabled={!state} onClick={() => setCommand(true)}><Search size={16} /><span>جست‌وجو در فضای کار</span><kbd><Command size={10} />K</kbd></button><IconButton label="تازه‌سازی وضعیت" onClick={() => void refresh()} disabled={refreshing}><RefreshCw size={18} className={refreshing ? 'spin' : ''} /></IconButton><IconButton label="تغییر حالت روشن و تیره" disabled={!state || pending.has('theme')} onClick={() => { if (state) void perform('theme', () => api.settings({ ...state.settings, theme: document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark' }), { refresh: true }) }}>{document.documentElement.dataset.theme === 'light' ? <Moon size={19} /> : <Sun size={19} />}</IconButton><span className="topbar-avatar" title="فضای شخصی"><Shield size={19} /></span></div></header><main id="main-content" className="main-content" tabIndex={-1}>{state && error && <div className="connection-banner" role="alert"><WifiOff size={17} /><p>{error} اطلاعات نمایش‌داده‌شده مربوط به آخرین دریافت موفق است.</p><Button variant="ghost" className="small-button" busy={refreshing} onClick={() => void refresh()}>تلاش دوباره</Button></div>}{content}</main><footer className="app-footer"><span>نیک‌وی‌پی‌ان <span className="footer-separator">/</span> ابزارهای اتصال شخصی</span><span><LockKeyhole size={12} />کنترل در اختیار شماست</span></footer></div></div>
    <dialog ref={drawerRef} className="mobile-drawer" aria-label="منوی اصلی" onCancel={event => { event.preventDefault(); setDrawer(false) }} onClick={event => { if (event.target === event.currentTarget && event.clientX < event.currentTarget.getBoundingClientRect().left) setDrawer(false) }}><div className="mobile-drawer-content"><IconButton label="بستن منو" className="drawer-close" onClick={() => setDrawer(false)}><X size={21} /></IconButton><SidebarContent page={page} navigate={navigate} /></div></dialog>
    {command && state && <CommandPalette navigate={navigate} openProfile={openProfile} onClose={() => setCommand(false)} />}{profileDialog && state && <ProfileDialog key={profileDialog.profile?.id || profileDialog.engineId || 'new'} profile={profileDialog.profile} engineId={profileDialog.engineId} onClose={() => setProfileDialog(null)} />}{importDialog && state && <ImportDialog onClose={() => setImportDialog(false)} />}<ToastRegion />
  </>
}
