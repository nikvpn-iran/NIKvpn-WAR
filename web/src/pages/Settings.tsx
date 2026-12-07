import { useState } from 'react'
import type { FormEvent } from 'react'
import { Check, CircleHelp, Computer, Globe2, Info, LockKeyhole, Monitor, Moon, Save, Settings2, Shield, Sun } from 'lucide-react'
import { api } from '../api'
import type { Settings as SettingsType } from '../types'
import { number } from '../utils'
import { useWorkspace } from '../workspace'
import { Badge, Button, Field, Notice, PageHeader } from '../components/ui'

export function Settings() {
  const { state, pending, perform } = useWorkspace()
  const [draft, setDraft] = useState<SettingsType>(() => ({ ...state!.settings }))
  if (!state) return null
  const patch = <K extends keyof SettingsType>(key: K, value: SettingsType[K]) => setDraft(old => ({ ...old, [key]: value }))
  const busy = pending.has('save-settings')
  const system = state.system
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const saved = await perform('save-settings', () => api.settings({ ...draft, probeUrl: draft.probeUrl.trim() }), { success: 'تنظیمات ذخیره شد.' })
    if (saved) setDraft(saved)
  }
  return <div className="page"><PageHeader eyebrow="به سلیقهٔ شما" title="تنظیمات فضای کار" description="ظاهر برنامه، شیوهٔ آزمون و انتخاب مسیر را مدیریت کنید." />
    <div className="settings-layout"><form onSubmit={event => void submit(event)} className="stack"><fieldset disabled={busy} className="settings-fieldset stack">
      <section className="card settings-card"><div className="settings-section-title"><Monitor size={21} /><div><h2>ظاهر و زبان</h2><p>فضای کار راحت‌تر برای روز و شب</p></div></div><div className="theme-options" role="group" aria-label="رنگ‌بندی رابط">{[{ id: 'dark', label: 'تیره', icon: Moon }, { id: 'light', label: 'روشن', icon: Sun }, { id: 'system', label: 'همراه سیستم', icon: Computer }].map(theme => <label className={`theme-option ${draft.theme === theme.id ? 'selected' : ''}`} key={theme.id}><input type="radio" name="theme" value={theme.id} checked={draft.theme === theme.id} onChange={() => patch('theme', theme.id)} /><theme.icon size={24} /><span>{theme.label}</span>{draft.theme === theme.id && <Check size={14} className="theme-check" />}</label>)}</div><Field label="زبان رابط"><select value={draft.language || 'fa'} onChange={event => patch('language', event.target.value)}><option value="fa">فارسی</option>{draft.language && draft.language !== 'fa' && <option value={draft.language}>{draft.language} (رابط فعلی فارسی است)</option>}</select></Field></section>
      <section className="card settings-card"><div className="settings-section-title"><Globe2 size={21} /><div><h2>آزمون اتصال</h2><p>یک مقصد واقعی با تأیید گواهی TLS</p></div></div><div className="form-grid"><Field className="span-2" label="نشانی HTTPS پیش‌فرض" hint="در آزمون‌ها، درخواست واقعی به این نشانی از میزبان برنامه ارسال می‌شود."><input required type="url" pattern="https://.+" title="نشانی باید با https:// شروع شود" dir="ltr" value={draft.probeUrl} onChange={event => patch('probeUrl', event.target.value)} placeholder="https://example.com/" spellCheck={false} /></Field><Field label="مهلت هر آزمون (ثانیه)"><input required type="number" min={1} max={60} dir="ltr" value={draft.timeoutSeconds} onChange={event => patch('timeoutSeconds', Number(event.target.value))} /></Field><Field label="تعداد آزمون هم‌زمان"><input required type="number" min={1} max={8} dir="ltr" value={draft.concurrency} onChange={event => patch('concurrency', Number(event.target.value))} /></Field></div></section>
      <section className="card settings-card"><div className="settings-section-title"><Settings2 size={21} /><div><h2>انتخاب مسیر</h2><p>مستقل از اجرای موتور و آزمون سلامت</p></div></div><div className="stack"><Field label="پروفایل انتخاب‌شده برای درگاه" hint="تغییر این گزینه به‌تنهایی موتور را اجرا نمی‌کند و نشانهٔ سلامت تونل نیست."><select value={draft.activeProfileId || ''} onChange={event => patch('activeProfileId', event.target.value)}><option value="">بدون مسیر انتخاب‌شده</option>{state.profiles.map(profile => <option value={profile.id} key={profile.id}>{profile.name}</option>)}</select></Field><label className="check-field"><input type="checkbox" checked={draft.autoFailover} onChange={event => patch('autoFailover', event.target.checked)} /><span><strong>انتخاب خودکار در آزمون اضطراری</strong><small>فقط پروفایلی که عبور واقعی HTTPS از مسیر پراکسی آن تأیید شود، قابل انتخاب خودکار است.</small></span></label><Notice icon={CircleHelp}>این گزینه آزمون دوره‌ای در پس‌زمینه را فعال نمی‌کند. آزمون اضطراری را از صفحهٔ آزمون‌ها اجرا کنید.</Notice></div></section>
    </fieldset><div className="settings-save"><Button type="submit" variant="primary" busy={busy}><Save size={17} />ذخیرهٔ تنظیمات</Button><span>تغییرات پس از ذخیره اعمال می‌شوند.</span></div></form>
      <aside className="settings-aside"><section className="card system-card"><div className="system-heading"><span className="square-icon"><Info size={23} /></span><h2>دربارهٔ این میزبان</h2></div><dl><div><dt>نسخهٔ برنامه</dt><dd dir="ltr">{system?.version || '—'}</dd></div><div><dt>سیستم‌عامل</dt><dd dir="ltr">{system?.os || '—'}</dd></div><div><dt>معماری</dt><dd dir="ltr">{system?.arch || '—'}</dd></div><div><dt>زمان اجرای میزبان</dt><dd>{system?.uptimeSeconds === undefined ? '—' : `${number(Math.floor(system.uptimeSeconds / 60))} دقیقه`}</dd></div><div><dt>دسترسی پنل</dt><dd><Badge tone="cyan">{system?.localOnly ? 'فقط میزبان محلی' : 'با احراز هویت'}</Badge></dd></div></dl></section><section className="card security-card"><LockKeyhole size={25} /><h3>داده‌های شما کجا هستند؟</h3><p>داده‌های برنامه در میزبان با یک کلید محلی رمزگذاری می‌شوند. دسترسی به حساب میزبان و فایل کلید می‌تواند امکان خواندن داده‌ها را فراهم کند.</p><p>برای انتقال امن، از پشتیبان با رمز مستقل استفاده کنید.</p><span><Shield size={14} />بدون ذخیرهٔ اسرار در مرورگر</span></section></aside>
    </div>
  </div>
}
