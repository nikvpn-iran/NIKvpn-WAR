import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { CloudDownload, Download, KeyRound, RefreshCw, ShieldAlert } from 'lucide-react'
import { api } from '../api'
import type { CloudProvider, CloudRequest, Node } from '../types'
import { number, saveBlob } from '../utils'
import { useWorkspace } from '../workspace'
import { Button, Field, Modal, Notice, PasswordField } from './ui'

export function NodeBundleDialog({ node, onClose }: { node: Node; onClose: () => void }) {
  const { state, pending, perform } = useWorkspace()
  const profiles = state?.profiles.filter(profile => profile.role === 'server') || []
  const [selected, setSelected] = useState<string[]>([])
  const busy = pending.has(`bundle-${node.id}`)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!selected.length) return
    const result = await perform(`bundle-${node.id}`, () => api.nodeBundle(node.id, selected), { refresh: false })
    if (result) { saveBlob(result.blob, result.filename || 'nikvpn-PRIVATE-server.zip'); onClose() }
  }
  return <Modal title={`بستهٔ سرور ${node.name}`} description="فایل‌ها را روی همین میزبان آماده و برای انتقال امن دریافت کنید." onClose={() => { if (!busy) onClose() }}><form onSubmit={event => void submit(event)}><fieldset className="modal-body stack" disabled={busy}>
    <Notice tone="amber" icon={ShieldAlert}>این ZIP خصوصی است و می‌تواند کلید و پیکربندی محرمانه داشته باشد. نصب یا اجرای راه‌دور خودکار انجام نمی‌شود.</Notice>
    <p className="field-hint">پروفایل‌های نقش سرور که با این نود تطبیق دارند را انتخاب کنید. انتخاب را خودتان بررسی کنید؛ فقط نقش سرور در این فهرست دیده می‌شود.</p>
    {!profiles.length ? <Notice>ابتدا یک پروفایل با نقش «سرور» بسازید.</Notice> : <><div className="profile-check-list">{profiles.map(profile => <label className="check-field" key={profile.id}><input type="checkbox" checked={selected.includes(profile.id)} onChange={event => setSelected(ids => event.target.checked ? [...ids, profile.id] : ids.filter(id => id !== profile.id))} /><span><strong>{profile.name}</strong><small><bdi>{profile.engine}</bdi> · <bdi>{profile.host || 'میزبان در پیکربندی'}</bdi></small></span></label>)}</div><Button variant="ghost" className="small-button" onClick={() => setSelected(selected.length === profiles.length ? [] : profiles.map(profile => profile.id))}>{selected.length === profiles.length ? 'لغو انتخاب همه' : 'انتخاب همهٔ پروفایل‌های سرور'}</Button></>}
  </fieldset><footer className="modal-footer"><Button type="submit" variant="primary" busy={busy} disabled={!selected.length}><Download size={17} />دریافت {number(selected.length)} پیکربندی</Button><Button disabled={busy} onClick={onClose}>انصراف</Button></footer></form></Modal>
}

export function CloudExport() {
  const { pending, perform, notify } = useWorkspace()
  const [providers, setProviders] = useState<CloudProvider[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [reload, setReload] = useState(0)
  const [draft, setDraft] = useState<CloudRequest>({ provider: '', upstream: '', publicUrl: '', path: '/tunnel', authKey: '' })
  const busy = pending.has('cloud-export')
  const patch = <K extends keyof CloudRequest>(key: K, value: CloudRequest[K]) => setDraft(old => ({ ...old, [key]: value }))
  const selected = providers.find(provider => provider.id === draft.provider)
  useEffect(() => {
    let active = true
    setLoading(true); setError('')
    void api.cloudProviders().then(items => { if (active) { setProviders(items); setDraft(old => ({ ...old, provider: items.some(item => item.id === old.provider) ? old.provider : items[0]?.id || '' })) } }).catch(failure => { if (active) setError(failure instanceof Error ? failure.message : 'فهرست ارائه‌دهندگان خوانده نشد.') }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [reload])
  function generateKey() {
    try { const random = crypto.getRandomValues(new Uint8Array(32)); patch('authKey', btoa(String.fromCharCode(...random)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')) }
    catch { notify('تولید کلید تصادفی در این مرورگر ممکن نیست.', 'danger') }
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const result = await perform('cloud-export', () => api.cloudExport({ ...draft, upstream: draft.upstream.trim(), publicUrl: draft.publicUrl.trim(), path: draft.path.trim() }), { refresh: false })
    if (result) { saveBlob(result.blob, result.filename || 'nikvpn-PRIVATE-cloud-relay.zip'); patch('authKey', '') }
  }
  return <section className="card cloud-export-section"><div className="cloud-export-header"><span className="square-icon"><CloudDownload size={24} /></span><div><h2>آماده‌سازی بستهٔ واسط ابری</h2><p>ارائه‌دهنده را از فهرست برنامه انتخاب و فایل‌های خصوصی استقرار را دریافت کنید.</p></div></div>
    {error && <div className="stack"><Notice tone="danger">{error}</Notice><Button onClick={() => setReload(value => value + 1)}><RefreshCw size={16} />دریافت دوبارهٔ ارائه‌دهندگان</Button></div>}
    {loading && <p className="field-hint" role="status">در حال دریافت ارائه‌دهندگان…</p>}
    {!loading && !error && !providers.length && <Notice>ارائه‌دهنده‌ای در نسخهٔ فعلی برنامه ثبت نشده است.</Notice>}
    {!loading && !error && providers.length > 0 && <form onSubmit={event => void submit(event)} className="stack"><fieldset className="form-grid" disabled={busy}><Field className="span-2" label="ارائه‌دهنده"><select required value={draft.provider} onChange={event => patch('provider', event.target.value)}>{providers.map(provider => <option key={provider.id} value={provider.id}>{provider.name}</option>)}</select></Field>
      {selected && <div className="span-2 provider-notes"><p dir="auto">{selected.description}</p>{(Array.isArray(selected.notes) ? selected.notes : [selected.notes]).filter(Boolean).map((note, index) => <p key={index} dir="auto">{note}</p>)}</div>}
      <Field className="span-2" label="مقصد ثابت HTTPS در خارج از شبکهٔ محدود" hint="این نشانی، مقصد ثابت خروجی است؛ مقصد از درخواست کاربر انتخاب نمی‌شود."><input required type="url" dir="ltr" pattern="https://.+" title="نشانی HTTPS لازم است" value={draft.upstream} onChange={event => patch('upstream', event.target.value)} placeholder="https://your-upstream.example/" spellCheck={false} autoComplete="off" /></Field>
      <Field label="نشانی عمومی استقرار (اختیاری)"><input type="url" dir="ltr" pattern="https://.+" value={draft.publicUrl} onChange={event => patch('publicUrl', event.target.value)} placeholder="https://your-relay.example/" spellCheck={false} autoComplete="off" /></Field><Field label="مسیر عمومی"><input required dir="ltr" pattern="/.*" value={draft.path} onChange={event => patch('path', event.target.value)} placeholder="/tunnel" spellCheck={false} autoComplete="off" /></Field>
      <div className="span-2 stack"><PasswordField label="کلید احراز هویت واسط" required minLength={16} maxLength={256} pattern={'[A-Za-z0-9_\\-]{16,256}'} value={draft.authKey} onChange={event => patch('authKey', event.target.value)} autoComplete="new-password" hint="۱۶ تا ۲۵۶ نویسهٔ تصادفی Base64URL. محدودیت احراز هویت هر ارائه‌دهنده را در توضیح بالا بخوانید." /><Button onClick={generateKey}><KeyRound size={16} />ساخت کلید تصادفی امن</Button></div>
      <div className="span-2"><Notice tone="amber">این فایل خصوصی و شامل کلید است. هاست اشتراکی به خروجی واقعی HTTPS در خارج از شبکهٔ محدود نیاز دارد. این واسط، پراکسی خام TCP/UDP نیست و هنگام قطع شبکه تضمینی برای کارکرد ندارد؛ استقرار واقعی را آزمایش کنید.</Notice></div>
    </fieldset><div><Button type="submit" variant="primary" busy={busy} disabled={!draft.provider}><Download size={17} />دریافت بستهٔ خصوصی</Button></div></form>}
  </section>
}
