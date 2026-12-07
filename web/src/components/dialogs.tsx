import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { Check, CheckCheck, Copy, Download, FileJson, FileUp, Fingerprint, LockKeyhole, Save, Upload } from 'lucide-react'
import { api } from '../api'
import type { ConfigExport, Engine, Node, Profile } from '../types'
import { bytes, fileBase64, number, saveBlob, supportPresentation } from '../utils'
import { useWorkspace } from '../workspace'
import { Badge, Button, Field, Modal, Notice, PasswordField } from './ui'

const emptyProfile = (engine: string): Profile => ({ id: '', name: '', engine, role: 'client', host: '', port: 0, localPort: 0, domain: '', resolvers: [], publicKey: '', secret: '', uri: '', config: '', binaryPath: '', proxyUrl: '', targetUrl: '', enabled: true, createdAt: '' })

export function ProfileDialog({ profile, engineId, onClose }: { profile?: Profile; engineId?: string; onClose: () => void }) {
  const { state, pending, perform } = useWorkspace()
  const engines = state?.engines || []
  const [draft, setDraft] = useState<Profile>(() => profile ? { ...profile } : emptyProfile(engineId || engines.find(engine => engine.id === 'xray')?.id || engines[0]?.id || ''))
  const [resolverText, setResolverText] = useState(profile?.resolvers?.join('\n') || '')
  const patch = <K extends keyof Profile>(key: K, value: Profile[K]) => setDraft(old => ({ ...old, [key]: value }))
  const busy = pending.has('save-profile')
  const close = () => { if (!busy) onClose() }
  const selectedEngine = engines.find(engine => engine.id === draft.engine)
  const support = selectedEngine ? supportPresentation(selectedEngine.support) : undefined

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const value = { ...draft, name: draft.name.trim(), host: draft.host.trim(), domain: draft.domain.trim(), resolvers: resolverText.split(/[\s,،]+/).map(item => item.trim()).filter(Boolean) }
    const saved = await perform('save-profile', () => api.saveProfile(value), { success: 'پروفایل ذخیره شد.' })
    if (saved) onClose()
  }

  return <Modal title={profile ? 'ویرایش پروفایل' : 'پروفایل تازه'} description="تنظیمات اتصال روی همین دستگاه نگه‌داری می‌شوند." onClose={close} wide>
    <form onSubmit={event => void submit(event)}>
      <fieldset className="modal-body form-grid" disabled={busy}>
        <Field label="نام پروفایل"><input autoFocus required maxLength={160} value={draft.name} onChange={event => patch('name', event.target.value)} placeholder="مثلاً مسیر شخصی من" autoComplete="off" /></Field>
        <Field label="موتور اتصال"><select required value={draft.engine} onChange={event => patch('engine', event.target.value)}><option value="" disabled>یک موتور انتخاب کنید</option>{engines.map(engine => <option key={engine.id} value={engine.id}>{engine.name}</option>)}{draft.engine && !selectedEngine && <option value={draft.engine}>{draft.engine}</option>}</select></Field>
        {support && <div className="span-2"><Notice tone={support.tone}><Badge tone={support.tone}>{support.label}</Badge><p>{support.description}</p></Notice></div>}
        <Field label="نقش"><select value={draft.role} onChange={event => patch('role', event.target.value)}><option value="client">کلاینت</option><option value="server">سرور</option>{!['client', 'server'].includes(draft.role) && <option value={draft.role}>{draft.role}</option>}</select></Field>
        <Field label="پورت پراکسی محلی" hint="صفر: از تنظیمات خود موتور استفاده شود."><input type="number" dir="ltr" min={0} max={65535} required value={draft.localPort} onChange={event => patch('localPort', Number(event.target.value))} /></Field>
        <Field label="نشانی میزبان" hint="برای پیکربندی کامل، ممکن است در متن پیکربندی باشد."><input dir="ltr" value={draft.host} maxLength={253} onChange={event => patch('host', event.target.value)} placeholder="server.example.com" autoComplete="off" spellCheck={false} /></Field>
        <Field label="پورت مقصد"><input type="number" dir="ltr" min={0} max={65535} required value={draft.port} onChange={event => patch('port', Number(event.target.value))} /></Field>
        <Field label="دامنه / SNI"><input dir="ltr" value={draft.domain} onChange={event => patch('domain', event.target.value)} placeholder="example.com" autoComplete="off" spellCheck={false} /></Field>
        <PasswordField label="شناسه / کلید محرمانه" value={draft.secret || ''} onChange={event => patch('secret', event.target.value)} autoComplete="new-password" spellCheck={false} />
        <details className="advanced-fields span-2" open={!!(profile?.config || profile?.uri || profile?.proxyUrl || profile?.resolvers?.length)}><summary>پیکربندی کامل و تنظیمات پیشرفته</summary><div className="form-grid">
          <Field className="span-2" label="نشانی پراکسی برای آزمون" hint="HTTP CONNECT یا SOCKS5؛ شامل نشانی و پورت واقعی پراکسی محلی یا موجود."><input dir="ltr" value={draft.proxyUrl || ''} onChange={event => patch('proxyUrl', event.target.value)} placeholder="socks5://127.0.0.1:1080" autoComplete="off" spellCheck={false} /></Field>
          <Field className="span-2" label="نشانی HTTPS برای آزمون این پروفایل" hint="خالی: از نشانی آزمون عمومی در تنظیمات استفاده شود."><input type="url" dir="ltr" value={draft.targetUrl || ''} onChange={event => patch('targetUrl', event.target.value)} placeholder="https://example.com/" autoComplete="off" /></Field>
          <Field className="span-2" label="لینک اصلی اتصال" hint="برای وارد کردن خودکار لینک‌ها، از گزینهٔ «وارد کردن» استفاده کنید."><textarea dir="ltr" rows={2} value={draft.uri || ''} onChange={event => patch('uri', event.target.value)} placeholder="vless://…" autoComplete="off" spellCheck={false} /></Field>
          <Field className="span-2" label="متن پیکربندی موتور" hint="دستور شِل اجرا نمی‌شود؛ قالب معتبر ابزار انتخاب‌شده را وارد کنید."><textarea className="code-input" dir="ltr" rows={7} value={draft.config || ''} onChange={event => patch('config', event.target.value)} placeholder={'{\n  "inbounds": [],\n  "outbounds": []\n}'} autoComplete="off" spellCheck={false} /></Field>
          <Field label="حل‌کننده‌های DNS" hint="هر نشانی در یک خط یا با ویرگول."><textarea dir="ltr" rows={3} value={resolverText} onChange={event => setResolverText(event.target.value)} placeholder="127.0.0.1:5353" autoComplete="off" spellCheck={false} /></Field>
          <Field label="کلید عمومی"><textarea dir="ltr" rows={3} value={draft.publicKey} onChange={event => patch('publicKey', event.target.value)} autoComplete="off" spellCheck={false} /></Field>
          <Field className="span-2" label="مسیر فایل اجرایی محلی" hint="فقط مسیرهای مجاز و تأییدشدهٔ سرور قابل اجرا هستند."><input dir="ltr" value={draft.binaryPath || ''} onChange={event => patch('binaryPath', event.target.value)} placeholder="مسیر فایل تأییدشده" autoComplete="off" spellCheck={false} /></Field>
        </div></details>
        <label className="check-field span-2"><input type="checkbox" checked={draft.enabled} onChange={event => patch('enabled', event.target.checked)} /><span><strong>در آزمون اضطراری شرکت کند</strong><small>پروفایل فعال برای آزمون گروهی در نظر گرفته می‌شود؛ ذخیره کردن آن را اجرا نمی‌کند.</small></span></label>
      </fieldset><footer className="modal-footer"><Button type="submit" variant="primary" busy={busy}><Save size={17} />ذخیرهٔ پروفایل</Button><Button disabled={busy} onClick={onClose}>انصراف</Button></footer>
    </form>
  </Modal>
}

export function ImportDialog({ onClose }: { onClose: () => void }) {
  const { pending, perform, notify } = useWorkspace()
  const [text, setText] = useState('')
  const [name, setName] = useState('')
  const [report, setReport] = useState<{ count: number; errors: string[] } | null>(null)
  const input = useRef<HTMLInputElement>(null)
  const busy = pending.has('import-profiles')

  async function readFile(file?: File) {
    if (!file) return
    if (file.size > 4 * 1024 * 1024) { notify('حجم فایل پیکربندی باید کمتر از ۴ مگابایت باشد.', 'danger'); return }
    try { setText(await file.text()); setReport(null) } catch { notify('فایل خوانده نشد.', 'danger') }
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const result = await perform('import-profiles', () => api.importProfiles(text, name))
    if (result) {
      setReport({ count: result.profiles.length, errors: result.errors })
      if (result.profiles.length) { setText(''); if (input.current) input.current.value = ''; notify(`${number(result.profiles.length)} پروفایل وارد شد.`, 'good') }
    }
  }
  return <Modal title="وارد کردن پیکربندی" description="لینک اتصال، اشتراک Base64 یا JSON بومی Xray را وارد کنید." onClose={() => { if (!busy) onClose() }} wide>
    <form onSubmit={event => void submit(event)}><fieldset className="modal-body stack" disabled={busy}>
      <Notice>قالب‌های قابل وارد کردن: <bdi>VLESS · VMess · Trojan · Shadowsocks · SOCKS5 · HTTP</bdi>. پردازش روی همین دستگاه انجام می‌شود.</Notice>
      <Field label="نام اختیاری برای پروفایل‌های ورودی"><input value={name} maxLength={160} onChange={event => setName(event.target.value)} autoComplete="off" placeholder="مثلاً اشتراک شخصی" /></Field>
      <Field label="متن یا لینک پیکربندی"><textarea className="code-input" dir="ltr" rows={9} autoFocus required value={text} onChange={event => { setText(event.target.value); setReport(null) }} spellCheck={false} autoComplete="off" placeholder={'vless://…\nvmess://…\nیا پیکربندی JSON'} /></Field>
      <label className="file-picker"><FileUp size={22} /><span><strong>یا یک فایل متنی انتخاب کنید</strong><small>JSON یا TXT، حداکثر ۴ مگابایت</small></span><input ref={input} type="file" accept=".json,.txt,.conf,application/json,text/plain" onChange={event => void readFile(event.target.files?.[0])} /></label>
      {report && <div className="stack" aria-live="polite"><Notice tone={report.count ? 'good' : 'amber'}>{number(report.count)} پروفایل وارد شد.{!report.count && !report.errors.length && ' ورودی قابل شناسایی نبود.'}</Notice>{report.errors.length > 0 && <div className="import-errors"><h3>موارد پردازش‌نشده</h3><ul>{report.errors.map((error, index) => <li key={index} dir="auto">{error}</li>)}</ul></div>}</div>}
    </fieldset><footer className="modal-footer"><Button type="submit" variant="primary" busy={busy} disabled={!text.trim()}><Upload size={17} />وارد کردن</Button><Button onClick={onClose} disabled={busy}>{report?.count ? 'تمام' : 'انصراف'}</Button></footer></form>
  </Modal>
}

export function NodeDialog({ node, onClose }: { node?: Node; onClose: () => void }) {
  const { perform, pending } = useWorkspace()
  const [draft, setDraft] = useState<Node>(node ? { ...node } : { id: '', name: '', host: '', port: 22, user: '', role: 'server', notes: '' })
  const patch = <K extends keyof Node>(key: K, value: Node[K]) => setDraft(old => ({ ...old, [key]: value }))
  const busy = pending.has('save-node')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const result = await perform('save-node', () => api.saveNode({ ...draft, name: draft.name.trim(), host: draft.host.trim(), user: draft.user.trim() }), { success: 'نود ذخیره شد.' })
    if (result) onClose()
  }
  return <Modal title={node ? 'ویرایش نود' : 'ثبت نود تازه'} description="فهرست شخصی سرورها و دستگاه‌های شما." onClose={() => { if (!busy) onClose() }}>
    <form onSubmit={event => void submit(event)}><fieldset className="modal-body form-grid" disabled={busy}>
      <Field label="نام نود"><input autoFocus required maxLength={160} value={draft.name} onChange={event => patch('name', event.target.value)} placeholder="مثلاً سرور اصلی" /></Field>
      <Field label="نقش"><select value={draft.role} onChange={event => patch('role', event.target.value)}><option value="server">سرور</option><option value="client">کلاینت</option><option value="relay">واسط</option>{!['server', 'client', 'relay'].includes(draft.role) && <option value={draft.role}>{draft.role}</option>}</select></Field>
      <Field label="IP یا دامنه"><input required dir="ltr" value={draft.host} maxLength={253} onChange={event => patch('host', event.target.value)} placeholder="server.example.com" spellCheck={false} autoComplete="off" /></Field>
      <Field label="پورت"><input type="number" dir="ltr" required min={1} max={65535} value={draft.port} onChange={event => patch('port', Number(event.target.value))} /></Field>
      <Field className="span-2" label="نام کاربری اختیاری"><input dir="ltr" value={draft.user} onChange={event => patch('user', event.target.value)} autoComplete="off" spellCheck={false} /></Field>
      <Field className="span-2" label="یادداشت"><textarea rows={4} value={draft.notes} onChange={event => patch('notes', event.target.value)} /></Field>
      <div className="span-2"><Notice>ثبت نود، اتصال SSH، نصب ابزار یا تغییر تنظیمات آن دستگاه را اجرا نمی‌کند.</Notice></div>
    </fieldset><footer className="modal-footer"><Button type="submit" variant="primary" busy={busy}><Save size={17} />ذخیرهٔ نود</Button><Button disabled={busy} onClick={onClose}>انصراف</Button></footer></form>
  </Modal>
}

export function ConfigDialog({ profile, onClose }: { profile: Profile; onClose: () => void }) {
  const { notify } = useWorkspace()
  const [role, setRole] = useState(profile.role === 'server' ? 'server' : 'client')
  const [config, setConfig] = useState<ConfigExport | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    let alive = true
    setLoading(true); setConfig(null); setError(''); setCopied(false)
    void api.config(profile.id, role).then(value => { if (alive) setConfig(value) }).catch(failure => { if (alive) setError(failure instanceof Error ? failure.message : 'تولید پیکربندی انجام نشد.') }).finally(() => { if (alive) setLoading(false) })
    return () => { alive = false }
  }, [profile.id, role])
  async function copy() {
    if (!config) return
    try { await navigator.clipboard.writeText(config.content); setCopied(true) } catch { notify('کپی خودکار در دسترس نیست؛ متن را انتخاب و کپی کنید.', 'danger') }
  }
  return <Modal title={`پیکربندی ${profile.name}`} description="خروجی فقط تولید می‌شود؛ نصب یا اجرای راه‌دور انجام نمی‌شود." onClose={onClose} wide>
    <div className="modal-body stack"><Field label="نقش خروجی"><select value={role} onChange={event => setRole(event.target.value)}><option value="client">کلاینت</option><option value="server">سرور</option></select></Field>
      {loading && <div className="inline-loading" role="status"><FileJson size={22} />در حال تولید پیکربندی…</div>}
      {error && <Notice tone="danger">{error}</Notice>}
      {config && <><Notice tone="amber">این فایل ممکن است شامل کلید و اطلاعات محرمانه باشد. آن را فقط با گیرندهٔ مورد اعتماد به اشتراک بگذارید.</Notice>{config.notes?.map((note, index) => <Notice key={index}>{note}</Notice>)}<Field label={<bdi>{config.filename}</bdi>}><textarea className="code-input config-preview" readOnly dir="ltr" rows={14} value={config.content} spellCheck={false} aria-label="متن پیکربندی تولیدشده" /></Field></>}
    </div><footer className="modal-footer"><Button variant="primary" disabled={!config || loading} onClick={() => config && saveBlob(new Blob([config.content], { type: 'text/plain;charset=utf-8' }), config.filename)}><Download size={17} />دریافت فایل</Button><Button disabled={!config || loading} onClick={() => void copy()}>{copied ? <CheckCheck size={17} /> : <Copy size={17} />}{copied ? 'کپی شد' : 'کپی متن'}</Button><Button variant="ghost" onClick={onClose}>بستن</Button></footer>
  </Modal>
}

export function VerifyDialog({ engine, onClose }: { engine: Engine; onClose: () => void }) {
  const { pending, perform } = useWorkspace()
  const [path, setPath] = useState(engine.binaryPath || '')
  const [sha256, setSha256] = useState('')
  const busy = pending.has(`verify-${engine.id}`)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const result = await perform(`verify-${engine.id}`, () => api.verifyEngine(engine.id, path.trim(), sha256.trim().toLowerCase()), { success: 'اثر انگشت فایل تأیید و مسیر ثبت شد.' })
    if (result?.ok) onClose()
  }
  return <Modal title={`معرفی فایل ${engine.name}`} description="فایل موجود و مورد اعتماد خود را با اثر انگشت دقیق ثبت کنید." onClose={() => { if (!busy) onClose() }}>
    <form onSubmit={event => void submit(event)}><fieldset className="modal-body stack" disabled={busy}><Notice icon={Fingerprint}>این پنل ابزار را دانلود یا نصب نمی‌کند. اثر انگشت SHA-256 را از منبع قابل اعتماد بررسی کنید؛ مسیر باید با سیاست سرور سازگار باشد.</Notice><Field label="مسیر کامل فایل اجرایی"><input required autoFocus dir="ltr" value={path} onChange={event => setPath(event.target.value)} placeholder={engine.binary || 'مسیر فایل اجرایی'} autoComplete="off" spellCheck={false} /></Field><Field label="اثر انگشت SHA-256" hint="دقیقاً ۶۴ نویسهٔ هگزادسیمال."><input required dir="ltr" value={sha256} onChange={event => setSha256(event.target.value)} pattern="[a-fA-F0-9]{64}" minLength={64} maxLength={64} autoComplete="off" spellCheck={false} placeholder="64-character SHA-256" /></Field></fieldset><footer className="modal-footer"><Button type="submit" variant="primary" busy={busy}><Check size={17} />بررسی و ثبت</Button><Button disabled={busy} onClick={onClose}>انصراف</Button></footer></form>
  </Modal>
}

export function BackupDialog({ onClose }: { onClose: () => void }) {
  const { perform, pending } = useWorkspace()
  const [passphrase, setPassphrase] = useState('')
  const [confirm, setConfirm] = useState('')
  const busy = pending.has('backup')
  const mismatch = !!confirm && confirm !== passphrase
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (passphrase !== confirm) return
    const result = await perform('backup', () => api.backup(passphrase), { refresh: false })
    if (result) { saveBlob(result.blob, result.filename || `nikvpn-${new Date().toISOString().slice(0, 10)}.backup`); setPassphrase(''); setConfirm(''); onClose() }
  }
  return <Modal title="پشتیبان رمزگذاری‌شده" description="پروفایل‌ها، نودها و تنظیمات را در یک فایل امن دریافت کنید." onClose={() => { if (!busy) onClose() }}><form onSubmit={event => void submit(event)}><fieldset className="modal-body stack" disabled={busy}>
    <Notice tone="amber" icon={LockKeyhole}>پشتیبان شامل اطلاعات محرمانهٔ اتصال است و با رمز شما رمزگذاری می‌شود. رمز را جداگانه نگه دارید؛ بازیابی بدون آن ممکن نیست.</Notice>
    <PasswordField label="رمز پشتیبان" autoFocus required minLength={12} maxLength={1024} value={passphrase} onChange={event => setPassphrase(event.target.value)} autoComplete="new-password" hint="حداقل ۱۲ نویسه؛ یک عبارت طولانی و منحصربه‌فرد انتخاب کنید." />
    <PasswordField label="تکرار رمز" required value={confirm} onChange={event => setConfirm(event.target.value)} autoComplete="new-password" aria-invalid={mismatch || undefined} />{mismatch && <p className="input-error">دو رمز یکسان نیستند.</p>}
  </fieldset><footer className="modal-footer"><Button type="submit" variant="primary" busy={busy} disabled={mismatch || !passphrase || !confirm}><Download size={17} />ساخت و دریافت</Button><Button onClick={onClose} disabled={busy}>انصراف</Button></footer></form></Modal>
}

export function RestoreDialog({ onClose }: { onClose: () => void }) {
  const { perform, pending } = useWorkspace()
  const [passphrase, setPassphrase] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [accepted, setAccepted] = useState(false)
  const busy = pending.has('restore')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!file || !accepted) return
    const result = await perform('restore', async () => api.restore(passphrase, await fileBase64(file)), { success: 'پشتیبان بازیابی شد.' })
    if (result?.ok) { setPassphrase(''); setFile(null); onClose() }
  }
  return <Modal title="بازیابی پشتیبان" description="فایل رمزگذاری‌شدهٔ همین برنامه را انتخاب کنید." onClose={() => { if (!busy) onClose() }}><form onSubmit={event => void submit(event)}><fieldset className="modal-body stack" disabled={busy}>
    <Notice tone="amber">بازیابی موفق، داده‌های فعلی فضای کار را جایگزین می‌کند. پیش از ادامه می‌توانید از داده‌های فعلی پشتیبان بگیرید.</Notice>
    <Field label="فایل پشتیبان" hint={file ? `${file.name} · ${bytes(file.size)}` : 'حداکثر ۳۲ مگابایت؛ فایل قبل از جایگزینی توسط سرور اعتبارسنجی می‌شود.'}><input type="file" required onChange={event => setFile(event.target.files?.[0] || null)} /></Field>
    <PasswordField label="رمز فایل پشتیبان" required value={passphrase} maxLength={1024} onChange={event => setPassphrase(event.target.value)} autoComplete="off" />
    <label className="check-field"><input type="checkbox" required checked={accepted} onChange={event => setAccepted(event.target.checked)} /><span>می‌دانم که داده‌های فعلی با محتوای این پشتیبان جایگزین می‌شوند.</span></label>
  </fieldset><footer className="modal-footer"><Button type="submit" variant="primary" busy={busy} disabled={!file || !passphrase || !accepted}><Upload size={17} />بازیابی پشتیبان</Button><Button onClick={onClose} disabled={busy}>انصراف</Button></footer></form></Modal>
}
