import { useState } from 'react'
import type { FormEvent } from 'react'
import { RefreshCw, Server } from 'lucide-react'
import { api } from '../api'
import type { PanelLogin, PanelReport } from '../types'
import { bytes, number } from '../utils'
import { useWorkspace } from '../workspace'
import { Badge, Button, Field, Modal, Notice, PasswordField } from './ui'

export function PanelInspector({ onClose }: { onClose: () => void }) {
  const { perform, pending } = useWorkspace()
  const [draft, setDraft] = useState<PanelLogin>({ baseUrl: '', username: '', password: '', twoFactorCode: '' })
  const [report, setReport] = useState<PanelReport | null>(null)
  const busy = pending.has('inspect-3x-ui')
  const patch = (key: keyof PanelLogin, value: string) => setDraft(old => ({ ...old, [key]: value }))
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setReport(null)
    try {
      const result = await perform('inspect-3x-ui', () => api.inspectPanel(draft), { refresh: false })
      if (result) setReport(result)
    } finally {
      setDraft(old => ({ ...old, password: '', twoFactorCode: '' }))
    }
  }
  return <Modal wide title="اتصال به 3X-UI موجود" description="ورودی‌های پنل خودتان را بخوانید؛ مدیریت Xray در اختیار همان 3X-UI می‌ماند." onClose={onClose}>
    <form onSubmit={event => void submit(event)}><fieldset className="modal-body stack" disabled={busy}>
      <Notice>این اتصال، فهرست و شمارنده‌های ثبت‌شده در 3X-UI را نمایش می‌دهد و سلامت اینترنت را آزمایش نمی‌کند. رمز فقط برای همین درخواست استفاده و سپس از فرم پاک می‌شود.</Notice>
      <div className="form-grid"><Field className="span-2" label="نشانی کامل پنل" hint="HTTPS و مسیر اختصاصی پنل را وارد کنید. HTTP فقط برای IP محلی مانند 127.0.0.1 و تونل SSH پذیرفته می‌شود."><input autoFocus required type="url" dir="ltr" placeholder="https://panel.example/your-base-path/" autoComplete="off" value={draft.baseUrl} onChange={event => patch('baseUrl', event.target.value)} /></Field>
        <Field label="نام کاربری"><input required dir="ltr" autoComplete="off" value={draft.username} onChange={event => patch('username', event.target.value)} /></Field>
        <PasswordField label="رمز 3X-UI" required autoComplete="off" value={draft.password} onChange={event => patch('password', event.target.value)} />
        <Field label="کد دومرحله‌ای (اختیاری)"><input dir="ltr" inputMode="numeric" autoComplete="one-time-code" maxLength={64} value={draft.twoFactorCode} onChange={event => patch('twoFactorCode', event.target.value)} /></Field>
      </div>
    </fieldset><footer className="modal-footer"><Button type="submit" variant="primary" busy={busy}><RefreshCw size={17} />دریافت فهرست ورودی‌ها</Button><Button onClick={onClose}>بستن</Button></footer></form>
    {report && <div className="modal-body stack"><div className="result-title"><Server size={19} /><strong>{number(report.inbounds.length)} ورودی ثبت‌شده</strong>{report.version && <Badge><bdi>{report.version}</bdi></Badge>}</div>
      {!report.inbounds.length && <Notice>این پنل ورودی ثبت‌شده‌ای برنگرداند.</Notice>}
      <div className="node-grid">{report.inbounds.slice(0, 100).map(inbound => <article className="card node-card" key={inbound.id}><div className="node-top"><strong>{inbound.remark || `#${inbound.id}`}</strong><Badge tone={inbound.enabled ? 'cyan' : 'neutral'}>{inbound.enabled ? 'فعال در 3X-UI' : 'غیرفعال'}</Badge></div><p><bdi>{inbound.protocol} · {inbound.listen || '*'}:{inbound.port}</bdi></p><p className="field-hint">{number(inbound.clientCount)} کاربر پیکربندی‌شده · ترافیک ثبت‌شده: <bdi>{bytes(inbound.uploadBytes + inbound.downloadBytes)}</bdi></p><p className="field-hint">سقف ترافیک: {inbound.totalBytes ? bytes(inbound.totalBytes) : 'بدون سقف ثبت‌شده'}</p></article>)}</div>
      {report.inbounds.length > 100 && <p className="field-hint">برای سبک ماندن صفحه، ۱۰۰ ورودی نخست نمایش داده می‌شود.</p>}
    </div>}
  </Modal>
}
