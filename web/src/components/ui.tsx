import { useEffect, useId, useRef, useState } from 'react'
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from 'react'
import { AlertCircle, ArrowDownToLine, Check, Circle, Eye, EyeOff, Info, LoaderCircle, ShieldCheck, X } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ProbeResult, Tone } from '../types'
import { bytes, dateTime, number, probePresentation } from '../utils'
import { useWorkspace } from '../workspace'

export function Button({ children, variant = 'secondary', busy = false, className = '', disabled, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'secondary' | 'ghost' | 'danger'; busy?: boolean }) {
  return <button type="button" {...props} className={`btn btn-${variant} ${className}`} disabled={disabled || busy} aria-busy={busy || undefined}>
    {busy && <LoaderCircle size={17} className="spin" aria-hidden="true" />}{children}
  </button>
}

export function IconButton({ label, children, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return <button type="button" {...props} className={`icon-button ${props.className || ''}`} aria-label={label} title={label}>{children}</button>
}

export function Badge({ children, tone = 'neutral', dot = false }: { children: ReactNode; tone?: Tone; dot?: boolean }) {
  return <span className={`badge badge-${tone}`}>{dot && <span className="badge-dot" aria-hidden="true" />}{children}</span>
}

export function Field({ label, hint, children, className = '' }: { label: ReactNode; hint?: ReactNode; children: ReactNode; className?: string }) {
  return <label className={`field ${className}`}><span className="field-label">{label}</span>{children}{hint && <span className="field-hint">{hint}</span>}</label>
}

export function PasswordField({ label, hint, ...props }: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string }) {
  const [visible, setVisible] = useState(false)
  const id = useId()
  return <div className="field"><label htmlFor={id} className="field-label">{label}</label><div className="password-input">
    <input {...props} id={id} type={visible ? 'text' : 'password'} dir="ltr" />
    <IconButton label={visible ? 'پنهان کردن رمز' : 'نمایش رمز'} onClick={() => setVisible(value => !value)} aria-pressed={visible}>{visible ? <EyeOff size={17} /> : <Eye size={17} />}</IconButton>
  </div>{hint && <span className="field-hint">{hint}</span>}</div>
}

export function Modal({ title, description, children, onClose, wide = false }: { title: string; description?: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  const descriptionId = useId()
  useEffect(() => {
    const dialog = ref.current
    dialog?.showModal()
    return () => dialog?.close()
  }, [])
  return <dialog ref={ref} className={`modal ${wide ? 'modal-wide' : ''}`} aria-labelledby={titleId} aria-describedby={description ? descriptionId : undefined}
    onCancel={event => { event.preventDefault(); onClose() }}
    onClick={event => { if (event.target === event.currentTarget) { const box = event.currentTarget.getBoundingClientRect(); if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) onClose() } }}>
    <div className="modal-surface">
      <header className="modal-header"><div><h2 id={titleId}>{title}</h2>{description && <p id={descriptionId}>{description}</p>}</div><IconButton label="بستن پنجره" onClick={onClose}><X size={20} /></IconButton></header>
      <ToastRegion inline />
      {children}
    </div>
  </dialog>
}

export function ToastRegion({ inline = false }: { inline?: boolean }) {
  const { toasts, dismissToast } = useWorkspace()
  return <div className={`toast-region ${inline ? 'inline-toast-region' : 'global-toast-region'}`} aria-live="polite" aria-relevant="additions">
    {toasts.map(toast => <div key={toast.id} className={`toast toast-${toast.tone}`} role={toast.tone === 'danger' ? 'alert' : 'status'}>
      {toast.tone === 'danger' ? <AlertCircle size={19} aria-hidden="true" /> : toast.tone === 'good' ? <Check size={19} aria-hidden="true" /> : <Info size={19} aria-hidden="true" />}
      <p dir="auto">{toast.message}</p><IconButton label="بستن پیام" onClick={() => dismissToast(toast.id)}><X size={16} /></IconButton>
    </div>)}
  </div>
}

export function Confirm({ title, description, confirm = 'حذف شود', busy, onConfirm, onClose }: { title: string; description: string; confirm?: string; busy?: boolean; onConfirm: () => void; onClose: () => void }) {
  return <Modal title={title} onClose={onClose}><div className="modal-body"><div className="notice notice-amber"><AlertCircle size={20} /><p>{description}</p></div></div><footer className="modal-footer"><Button variant="danger" busy={busy} onClick={onConfirm}>{confirm}</Button><Button onClick={onClose}>انصراف</Button></footer></Modal>
}

export function PageHeader({ eyebrow, title, description, actions }: { eyebrow?: string; title: string; description: string; actions?: ReactNode }) {
  return <header className="page-header"><div>{eyebrow && <span className="eyebrow">{eyebrow}</span>}<h1>{title}</h1><p>{description}</p></div>{actions && <div className="page-actions">{actions}</div>}</header>
}

export function CardHeader({ title, description, action }: { title: string; description?: string; action?: ReactNode }) {
  return <div className="card-header"><div><h2>{title}</h2>{description && <p>{description}</p>}</div>{action}</div>
}

export function EmptyState({ icon: Icon = Circle, title, description, children, compact = false }: { icon?: LucideIcon; title: string; description: string; children?: ReactNode; compact?: boolean }) {
  return <div className={`empty-state ${compact ? 'empty-compact' : ''}`}><div className="empty-icon"><Icon size={26} strokeWidth={1.5} aria-hidden="true" /></div><h3>{title}</h3><p>{description}</p>{children && <div className="empty-actions">{children}</div>}</div>
}

export function Notice({ children, tone = 'neutral', icon: Icon = Info }: { children: ReactNode; tone?: Tone; icon?: LucideIcon }) {
  return <div className={`notice notice-${tone}`}><Icon size={19} aria-hidden="true" /><div>{children}</div></div>
}

export function ResultBadge({ result }: { result?: ProbeResult }) {
  const presentation = probePresentation(result)
  return <Badge tone={presentation.tone} dot>{presentation.label}</Badge>
}

export function ResultRow({ result, name }: { result: ProbeResult; name?: string }) {
  const presentation = probePresentation(result)
  const Icon = presentation.tone === 'good' ? ShieldCheck : presentation.tone === 'danger' ? AlertCircle : Check
  return <article className="result-row">
    <div className={`result-icon tone-${presentation.tone}`}><Icon size={19} aria-hidden="true" /></div>
    <div className="result-content"><div className="result-title"><strong>{name || ({ dns: 'آزمون DNS', tcp: 'آزمون TCP', https: 'آزمون HTTPS', profile: 'آزمون پروفایل' }[result.kind] || result.kind)}</strong><ResultBadge result={result} /></div>
      <p className="result-message" dir="auto">{result.message || 'توضیحی ثبت نشده است.'}</p>
      <div className="result-meta"><span><bdi>{result.kind.toUpperCase()}</bdi></span><span>{result.vantage === 'tunnel' ? 'از مسیر پراکسی / تونل' : result.vantage === 'direct' ? 'از اتصال مستقیم' : result.vantage || 'مسیر نامشخص'}</span><time dateTime={result.testedAt}>{dateTime(result.testedAt, true)}</time></div>
    </div><div className="result-measurements"><strong>{result.latencyMs > 0 ? <>{number(result.latencyMs)} <small>ms</small></> : '—'}</strong><span><ArrowDownToLine size={12} />{bytes(result.bytes)}</span></div>
  </article>
}

export function LoadingPage() {
  return <div className="loading-page" role="status"><LoaderCircle size={30} className="spin" /><h2>در حال خواندن فضای کار</h2><p>اطلاعات از برنامهٔ محلی دریافت می‌شود.</p></div>
}
