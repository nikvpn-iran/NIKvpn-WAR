import { Check, Copy, Network, Shield } from 'lucide-react'
import { useState } from 'react'
import { useWorkspace } from '../workspace'
import { latestResult } from '../utils'
import { Badge, IconButton, ResultBadge } from './ui'

export function GatewayCard({ compact = false }: { compact?: boolean }) {
  const { state, notify } = useWorkspace()
  const [copied, setCopied] = useState(false)
  if (!state) return null
  const active = state.profiles.find(profile => profile.id === state.settings.activeProfileId)
  const address = state.system?.proxyAddress
  async function copy() {
    if (!address) return
    try { await navigator.clipboard.writeText(address); setCopied(true); window.setTimeout(() => setCopied(false), 2500) }
    catch { notify('کپی خودکار ممکن نیست؛ نشانی پراکسی را انتخاب و کپی کنید.', 'danger') }
  }
  return <section className={`gateway-card ${compact ? 'gateway-compact' : ''}`} aria-label="پراکسی محلی و مسیر فعال">
    <div className="gateway-heading"><div className="square-icon"><Network size={21} aria-hidden="true" /></div><div><span className="overline">درگاه مشترک این دستگاه</span><h2>یک نشانی؛ مسیر دلخواه شما</h2></div><Badge tone="cyan">SOCKS5 / HTTP</Badge></div>
    <div className="gateway-address"><div><span>نشانی پراکسی محلی</span><code dir="ltr">{address || 'نشانی گزارش نشده'}</code></div><IconButton label={copied ? 'نشانی کپی شد' : 'کپی نشانی پراکسی'} disabled={!address} onClick={() => void copy()}>{copied ? <Check size={18} /> : <Copy size={18} />}</IconButton></div>
    <div className="gateway-active"><div><span className="muted">مسیر انتخاب‌شده</span><strong>{active?.name || 'هنوز مسیری انتخاب نشده'}</strong></div>{active ? <ResultBadge result={latestResult(state.results, active.id)} /> : <Badge>بدون مسیر</Badge>}</div>
    <p className="gateway-note"><Shield size={14} aria-hidden="true" />انتخاب مسیر و اجرای موتور جدا هستند. بدون مسیر قابل استفاده، اتصال مستقیم جایگزین نمی‌شود.</p>
  </section>
}
