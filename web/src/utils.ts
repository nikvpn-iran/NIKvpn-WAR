import type { Engine, ProbeResult, Profile, Tone } from './types.ts'

export const number = (value: number) => new Intl.NumberFormat('fa-IR').format(value)

export function dateTime(value: string, compact = false): string {
  const date = new Date(value)
  if (!value || Number.isNaN(date.getTime())) return 'زمان ثبت نشده'
  return new Intl.DateTimeFormat('fa-IR', compact
    ? { hour: '2-digit', minute: '2-digit', month: 'short', day: 'numeric' }
    : { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(date)
}

export function bytes(value: number): string {
  if (!Number.isFinite(value) || value < 0) return '—'
  if (value < 1024) return `${number(value)} بایت`
  if (value < 1024 * 1024) return `${number(Math.round(value / 1024 * 10) / 10)} کیلوبایت`
  return `${number(Math.round(value / 1024 / 1024 * 10) / 10)} مگابایت`
}

// A running process, direct HTTPS, DNS or an open TCP port is never tunnel health.
export function isTunnelHealthy(result: ProbeResult | undefined): boolean {
  return !!result && result.status === 'healthy' && result.vantage === 'tunnel'
    && (result.kind === 'https' || result.kind === 'profile')
}

export function probePresentation(result?: ProbeResult): { label: string; tone: Tone } {
  if (!result) return { label: 'آزمایش نشده', tone: 'neutral' }
  if (isTunnelHealthy(result)) return { label: 'عبور تونلی تأیید شد', tone: 'good' }
  if (result.status === 'healthy') return { label: result.vantage === 'direct' ? 'پاسخ مستقیم HTTPS' : 'پاسخ دریافت شد', tone: 'cyan' }
  if (result.status === 'reachable') {
    if (result.kind === 'dns') return { label: 'پاسخ DNS دریافت شد', tone: 'cyan' }
    if (result.kind === 'tcp') return { label: 'فقط TCP در دسترس', tone: 'amber' }
    return { label: result.vantage === 'direct' ? 'پاسخ مستقیم؛ تونل تأیید نشد' : 'پاسخ دریافت شد؛ سلامت تأیید نشد', tone: 'amber' }
  }
  if (result.status === 'resolved') return { label: 'پاسخ DNS دریافت شد', tone: 'cyan' }
  if (result.status === 'timeout') return { label: 'پایان مهلت آزمون', tone: 'danger' }
  if (['error', 'failed', 'unhealthy', 'unreachable', 'blocked'].includes(result.status)) return { label: 'آزمون ناموفق', tone: 'danger' }
  if (['unsupported', 'unavailable'].includes(result.status)) return { label: 'آزمون پشتیبانی نمی‌شود', tone: 'amber' }
  return { label: result.status || 'وضعیت نامشخص', tone: 'neutral' }
}

export function latestResult(results: ProbeResult[], profileId?: string): ProbeResult | undefined {
  return results.filter(result => profileId === undefined || result.profileId === profileId)
    .reduce<ProbeResult | undefined>((latest, result) => !latest || new Date(result.testedAt).getTime() >= new Date(latest.testedAt).getTime() ? result : latest, undefined)
}

export const running = (state?: string) => state === 'running' || state === 'starting'
export const runtimeLabel = (state?: string) => ({ running: 'پردازش در حال اجرا', starting: 'در حال راه‌اندازی', stopped: 'متوقف', failed: 'خطای اجرا', exited: 'پردازش پایان یافت' })[state || ''] || state || 'اجرا نشده'

export function supportPresentation(support: string): { label: string; tone: Tone; description: string } {
  switch (support) {
    case 'managed': return { label: 'مدیریت محلی', tone: 'cyan', description: 'اجرای محلی با فایل اجرایی تأییدشده؛ نیازمند پیکربندی معتبر.' }
    case 'generated': return { label: 'تولید پیکربندی', tone: 'neutral', description: 'خروجی پیکربندی تولید می‌شود؛ اجرا و نصب مستقل انجام می‌شود.' }
    case 'external': return { label: 'اجرای مستقل', tone: 'neutral', description: 'کاتالوگ و راهنما؛ این پنل فرایند این ابزار را مدیریت نمی‌کند.' }
    case 'experimental': return { label: 'آزمایشی', tone: 'amber', description: 'پشتیبانی محدود و آزمایشی؛ دسترسی به اینترنت تضمین نمی‌شود.' }
    default: return { label: support || 'نامشخص', tone: 'neutral', description: 'محدودهٔ پشتیبانی این ابزار را در راهنمای اصلی بررسی کنید.' }
  }
}

export function engineInCategory(engine: Engine, category: string): boolean {
  const aliases: Record<string, string[]> = {
    dns: ['dns'],
    tunnels: ['tunnel', 'tunnels', 'proxy', 'proxies', 'vpn'],
    spoofing: ['spoofing', 'dpi', 'evasion', 'circumvention'],
    clouds: ['cloud', 'clouds'],
  }
  return (aliases[category] || [category]).includes(engine.category.toLowerCase())
}

export function endpoint(profile: Pick<Profile, 'host' | 'port'>): string {
  if (!profile.host) return 'نشانی در پیکربندی داخلی'
  const host = profile.host.includes(':') && !profile.host.startsWith('[') ? `[${profile.host}]` : profile.host
  return `${host}${profile.port ? `:${profile.port}` : ''}`
}

export function safeExternalUrl(value: string): string | undefined {
  try {
    const url = new URL(value)
    return ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password ? url.href : undefined
  } catch { return undefined }
}

export function safeFilename(value: string): string {
  const cleaned = value.replace(/[\\/:*?"<>|\u0000-\u001f\u007f]/g, '_').replace(/^\.+/, '').trim().slice(0, 180)
  return cleaned || 'nikvpn-download'
}

export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = safeFilename(filename)
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export async function fileBase64(file: File): Promise<string> {
  if (file.size > 32 * 1024 * 1024) throw new Error('حجم فایل پشتیبان باید کمتر از ۳۲ مگابایت باشد.')
  const data = new Uint8Array(await file.arrayBuffer())
  const chunks: string[] = []
  for (let i = 0; i < data.length; i += 0x8000) chunks.push(String.fromCharCode(...data.subarray(i, i + 0x8000)))
  return btoa(chunks.join(''))
}
