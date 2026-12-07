import { useState } from 'react'
import { Archive, ArrowDownToLine, ArrowLeft, BookOpen, Check, Download, FileCode2, HardDrive, KeyRound, LockKeyhole, PackageOpen, ShieldCheck, Upload, WifiOff } from 'lucide-react'
import { api } from '../api'
import type { Page } from '../types'
import { saveBlob } from '../utils'
import { useWorkspace } from '../workspace'
import { BackupDialog, RestoreDialog } from '../components/dialogs'
import { Badge, Button, Notice, PageHeader } from '../components/ui'

export function Offline({ navigate }: { navigate: (page: Page) => void }) {
  const { pending, perform } = useWorkspace()
  const [dialog, setDialog] = useState<'backup' | 'restore' | null>(null)
  async function offline() {
    const result = await perform('offline', api.offline, { refresh: false })
    if (result) saveBlob(result.blob, result.filename || 'nikvpn-offline.zip')
  }
  return <div className="page"><PageHeader eyebrow="آمادگی، پیش از نیاز" title="بستهٔ آفلاین و پشتیبان" description="فایل‌های لازم را امروز آماده کنید تا موقع قطعی، در دسترس باشند." />
    <section className="offline-hero"><div className="offline-hero-copy"><Badge tone="cyan"><WifiOff size={13} />طراحی‌شده برای کار محلی</Badge><h2>آماده بمانید،<br /><span>حتی وقتی شبکه نیست.</span></h2><p>خود پنل و فونت‌ها روی میزبان برنامه قرار دارند. برای باز کردن فضای کار به CDN یا حساب اینترنتی نیاز ندارید؛ ارتباط ابزارها همچنان به وضعیت واقعی شبکه وابسته است.</p><Button variant="primary" busy={pending.has('offline')} onClick={() => void offline()}><Download size={18} />دریافت بستهٔ راهنما و الگوها<ArrowDownToLine size={16} /></Button><span className="download-note">ZIP محلی · بدون دریافت از اینترنت · بدون اسرار خصوصی</span></div><div className="offline-illustration" aria-hidden="true"><div className="offline-orbit" /><div className="archive-back" /><div className="archive-front"><Archive size={59} strokeWidth={1.2} /><span>NIKVPN / OFFLINE</span></div><span className="offline-seal"><Check size={20} /></span><span className="offline-small-icon"><HardDrive size={21} /></span></div></section>
    <div className="offline-contents">{[{ icon: BookOpen, title: 'راهنمای قابل نگه‌داری', description: 'راهنمای استفادهٔ محلی و آماده‌سازی پیش از قطعی' }, { icon: PackageOpen, title: 'کاتالوگ ابزارها', description: 'منابع اصلی، مجوزها و محدودهٔ پشتیبانی پروژه‌ها' }, { icon: FileCode2, title: 'الگوهای پیکربندی', description: 'الگوهای پاک‌سازی‌شده، بدون کلید یا رمز خصوصی' }].map(item => <article className="card" key={item.title}><span className="square-icon"><item.icon size={23} /></span><h3>{item.title}</h3><p>{item.description}</p></article>)}</div>
    <Notice>این ZIP شامل راهنما، کاتالوگ و الگوهاست. فایل اجرایی برنامه و موتورهای بالادستی را باید جداگانه، پیش از قطعی، روی دستگاه آماده کرده باشید.</Notice>
    <div className="section-heading"><div><span className="eyebrow">نسخه‌ای برای روز مبادا</span><h2>داده‌های شخصی شما، با رمز خودتان</h2></div><LockKeyhole size={25} className="muted" /></div>
    <div className="backup-grid"><section className="card backup-card"><span className="backup-icon"><ShieldCheck size={26} /></span><div><h3>ساخت پشتیبان رمزگذاری‌شده</h3><p>نسخه‌ای از پروفایل‌ها، نودها و تنظیمات را با رمز دلخواه دریافت کنید. این فایل شامل اطلاعات محرمانه است و به‌صورت رمزگذاری‌شده تولید می‌شود.</p><Button onClick={() => setDialog('backup')}><Download size={16} />دریافت پشتیبان</Button></div></section><section className="card backup-card"><span className="backup-icon amber"><KeyRound size={26} /></span><div><h3>بازیابی فضای کار</h3><p>فایل پشتیبان و رمز آن را وارد کنید. پس از اعتبارسنجی موفق، اطلاعات فایل جایگزین داده‌های فعلی می‌شود.</p><Button onClick={() => setDialog('restore')}><Upload size={16} />انتخاب فایل و بازیابی</Button></div></section></div>
    <section className="card preparedness"><div><h2>سه قدم برای آمادگی بهتر</h2><p>آماده‌سازی محلی را پیش از نیاز انجام دهید.</p></div><ol><li><span>۱</span><div><strong>ابزارها را آماده کنید</strong><p>فایل‌های اصلی، مجوزها و SHA-256 را بررسی و موتورهای قابل مدیریت را معرفی کنید.</p></div><Button variant="ghost" className="small-button" onClick={() => navigate('tunnels')}>کاتالوگ<ArrowLeft size={14} /></Button></li><li><span>۲</span><div><strong>مسیرها را واقعاً بیازمایید</strong><p>پروفایل‌ها را ثبت و عبور HTTPS از مسیر پراکسی را آزمایش کنید.</p></div><Button variant="ghost" className="small-button" onClick={() => navigate('emergency')}>آزمون‌ها<ArrowLeft size={14} /></Button></li><li><span>۳</span><div><strong>نسخه‌ای جدا نگه دارید</strong><p>راهنماها، فایل‌های لازم و پشتیبان رمزگذاری‌شده را در محل مناسبی ذخیره کنید.</p></div><Button variant="ghost" className="small-button" onClick={() => setDialog('backup')}>پشتیبان<ArrowLeft size={14} /></Button></li></ol></section>
    {dialog === 'backup' && <BackupDialog onClose={() => setDialog(null)} />}{dialog === 'restore' && <RestoreDialog onClose={() => setDialog(null)} />}
  </div>
}
