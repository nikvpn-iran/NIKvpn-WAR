import { useState } from 'react'
import { Activity, AlertCircle, AlertTriangle, Info, Search, Trash2 } from 'lucide-react'
import { api } from '../api'
import { dateTime, number } from '../utils'
import { useWorkspace } from '../workspace'
import { Badge, Button, Confirm, EmptyState, PageHeader } from '../components/ui'

export function Events() {
  const { state, perform, pending } = useWorkspace()
  const [search, setSearch] = useState('')
  const [level, setLevel] = useState('all')
  const [clear, setClear] = useState(false)
  const [visible, setVisible] = useState(60)
  if (!state) return null
  const filtered = [...state.events].sort((a, b) => Date.parse(b.time) - Date.parse(a.time)).filter(event => (level === 'all' || event.level === level) && event.message.toLowerCase().includes(search.toLowerCase()))
  async function remove() {
    const result = await perform('clear-events', api.clearEvents, { success: 'رویدادها پاک شدند.' })
    if (result) setClear(false)
  }
  return <div className="page"><PageHeader eyebrow="ردپای فضای کار" title="رویدادها" description="عملیات و خطاهای ثبت‌شدهٔ برنامه، با زمان واقعی وقوع." actions={<Button variant="ghost" disabled={!state.events.length} onClick={() => setClear(true)}><Trash2 size={16} />پاک کردن رویدادها</Button>} />
    <div className="list-toolbar"><div className="segmented">{[{ id: 'all', label: 'همه' }, { id: 'info', label: 'اطلاعات' }, { id: 'warning', label: 'هشدار' }, { id: 'error', label: 'خطا' }].map(item => <button key={item.id} aria-pressed={level === item.id} className={level === item.id ? 'selected' : ''} onClick={() => { setLevel(item.id); setVisible(60) }}>{item.label}</button>)}</div><label className="search-field"><Search size={17} /><input aria-label="جست‌وجو در رویدادها" value={search} onChange={event => { setSearch(event.target.value); setVisible(60) }} placeholder="جست‌وجو در متن رویداد…" /></label></div>
    <section className="card events-card"><div className="event-table-header"><span>جزئیات رویداد</span><Badge>{number(filtered.length)} مورد</Badge></div>{!filtered.length ? <EmptyState icon={Activity} title={state.events.length ? 'رویدادی پیدا نشد' : 'هنوز رویدادی ثبت نشده'} description={state.events.length ? 'فیلتر یا عبارت جست‌وجو را تغییر دهید.' : 'با انجام عملیات در پنل، گزارش واقعی آن در این بخش ثبت می‌شود.'} /> : <div>{filtered.slice(0, visible).map(event => {
      const Icon = event.level === 'error' ? AlertCircle : ['warn', 'warning'].includes(event.level) ? AlertTriangle : Info
      const tone = event.level === 'error' ? 'danger' : ['warn', 'warning'].includes(event.level) ? 'amber' : 'cyan'
      return <article className="event-row" key={event.id}><span className={`event-row-icon tone-${tone}`}><Icon size={18} /></span><div className="event-row-content"><div><Badge tone={tone}>{({ info: 'اطلاعات', warning: 'هشدار', warn: 'هشدار', error: 'خطا', success: 'موفق' })[event.level] || event.level}</Badge>{event.profileId && <span className="event-profile">{state.profiles.find(profile => profile.id === event.profileId)?.name || 'پروفایل حذف‌شده'}</span>}</div><p dir="auto">{event.message}</p></div><time dateTime={event.time}>{dateTime(event.time)}</time></article>
    })}{filtered.length > visible && <Button className="load-more" onClick={() => setVisible(count => count + 60)}>نمایش رویدادهای بیشتر</Button>}</div>}</section>
    {clear && <Confirm title="رویدادها پاک شوند؟" description="گزارش رویدادهای ثبت‌شده حذف می‌شود. پروفایل‌ها و نتیجه‌های آزمون در این عملیات تغییری نمی‌کنند." confirm="پاک کردن رویدادها" busy={pending.has('clear-events')} onClose={() => setClear(false)} onConfirm={() => void remove()} />}
  </div>
}
