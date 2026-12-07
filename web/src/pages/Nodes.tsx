import { useState } from 'react'
import { Download, Globe2, Link, Pencil, Plus, Search, Server, Trash2, UserRound } from 'lucide-react'
import { api } from '../api'
import type { Node } from '../types'
import { endpoint, number } from '../utils'
import { useWorkspace } from '../workspace'
import { Badge, Button, Confirm, EmptyState, IconButton, Notice, PageHeader } from '../components/ui'
import { NodeDialog } from '../components/dialogs'
import { NodeBundleDialog } from '../components/exports'
import { PanelInspector } from '../components/panel'

export function Nodes() {
  const { state, perform, pending } = useWorkspace()
  const [search, setSearch] = useState('')
  const [editing, setEditing] = useState<Node | 'new' | null>(null)
  const [deleting, setDeleting] = useState<Node | null>(null)
  const [bundling, setBundling] = useState<Node | null>(null)
  const [inspecting, setInspecting] = useState(false)
  if (!state) return null
  const filtered = state.nodes.filter(node => `${node.name} ${node.host} ${node.user} ${node.notes}`.toLowerCase().includes(search.toLowerCase()))
  async function remove() {
    if (!deleting) return
    const result = await perform(`delete-node-${deleting.id}`, () => api.deleteNode(deleting.id), { success: 'نود حذف شد.' })
    if (result) setDeleting(null)
  }
  return <div className="page"><PageHeader eyebrow="زیرساخت شخصی" title="نودها و سرورها" description="فهرست سرورهای خودتان و دسترسی خواندنی به 3X-UI موجود." actions={<><Button onClick={() => setInspecting(true)}><Link size={17} />اتصال به 3X-UI</Button><Button variant="primary" onClick={() => setEditing('new')}><Plus size={18} />ثبت نود</Button></>} />
    <div className="list-toolbar"><span className="list-count">{number(state.nodes.length)} نود ثبت‌شده</span><label className="search-field"><Search size={17} /><input aria-label="جست‌وجوی نود" value={search} onChange={event => setSearch(event.target.value)} placeholder="نام، میزبان یا یادداشت…" /></label></div>
    {!filtered.length ? <section className="card"><EmptyState icon={Server} title={state.nodes.length ? 'نودی پیدا نشد' : 'زیرساخت شما از اینجا شروع می‌شود'} description={state.nodes.length ? 'عبارت جست‌وجو را تغییر دهید.' : 'نشانی و یادداشت سرورها و دستگاه‌هایتان را در یک فضای محلی جمع کنید.'}>{!state.nodes.length && <Button variant="primary" onClick={() => setEditing('new')}><Plus size={17} />ثبت اولین نود</Button>}</EmptyState></section> : <div className="node-grid">{filtered.map(node => <article className="card node-card" key={node.id}><div className="node-top"><span className="square-icon"><Server size={23} /></span><Badge>{({ server: 'سرور', client: 'کلاینت', relay: 'واسط' })[node.role] || node.role}</Badge><div className="card-menu"><IconButton label={`ویرایش ${node.name}`} onClick={() => setEditing(node)}><Pencil size={16} /></IconButton><IconButton label={`حذف ${node.name}`} className="danger-hover" onClick={() => setDeleting(node)}><Trash2 size={16} /></IconButton></div></div><h2>{node.name}</h2><div className="node-detail"><Globe2 size={15} /><code dir="ltr">{endpoint(node)}</code></div>{node.user && <div className="node-detail"><UserRound size={15} /><code dir="ltr">{node.user}</code></div>}<p className={`node-notes ${!node.notes ? 'muted' : ''}`} dir="auto">{node.notes || 'یادداشتی برای این نود ثبت نشده است.'}</p><Button className="node-bundle-button" onClick={() => setBundling(node)}><Download size={16} />بستهٔ خصوصی سرور</Button></article>)}</div>}
    <Notice>این فهرست، اطلاعات مدیریتی نودهاست. ثبت یک نود، وضعیت دسترسی یا سلامت شبکهٔ آن را تأیید نمی‌کند.</Notice>
    {editing && <NodeDialog node={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} />}
    {bundling && <NodeBundleDialog node={bundling} onClose={() => setBundling(null)} />}
    {inspecting && <PanelInspector onClose={() => setInspecting(false)} />}
    {deleting && <Confirm title={`حذف ${deleting.name}؟`} description="این نود از فهرست شخصی حذف می‌شود." busy={pending.has(`delete-node-${deleting.id}`)} onClose={() => setDeleting(null)} onConfirm={() => void remove()} />}
  </div>
}
