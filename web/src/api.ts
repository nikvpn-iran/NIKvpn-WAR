import type { CloudProvider, CloudRequest, ConfigExport, EmergencyResponse, Engine, Event, Node, PanelLogin, PanelReport, ProbeRequest, ProbeResult, Profile, Runtime, Settings, WorkspaceState } from './types.ts'

export class ApiError extends Error {
  readonly status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function responseError(response: Response): Promise<ApiError> {
  let message = response.status === 401
    ? 'برای دسترسی به پنل، رمز مدیریت را وارد کنید.'
    : `درخواست انجام نشد (${response.status}). دوباره تلاش کنید.`
  try {
    const body: unknown = await response.json()
    if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') {
      message = body.error.slice(0, 1600)
    }
  } catch { /* Proxies can return HTML. Do not display it as an API response. */ }
  return new ApiError(message, response.status)
}

async function request(path: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<Response> {
  if (!path.startsWith('/api/') || path.includes('\\')) throw new Error('نشانی API نامعتبر است.')
  let response: Response
  try {
    response = await fetch(path, {
      method,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers: { Accept: 'application/json', ...(method !== 'GET' ? { 'Content-Type': 'application/json' } : {}) },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      signal,
    })
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') throw error
    throw new ApiError('ارتباط با برنامهٔ محلی برقرار نشد. اجرای برنامه و نشانی پنل را بررسی کنید.', 0)
  }
  if (!response.ok) throw await responseError(response)
  return response
}

async function json<T>(path: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<T> {
  const response = await request(path, method, body, signal)
  try {
    return await response.json() as T
  } catch {
    throw new ApiError('پاسخ برنامه قابل خواندن نیست. نسخهٔ رابط و بک‌اند را بررسی کنید.', response.status)
  }
}

async function download(path: string, method = 'GET', body?: unknown): Promise<{ blob: Blob; filename: string | undefined }> {
  const response = await request(path, method, body)
  const blob = await response.blob()
  if (!blob.size) throw new ApiError('فایل دریافتی خالی است.', response.status)
  const disposition = response.headers.get('Content-Disposition') || ''
  const match = disposition.match(/filename="([^"\r\n]+)"/i)
  return { blob, filename: match?.[1] }
}

const resource = (kind: 'profiles' | 'nodes', id: string) => `/api/${kind}/${encodeURIComponent(id)}`

export const api = {
  state: (signal?: AbortSignal) => json<WorkspaceState>('/api/state', 'GET', undefined, signal),
  login: (password: string) => json<{ ok: boolean }>('/api/login', 'POST', { password }),
  saveProfile: (profile: Profile) => json<Profile>(profile.id ? resource('profiles', profile.id) : '/api/profiles', profile.id ? 'PUT' : 'POST', profile),
  deleteProfile: (id: string) => json<{ ok: boolean }>(resource('profiles', id), 'DELETE'),
  importProfiles: (text: string, name: string) => json<{ profiles: Profile[]; errors: string[] }>('/api/profiles/import', 'POST', { text, ...(name.trim() ? { name: name.trim() } : {}) }),
  startProfile: (id: string) => json<Runtime>(`${resource('profiles', id)}/start`, 'POST', {}),
  stopProfile: (id: string) => json<Runtime>(`${resource('profiles', id)}/stop`, 'POST', {}),
  activateProfile: (id: string) => json<{ ok: boolean }>(`${resource('profiles', id)}/activate`, 'POST', {}),
  probeProfile: (id: string) => json<ProbeResult>(`${resource('profiles', id)}/probe`, 'POST', {}),
  config: (id: string, role: string) => json<ConfigExport>(`${resource('profiles', id)}/config?role=${encodeURIComponent(role)}`),
  probe: (body: ProbeRequest) => json<ProbeResult>('/api/probes', 'POST', body),
  emergency: () => json<EmergencyResponse>('/api/emergency', 'POST', {}),
  saveNode: (node: Node) => json<Node>(node.id ? resource('nodes', node.id) : '/api/nodes', node.id ? 'PUT' : 'POST', node),
  deleteNode: (id: string) => json<{ ok: boolean }>(resource('nodes', id), 'DELETE'),
  nodeBundle: (id: string, profileIds: string[]) => download(`${resource('nodes', id)}/bundle`, 'POST', { profileIds }),
  cloudProviders: () => json<CloudProvider[]>('/api/cloud/providers'),
  cloudExport: (body: CloudRequest) => download('/api/cloud/export', 'POST', body),
  inspectPanel: (body: PanelLogin) => json<PanelReport>('/api/integrations/3x-ui/inspect', 'POST', body),
  settings: (settings: Settings) => json<Settings>('/api/settings', 'PUT', settings),
  verifyEngine: (engineId: Engine['id'], path: string, sha256: string) => json<{ ok: boolean; sha256: string }>('/api/engines/verify', 'POST', { engineId, path, sha256 }),
  backup: (passphrase: string) => download('/api/backup', 'POST', { passphrase }),
  restore: (passphrase: string, data: string) => json<{ ok: boolean }>('/api/restore', 'POST', { passphrase, data }),
  offline: () => download('/api/offline'),
  events: () => json<Event[]>('/api/events'),
  clearEvents: () => json<{ ok: boolean }>('/api/events', 'DELETE'),
}
