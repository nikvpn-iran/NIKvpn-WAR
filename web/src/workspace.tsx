import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { api, ApiError } from './api'
import type { WorkspaceState } from './types'

interface Toast { id: number; message: string; tone: 'good' | 'danger' | 'neutral' }
interface PerformOptions { refresh?: boolean; success?: string }
interface Workspace {
  state: WorkspaceState | null
  loading: boolean
  refreshing: boolean
  error: string
  unauthorized: boolean
  pending: ReadonlySet<string>
  toasts: Toast[]
  refresh: () => Promise<void>
  perform: <T>(key: string, work: () => Promise<T>, options?: PerformOptions) => Promise<T | undefined>
  notify: (message: string, tone?: Toast['tone']) => void
  dismissToast: (id: number) => void
}

const Context = createContext<Workspace | null>(null)

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<WorkspaceState | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState('')
  const [unauthorized, setUnauthorized] = useState(false)
  const [pending, setPending] = useState<Set<string>>(new Set())
  const [toasts, setToasts] = useState<Toast[]>([])
  const requestNumber = useRef(0)
  const pendingRef = useRef(new Set<string>())
  const toastNumber = useRef(0)
  const mounted = useRef(true)

  const dismissToast = useCallback((id: number) => setToasts(items => items.filter(item => item.id !== id)), [])
  const notify = useCallback((message: string, tone: Toast['tone'] = 'neutral') => {
    if (!mounted.current) return
    setToasts(items => [...items.slice(-3), { id: ++toastNumber.current, message, tone }])
  }, [])

  const refresh = useCallback(async () => {
    const generation = ++requestNumber.current
    setRefreshing(true)
    try {
      const next = await api.state()
      if (!mounted.current || generation !== requestNumber.current) return
      setState(next)
      setError('')
      setUnauthorized(false)
    } catch (failure) {
      if (!mounted.current || generation !== requestNumber.current) return
      setError(failure instanceof Error ? failure.message : 'خواندن وضعیت برنامه انجام نشد.')
      if (failure instanceof ApiError && failure.status === 401) {
        setUnauthorized(true)
        setState(null)
      }
    } finally {
      if (mounted.current && generation === requestNumber.current) {
        setLoading(false)
        setRefreshing(false)
      }
    }
  }, [])

  const perform = useCallback(async <T,>(key: string, work: () => Promise<T>, options: PerformOptions = {}): Promise<T | undefined> => {
    if (pendingRef.current.has(key)) return undefined
    pendingRef.current.add(key)
    setPending(new Set(pendingRef.current))
    try {
      const result = await work()
      if (options.refresh !== false) await refresh()
      if (options.success) notify(options.success, 'good')
      return result
    } catch (failure) {
      notify(failure instanceof Error ? failure.message : 'عملیات انجام نشد.', 'danger')
      if (failure instanceof ApiError && failure.status === 401) {
        setUnauthorized(true)
        setState(null)
      }
      return undefined
    } finally {
      pendingRef.current.delete(key)
      if (mounted.current) setPending(new Set(pendingRef.current))
    }
  }, [notify, refresh])

  useEffect(() => {
    mounted.current = true
    void refresh()
    const refreshVisible = () => {
      if (document.visibilityState === 'visible' && !pendingRef.current.size) void refresh()
    }
    const interval = window.setInterval(refreshVisible, 20_000)
    document.addEventListener('visibilitychange', refreshVisible)
    return () => {
      mounted.current = false
      requestNumber.current++
      window.clearInterval(interval)
      document.removeEventListener('visibilitychange', refreshVisible)
    }
  }, [refresh])

  const theme = state?.settings.theme || 'dark'
  useEffect(() => {
    if (!toasts.length) return
    const timer = window.setTimeout(() => setToasts(items => items.slice(1)), 8000)
    return () => window.clearTimeout(timer)
  }, [toasts])

  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)')
    const apply = () => {
      const resolved = theme === 'system' ? (media.matches ? 'dark' : 'light') : (theme === 'light' ? 'light' : 'dark')
      document.documentElement.dataset.theme = resolved
      document.documentElement.style.colorScheme = resolved
      document.querySelector('meta[name="theme-color"]')?.setAttribute('content', resolved === 'dark' ? '#0b111b' : '#f3f6f9')
    }
    apply()
    media.addEventListener('change', apply)
    return () => media.removeEventListener('change', apply)
  }, [theme])

  return <Context.Provider value={{ state, loading, refreshing, error, unauthorized, pending, toasts, refresh, perform, notify, dismissToast }}>{children}</Context.Provider>
}

export function useWorkspace(): Workspace {
  const context = useContext(Context)
  if (!context) throw new Error('Workspace provider is missing.')
  return context
}
