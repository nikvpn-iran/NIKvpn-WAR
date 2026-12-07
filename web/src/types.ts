export interface Profile {
  id: string
  name: string
  engine: string
  role: string
  host: string
  port: number
  localPort: number
  domain: string
  resolvers: string[]
  publicKey: string
  secret?: string
  uri?: string
  config?: string
  binaryPath?: string
  proxyUrl?: string
  targetUrl?: string
  enabled: boolean
  createdAt: string
}

export interface Node {
  id: string
  name: string
  host: string
  port: number
  user: string
  role: string
  notes: string
}

export interface Settings {
  theme: string
  language: string
  probeUrl: string
  timeoutSeconds: number
  concurrency: number
  autoFailover: boolean
  activeProfileId: string
}

export interface Event {
  id: string
  time: string
  level: string
  message: string
  profileId?: string
}

export interface ProbeResult {
  id: string
  profileId: string
  kind: string
  status: string
  latencyMs: number
  bytes: number
  message: string
  testedAt: string
  vantage: string
}

export interface Engine {
  id: string
  name: string
  category: string
  description: string
  repository: string
  license: string
  support: string
  platforms: string[]
  capabilities: string[]
  requirements: string[]
  binary: string
  installed: boolean
  binaryPath?: string
}

export interface Runtime {
  profileId: string
  state: string
  pid?: number
  startedAt?: string
  message?: string
}

export interface System {
  version: string
  os: string
  arch: string
  uptimeSeconds: number
  localOnly: boolean
  proxyAddress: string
}

export interface WorkspaceState {
  profiles: Profile[]
  nodes: Node[]
  settings: Settings
  events: Event[]
  results: ProbeResult[]
  runtimes: Runtime[]
  engines: Engine[]
  system: System
}

export interface ProbeRequest {
  kind: 'profile' | 'tcp' | 'dns' | 'https'
  profileId?: string
  host?: string
  port?: number
  resolver?: string
  domain?: string
  url?: string
  proxyUrl?: string
}

export interface ConfigExport {
  filename: string
  content: string
  notes: string[]
}

export interface EmergencyResponse {
  results: ProbeResult[]
  selectedProfileId: string
}

export interface CloudProvider {
  id: string
  name: string
  description: string
  notes: string | string[]
}

export interface CloudRequest {
  provider: string
  upstream: string
  publicUrl: string
  path: string
  authKey: string
}

export interface PanelLogin {
  baseUrl: string
  username: string
  password: string
  twoFactorCode: string
}

export interface PanelReport {
  version?: string
  inbounds: { id: number; remark: string; protocol: string; listen: string; port: number; enabled: boolean; uploadBytes: number; downloadBytes: number; totalBytes: number; clientCount: number }[]
}

export type Page = 'dashboard' | 'profiles' | 'emergency' | 'nodes' | 'dns' | 'tunnels' | 'spoofing' | 'clouds' | 'offline' | 'events' | 'settings'
export type Tone = 'neutral' | 'cyan' | 'good' | 'amber' | 'danger'
