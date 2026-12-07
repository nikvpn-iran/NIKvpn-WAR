# Shared implementation contract

Module github.com/nikvpn-iran/nikvpn-war. Shared types internal/model/model.go are owned by the integrating agent. Go standard library only; Go 1.24. Runtime hosts Windows, Linux and macOS; macOS builds require native runtime validation separately. Never shell-execute configuration strings. Final frontend is embedded by cmd using a directory built by scripts.

## HTTP API (all JSON except downloads)

Errors: non-2xx `{ "error": "human readable error" }`. Success resources returned directly, arrays never null. API state endpoint returns `{profiles:[], nodes:[], settings:{}, events:[], results:[], runtimes:[], engines:[], system:{version,os,arch,uptimeSeconds,localOnly,proxyAddress}}`. Do not include secrets in events/results. GET state returns local profile secrets (authenticated same origin only), and uses Cache-Control no-store. Frontend never sends them to third parties.

- GET /api/health -> {ok:true,version:"0.1.1"}
- GET /api/state -> above state
- POST /api/profiles -> Profile (generate ID/date; validate)
- PUT /api/profiles/{id} -> Profile; stop a managed process before editing; old measurements are invalidated and a changed/disabled proxy endpoint is deselected
- DELETE /api/profiles/{id} -> {ok:true}
- POST /api/profiles/import body {text:string,name?:string} -> {profiles:Profile[],errors:string[]}; parse native xray JSON, vless/vmess/trojan/ss/socks5/http links and base64 subscription; preserve import, never execute commands.
- POST /api/profiles/{id}/start -> Runtime
- POST /api/profiles/{id}/stop -> Runtime
- POST /api/profiles/{id}/activate -> {ok:true}; choose an enabled profile with a supported real proxy interface; this does not start or verify it
- POST /api/profiles/{id}/probe -> ProbeResult (real HTTPS through proxy when proxyUrl/localPort supported; TCP alone is reachable, never healthy)
- POST /api/probes body {kind:"profile"|"tcp"|"dns"|"https",profileId?,host?,port?,resolver?,domain?,url?,proxyUrl?} -> ProbeResult
- POST /api/emergency -> {results:ProbeResult[],selectedProfileId:string}; bounded test configured enabled profiles; only auto-select actual healthy tunnel egress, never direct or raw TCP.
- POST /api/nodes -> Node; PUT /api/nodes/{id}; DELETE /api/nodes/{id}
- PUT /api/settings -> Settings
- GET /api/profiles/{id}/config?role=client|server -> {filename:string,content:string,notes:string[]}; generator, never remote execution
- POST /api/engines/verify body {engineId,path,sha256} -> {ok,sha256}; register existing local executable only with exact SHA256; binary path confined to approved engines directory OR explicit local path validated by server policy.
- POST /api/backup body {passphrase} -> encrypted downloadable bytes; authenticated AES-GCM password KDF, no plaintext ZIP secrets. POST /api/restore body {passphrase,data:base64} -> {ok:true}; strict bounded validation before replacing state.
- GET /api/offline -> ZIP containing app guide, engine catalog and redacted config templates (no private secrets or remote fetching); full app bundles built by release script.
- GET /api/events -> event array; DELETE /api/events -> {ok:true}
- POST /api/nodes/{id}/bundle body {profileIds:string[]} -> private offline deployment ZIP; empty selection uses server-role profiles, never executes on a remote node
- GET /api/cloud/providers -> [{id,name,description,notes}]
- POST /api/cloud/export body {provider,upstream,publicUrl,path,authKey} -> private provider deployment ZIP, fixed HTTPS upstream and provider limits
- POST /api/integrations/3x-ui/inspect body {baseUrl,username,password,twoFactorCode} -> sanitized live inbound summaries; temporary credentials, TLS required except literal loopback forwarding; 3X-UI retains service ownership

## Packages expected

Store agent owns internal/store and internal/server. `store.Open(dir string)(*Store,error)`, `Snapshot() model.State`, `Update(func(*model.State) error) error`, `Export(passphrase string)([]byte,error)`, `Restore(data []byte,passphrase string)error`. AES-GCM file encrypted with a generated local key (owner perms; honest local-key threat model). bounded events/results, atomic save, Windows replace handled.

Engine agent owns internal/engine and internal/probe. `engine.NewManager(dataDir string)*Manager`, `Catalog() []model.Engine`, `List() []model.Runtime`, `Start(profile model.Profile)(model.Runtime,error)`, `Stop(id string)(model.Runtime,error)`, `Close()`, `VerifyBinary(engineID,path,sha256 string)(string,error)`. `engine.Generate(profile model.Profile,role string)(filename,content string,notes []string,err error)`. `engine.Import(text,name string)([]model.Profile,[]string)`. `engine.Validate(profile model.Profile) error`. `probe.Run(ctx context.Context, Request) model.ProbeResult` with Request Kind,ProfileID,Host,Port,Resolver,Domain,URL,ProxyURL,Timeout (time.Duration). Support HTTP CONNECT and SOCKS5 remote DNS with credential handling; native dns UDP probe fresh query (not tunnel health); TLS verification mandatory. Count transfer bytes and identify direct vs tunnel results. timeout, size limits, context cancellation.

`server.New(store *store.Store, manager *engine.Manager, assets fs.FS, options Options) http.Handler`; Options Version, ListenAddr, AdminPassword, ProxyAddress, PublicOrigin strings. Runtime defaults to localhost; remote binding requires explicit authentication. PublicOrigin configures one exact HTTPS reverse-proxy origin and requires authentication even with a loopback backend. Host and Origin checks prevent DNS rebinding/CSRF; random HttpOnly SameSite Strict sessions; no broad CORS; mutations require application/json. Proxy-origin cookies use Secure. Public health is minimal. Forwarded headers do not expand trusted hosts or origins. Admin passwords come from env/file and are not persisted.

## Frontend agent

Own web/. React/TS/Vite; npm build writes web/dist. All API calls relative URLs, `credentials:same-origin`, JSON content type for mutation. Login POST /api/login {password}, GET /api/state returns 401 when remote not authenticated. No pretend/demo resources or fake charts. Empty onboarding is intentional. Runtime state does not mean internet health. Dark polished Farsi RTL with English IPs isolated, accessible modal/forms, mobile drawer, light mode, no CDN. Use lucide-react icons and local bundled Vazirmatn via @fontsource/vazirmatn. Tabs dashboard, profiles, emergency, nodes, dns, tunnels, spoofing, clouds, offline, events, settings. Implement actual CRUD forms, import, run/stop/probe/config actions, backup/restore. Engines support managed/generated/external/experimental honestly. Clear unauthenticated error state, no success optimistically when API failed. Root README/build scripts owned by main.
