# Read-only 3X-UI bridge

`Inspect(ctx context.Context, req Request) (Report, error)` authenticates to an
existing [3X-UI](https://github.com/MHSanaei/3x-ui) manager. 3X-UI retains control
of Xray. The bridge does not add, update, delete or start anything, and does not
test tunnel connectivity. A successful report means authenticated inventory was
retrieved, not that a tunnel is healthy.

`Request` has lower camelCase JSON fields `baseUrl`, `username`, `password`, and
optional `twoFactorCode`. Supply the exact manager origin and its `webBasePath`,
for example `https://panel.example/private-prefix/`. The trailing slash is
optional. No credentials are persisted or logged by this package.

`Report` contains `inbounds: []` and optional `version`. `version` is only the
upstream `panelVersion`, when present; older versions omit it. Each inbound has
`id`, `remark`, `protocol`, `listen`, `port`, `enabled`, `uploadBytes`,
`downloadBytes`, `totalBytes`, and `clientCount`. `totalBytes` is the configured
traffic limit (zero means unlimited), not observed traffic summed together.
`clientCount` counts configured `settings.clients`, `accounts`, or `peers`, in
that priority order; it is not a count of online users. UUIDs, client records,
passwords, keys, raw settings, client traffic records and remote error text are
never included in the report or errors.

Routes are relative to the configured base path:

1. `GET csrf-token`, if supported, and `X-CSRF-Token` for current upstream login.
   Only 404/405 means unsupported; a supported token is refreshed after login.
2. `POST login` with URL-encoded `username`, `password`, `twoFactorCode`.
3. `GET panel/api/inbounds/list`; decode `{success,msg,obj:[...]}` and the actual
   `enable`, `up`, `down`, `total`, and JSON-string `settings` fields.
4. `POST server/status` for older releases; on 404/405, fall back to
   `GET panel/api/server/status` for newer releases. No status endpoint means
   version is omitted. A malformed or unauthorized supported endpoint fails.

Verified against upstream sources, without running upstream code:

- [v2.5.3 status controller](https://github.com/MHSanaei/3x-ui/blob/v2.5.3/web/controller/server.go)
- [v2.8.1 API routes](https://github.com/MHSanaei/3x-ui/blob/v2.8.1/web/controller/api.go)
- [v2.8.1 inbound model](https://github.com/MHSanaei/3x-ui/blob/v2.8.1/database/model/model.go)
- [Current login and CSRF routes](https://github.com/MHSanaei/3x-ui/blob/main/internal/web/controller/index.go)
- [Current status panelVersion](https://github.com/MHSanaei/3x-ui/blob/main/internal/web/service/server.go)

3X-UI is GPL-3.0 licensed; this independent standard-library HTTP client does not
embed or execute upstream source or binaries.

Remote connections require HTTPS, TLS 1.2+, and system-trusted certificates.
Plain HTTP is allowed only for literal loopback addresses, including IPv6, for
an already-established SSH forward. `localhost` and private network HTTP are
rejected. URL user information, queries, fragments and path traversal are
rejected. Every redirect is rejected, including within one origin, so only
fixed routes are requested. The transport ignores environment proxies and uses
a fresh cookie jar for every inspection.

Limits: 20 seconds overall; 8 seconds per request; 4-second dial/TLS handshake;
5-second response headers; 32 KiB response headers; 4 MiB inbound response;
64 KiB login/CSRF response; 256 KiB status response; 10,000 inbounds; 50,000
configured clients per inbound; 4,096-byte base URL; 512-byte username;
2,048-byte password; 64-byte two-factor code. Caller cancellation can shorten
the overall timeout. All errors are local sanitized messages; raw upstream and
network error strings are never reflected.
