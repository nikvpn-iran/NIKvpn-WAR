# nikvpn-war contributor instructions

Build a real, offline-first personal connectivity toolbox. Never report a tunnel healthy based only on ping, a process starting, or a TCP handshake. Never fabricate telemetry or field results. Keep original upstream names, links, licenses and capability limits.

The user explicitly authorized parallel agents. Assigned file scopes must not overlap. Complete a bounded assignment and report back; do not spawn more agents or repeatedly check other agents. Use the patch tool for source edits. Do not execute upstream installers, change the host firewall, or publish credentials.

Stack: Go 1.24+ standard library backend, embedded prebuilt React/TypeScript UI, encrypted atomic file persistence, subprocess adapters. No runtime npm, CDN, remote login, or database service. Default listener is 127.0.0.1:8787. Main agent owns integration, cmd/, internal/model/, docs/, scripts/, packaging, and the API contract.

Read docs/API.md and internal/model/model.go before implementing. The API uses lower camelCase JSON. Production UI and API are same-origin. Write useful failure/security tests; avoid tests that merely mirror definitions. Source directories web/ (frontend), internal/server/ (HTTP), internal/store/ (persistence), internal/engine/ (adapters), internal/probe/ (network tests).
