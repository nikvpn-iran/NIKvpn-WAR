# Validation record — 2026-12-07

Environment: Windows amd64, Go 1.27.4, Node.js 24.18.0 and npm 12.0.2.

| Check | Observed result |
| --- | --- |
| Go vet | All packages passed |
| Go tests | Cloud exporters, deployment bundles, engine lifecycle, gateway, panel bridge, probes, API and encrypted persistence passed |
| Executable smoke test | Passed CRUD/import/native config generation, private server/cloud ZIPs, settings, CSRF rejection, encrypted backup/restore, wrong-password rejection and offline ZIP |
| Real Xray integration | Passed with official Xray 26.11.9: binary verification, generated VLESS peers, panel start/stop, TLS-verified HTTPS through the peers, and HTTPS through the common gateway (928 received bytes in the recorded run) |
| Real MasterDnsVPN integration | An initial run passed with official v2026.11.18.210322-7198b45 client/server: generated TOML, AES-256-GCM key, loopback UDP DNS carrier, managed client, TLS-verified HTTPS probe and gateway HTTPS (928 received bytes). The previous session's final report recorded an incomplete gateway response on a repeat run; stability remains unresolved. |
| Production interface build/browser | Production TypeScript/Vite build passed. In the documentation review, all 11 sections opened on desktop and a proxy profile was imported using the actual form in an isolated data directory. Initial UI assets/fonts were same-origin and the initial console had no errors. All-form and mobile verification remain incomplete. |
| Linux amd64/arm64 compilation | Both architectures compiled and portable ZIPs with production assets are present. Native Ubuntu amd64 build and executable smoke testing later passed in the hosted CI run below; ARM64 runtime and privileged Linux service installation remain untested. |

The Xray archive was downloaded from the original XTLS GitHub release. Its SHA256 matched the release asset digest `1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d` before extraction. The native fixture used an unencrypted VLESS carrier confined to loopback and a public HTTPS target with certificate verification enabled. This establishes actual software integration on the test machine; it does not establish censorship resistance on an Iranian ISP.

MasterDnsVPN archives also matched the original GitHub release asset digests before extraction: client `168b6a3f88d49b7bb4856069c95cf2c487637e4123526a616f28e7958ea315ad`, server `7d6c676915f3e5cf9d637efde67c97c330f04dabee0bfa70b47522ce03caa93e`. The fixture pointed the client directly at the loopback authoritative server. It tested the actual DNS carrier without proving public NS delegation, recursive resolver behavior or operator reachability.

The cloud tests check generated JavaScript syntax and mocked forwarding behavior. PHP syntax checking was skipped because PHP is unavailable. The deployment tests check archive safety, configuration/service contents and installer preflight; no privileged systemd installation was performed. The 3X-UI tests use authenticated HTTP fixtures and verify TLS/redirect/error boundaries; no real remote panel credentials were provided.

No live Iran/foreign server pair, delegated DNS domain, real cloud deployment or operator/SIM field test has been supplied. No upstream installers ran and no host firewall or system routes were changed. Engine executables are not bundled in application releases.

Reproduce local checks with `npm test`, `npm run build` and `npm run test:smoke`. The optional `npm run test:native` also needs a separately verified Xray binary, its expected SHA256, and network access to the configured HTTPS test destination. The active Windows/Linux GitHub workflow is `.github/workflows/ci.yml`; it runs the checks, builds the host package, smoke-tests the executable and uploads the executable, ZIP and checksum manifest. Each matrix job runs independently with a 20-minute limit. Hosted run results are available at https://github.com/nikvpn-iran/NIKvpn-WAR/actions/workflows/ci.yml; the earlier local results below do not substitute for a successful hosted run.

## Documentation review — 2026-12-07

The previous project conversation's user requirements, saved summary and latest completion report were read alongside the source and existing documentation. Current review observations are distinguished from the native-engine results recorded above:

- `npm test` passed Go vet, all Go package tests, seven frontend behavioral/security tests, and the production TypeScript/Vite build.
- `npm run test:smoke` passed against the existing Windows executable, including embedded production resources, empty initial state, import/CRUD, private server/cloud ZIPs, encrypted backup/restore, wrong-password rejection, validation and cross-origin mutation rejection.
- SHA256 values matched all six binary/archive entries in the existing `dist/SHA256SUMS`. The existing release binaries were not rebuilt during this documentation review.
- The browser review used a new temporary data directory and dynamically allocated panel/proxy ports. No upstream engine was started and no connectivity probe was run by the browser review. The profile used for the import form check pointed at an unused loopback endpoint and was not reported healthy.
- `docs/images/dashboard.png` captures the actual empty initial interface; its non-default proxy port comes from that isolated run.
- Documentation checks passed for the RTL wrapper, all 17 explicit section anchors, 77 Markdown links (local file targets and internal anchors checked), 16 LTR code blocks, and balanced HTML wrappers/code fences. External upstream URLs were preserved, not individually revalidated over the network.
- The packaging helper compiled and produced a ZIP in a separate temporary fixture directory containing the exact updated Persian README, screenshot, validation document and credits. Existing `dist` release binaries and ZIPs were not replaced; future builds include the new screenshot.
- Docker execution, deployment to real cloud accounts, privileged installation, live 3X-UI access and Iran/operator field results remain unverified. Native Xray and MasterDnsVPN integrations were not rerun in this review; the previously observed MasterDnsVPN repeat-run failure has not been resolved.

## Installer and release validation — 2026-12-07

- `npm test` passed Go vet, every Go package test, all 35 installer tests (no skips), seven frontend behavioral/security tests, and the TypeScript/Vite production build. The installer tests cover bad or ambiguous hashes, unsafe archive paths/types, existing data, quoting, unsupported systems and installation preflight.
- The Unix installer ran under Git Bash with real fixture ZIPs and stubbed downloads/OS identification. The Windows installer ran in Windows PowerShell 5.1, including in-memory script invocation, private staging ACLs, safe extraction and launch arguments checked with a harmless executable fixture. PowerShell 7 was not tested.
- `npm run release` rebuilt Windows amd64, Linux amd64/arm64 and macOS amd64/arm64 binaries and ZIPs. All ten entries in the release `SHA256SUMS` matched. The two standalone installer assets matched their source files.
- Each of the five actual generated ZIPs was installed into a fresh temporary fixture using its corresponding installer with only downloads stubbed (and Unix OS identification simulated). Extracted binaries, README, screenshot, documentation, bundled installer scripts and license notices matched the source/build outputs byte for byte. Existing data survived; temporary download directories were cleaned. No panel or bundled system installer was launched by this archive check.
- `npm run test:smoke` passed against the newly rebuilt Windows executable, covering embedded resources, empty onboarding, CRUD/import, settings, native config generation, private server/cloud exports, CSRF rejection, encrypted backup/restore and invalid requests.
- README checks found 31 unique explicit anchors, 111 Markdown links with valid local/anchor targets, 26 LTR code blocks, and balanced HTML wrappers/code fences. The outer document remains Persian RTL. External upstream URLs were retained rather than individually revalidated.
- The distribution documentation allowlist excludes the private continuation checkpoint. Release ZIPs include no user data or external engine binaries.
- Cross-compilation and fixture installation do not establish native Linux/macOS operation. Native macOS execution, privileged systemd installation, Docker runtime, real hosting/cloud deployment and Iran/operator field validation remain untested. Native engine integrations were not rerun for this release preparation; the recorded MasterDnsVPN stability limitation remains open.

## PowerShell quick-install correction — 0.1.1

The first live Windows download exposed a gap in the in-memory fixture: `Invoke-RestMethod` in PowerShell 5.1 retained U+FEFF from the script's UTF-8 BOM, while `.NET ReadAllText` used by the fixture removed it. Passing the retained character directly to `ScriptBlock.Create` caused a parser error before installation. The README command now applies `.TrimStart([char]0xFEFF)` to the downloaded string; the script retains its BOM for correct Persian text when executed as a file in Windows PowerShell 5.1.

A regression test reads the actual README command, supplies a BOM-bearing response and invokes the installer's help path safely. `npm test` passed again with all 36 installer tests, seven frontend tests, Go vet/tests and the production interface build. The corrected public command was also exercised with real HTTPS downloads of the published 0.1.0 release, a temporary installation/data directory and no application launch: the executable matched the release, existing data survived and staging files were cleaned. Version 0.1.1 includes the corrected README and regression test; the application version is updated so the rebuilt packages identify themselves accurately.

## GitHub Actions activation — 2026-12-07

Workflow write access was granted after the initial release, and `.github/workflows/ci.yml` was enabled on `main`. The first hosted run, https://github.com/nikvpn-iran/NIKvpn-WAR/actions/runs/47839801696, passed all checks, the native build, executable smoke test and artifact upload on Ubuntu. The Windows job exposed a test-fixture setup assumption: its temporary parent directory did not exist on a fresh runner. The fixture now creates that parent before allocating its isolated directory. A subsequent run passed every Unix installer test on Windows and exposed an inherited PowerShell 7 module path preventing the Windows PowerShell 5.1 test child from loading its Security module. Test subprocesses now let Windows PowerShell initialize its own compatible module paths. These changes affect test setup only; published application binaries and release assets are unchanged. Current hosted results are linked from the workflow page above.

Hosted run https://github.com/nikvpn-iran/NIKvpn-WAR/actions/runs/47841838938 completed successfully for commit `0e58d0faebe169acdebe5fc9997310f60ae93495`. Both `ubuntu-latest` and `windows-latest` passed dependency installation, Go vet/tests, platform-appropriate installer tests, frontend tests/build, native application packaging, executable smoke testing and artifact upload. The two environment-specific fixture regressions were also reproduced locally using an initially absent temporary parent and an incompatible inherited Security-module path; all affected tests passed after the fixes. This validates native Linux amd64 execution in hosted CI, not a privileged systemd installation, Docker deployment or real operator network.
