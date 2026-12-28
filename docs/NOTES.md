# Noosphere Implementation Notes

Running log of discoveries, command evidence, and discrepancies. Append-only per milestone.

## M0 — `Heretek-AI/.github` `go-react` profile

- PR: <https://github.com/Heretek-AI/.github/pull/92> (branch `feat/go-react-profile`, commit `12c6b43`, follow-up `a9ce7bf`).
- Added `templates/lefthook/go-react.yml`, `templates/claude/settings/go-react.json`, Go coverage (`go-coverage` job in `.github/workflows/coverage.yml`), Go dead-code/vuln (`go-hygiene` job in `.github/workflows/dead-code-and-deps.yml`), `golangci/golangci-lint-action@*` allowlist entry, segment entries for `noosphere`, `noosphere-site`, and fork `fleet-upstream` in `fleet-manifest.json`, and `go-react` in `scripts/sync-custom-properties.sh`.
- Discovered: SonarCloud `githubactions:S8545` ("Go dependencies should be locked to verified versions") flags `go install pkg@version`. Fixed with `go install -mod=readonly pkg@version` (verified locally: both installs exit 0). Source pattern confirmed from upstream PR FLYR-Open-Source/flyr-lib-go#368.
- Discovered: plain `actionlint .github/workflows/*.yml` exits 1 on two pre-existing self-repository `uses: $/.github/workflows/*.yml` lines (`ci.yml:13`, `ocr.yml:62`) that `zizmor` requires. The repo-standard invocation used in `lefthook.yml:139` is `actionlint -ignore 'reusable workflow call.*not following the format' .github/workflows/*.yml`, which exits 0.
- Verified: `jq '.profiles["go-react"]' fleet-manifest.json` valid; `bash scripts/test/claude-hooks.test.sh` -> `passed=40 failed=0`; `lefthook validate` -> `All good`; `zizmor --format=plain .` -> `No findings to report`.

## M1 — Repo provisioning, history purge, ground-truth spike

- Upstream `fleetdm/fleet` cloned `main` at `da8d8fd04432d21eb16f6eab60aba40b32848de0` (2026-12-28T16:54:19-03:00). Latest release tag `fleet-v5.0.1` (`defd63780853faebf39369e2238bdc41e62a0641`, published 2026-12-19) is on a diverged branch (`ahead_by: 1448`, `behind_by: 50`); baseline tag `fleet-v5.0.0` is `640c9bed79478a129ee232d927d1bc0bd6624abc`.
- `git filter-repo --invert-paths --path ee/ --path docs/ --force` removed 4,763 `ee/` files and 837 `docs/` files; commits 31,935 -> 27,714; tracked files 22,655 -> 17,055. Pushed `main` + tag `upstream-mit-base` at `58c93114352f004268ed39746b55188c29fa5226` to `Heretek-AI/noosphere` (standalone, `fork: false`). `git log --all --stat -- ee/ docs/` -> 0 bytes.
- Toolchain: `go 1.27.5` (`go.mod:3`, matches local `go version go1.27.5 linux/amd64`); Node engine `^24.10.0`, `packageManager` `yarn@1.22.22+sha1...`; single root `package.json`; manual `yarn` not installed on the host and `corepack` absent; local Node is v26.15.1 (engine wants 24.x). Frontend has NO `package.json` `build` script — production bundle is `NODE_ENV=production yarn run webpack --progress` via `Makefile:471-473` (`generate-js`). M2 must install Node 24 + Yarn 1.22.22 before running frontend install/build.
- Surprise / additional SaaS proxies beyond the plan's list (verify and replace in M6):
  - Usage analytics telemetry webhook `https://fleetdm.com/api/v1/webhooks/receive-usage-analytics` at `cmd/fleet/cron.go:2218` (`trySendStatistics` at `:2226`).
  - Android Management API proxy `https://fleetdm.com/api/android/` at `server/mdm/android/service/androidmgmt/proxy_client.go:25`.
  - Apple VPP metadata/auth proxy at `server/mdm/apple/apple_apps/api.go:317,356`.
  - APNs CSR signing API at `server/mdm/apple/cert.go:22,83,98` and `server/service/mdm.go:4412-4419`.
  - Microsoft Compliance Partner proxy `microsoft_compliance_partner.proxy_uri` default `https://fleetdm.com` (`server/config/config.go:2379`).
  - Google Conditional Access relay `google_conditional_access.proxy_uri` default `https://fleetdm.com` (`server/config/config.go:2381`).
  - Policy SQL human interpretation AI endpoint `https://fleetdm.com/api/v1/get-human-interpretation-from-osquery-sql` (`server/service/global_policies.go:504`).
  - Sandbox hostname coupling `https://sandbox.fleetdm.com/expires` and `.sandbox.fleetdm.com` login redirects (`frontend/services/entities/config.ts:86`, `frontend/router/components/*/Routes.tsx`).
- Discrepancy: plan says "31 pricing-table features" but Section 5 enumerates 37 (32 Wave A/C + 5 Wave B). `docs/FEATURE_DISCOVERY.md` tracks all 37 explicitly.
- Discrepancy to resolve in M4: M1 requires `docs/GROUND_TRUTH.md` / `docs/FEATURE_DISCOVERY.md` under `docs/`, while the M4 license-taint-gate spec says fail if any path matches `^docs/`. Our `docs/` is fresh MIT documentation, not upstream CC BY-SA docs. M4 gate must distinguish our MIT docs tree (e.g., allow `docs/**` paths that exist in our own history/allowlist while rejecting upstream `docs/` content like `docs/Contributing/**`, `docs/Using-Fleet/**`) and block `ee/` unconditionally. Record decision in M4.
- `ee/` taint: 120 hits / 62 files (113 imports, 6 `Fleet EE License` notices, 1 `ee/LICENSE` ref in `LICENSE:6`). `ee/` package targets with most import sites: `ee/pkg/hostidentity/types` (14), `ee/server/service/scep` (13), `ee/maintained-apps` (13), `ee/server/service` (8), `ee/server/service/hostidentity/httpsig` (7), `ee/server/service/digicert` (6), `ee/server/service/ejbca` (4), `ee/server/scim` (3), `ee/server/service/condaccess` (3), `ee/server/service/est` (3), `ee/server/service/googlecas` (3), `ee/server/service/hostidentity` (3).
- Premium gates: 2,329 hits / 420 files (`IsPremium` 285, `TierPremium` 603, `isPremiumTier` 1,441, `LicenseRequiredError` 0). Only 21 of 420 files also import `ee/`. `CISA KEVs` has 0 direct gate hits outside `ee/`.
- `fleetdm.com` inventory: 6,460 hits / 1,281 files; classified TSV at `docs/spikes/fleetdm-com-classified.tsv` (telemetry 1, proxy 140, update-endpoint 68, docs-link 531, test-fixture 135, branding-or-other 68, content 5,517).
- `golangci-lint` upstream: `v2.14.0` commit `114493f9b3e7257d29e4130f2b4a4aadefbb6845` installed with `go install` in `.github/workflows/golangci-lint.yml:74,132`; org allowlist now allows `golangci/golangci-lint-action@*`.
