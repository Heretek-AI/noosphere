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
- `ee/` taint: 120 hits / 62 files (113 imports, 6 `Fleet EE-License` notices, 1 `ee/[LICENSE]` ref in `LICENSE:6`). `ee/` package targets with most import sites: `ee/pkg/hostidentity/types` (14), `ee/server/service/scep` (13), `ee/maintained-apps` (13), `ee/server/service` (8), `ee/server/service/hostidentity/httpsig` (7), `ee/server/service/digicert` (6), `ee/server/service/ejbca` (4), `ee/server/scim` (3), `ee/server/service/condaccess` (3), `ee/server/service/est` (3), `ee/server/service/googlecas` (3), `ee/server/service/hostidentity` (3).
- Premium gates: 2,329 hits / 420 files (`IsPremium` 285, `TierPremium` 603, `isPremiumTier` 1,441, `LicenseRequiredError` 0). Only 21 of 420 files also import `ee/`. `CISA KEVs` has 0 direct gate hits outside `ee/`.
- `fleetdm.com` inventory: 6,460 hits / 1,281 files; classified TSV at `docs/spikes/fleetdm-com-classified.tsv` (telemetry 1, proxy 140, update-endpoint 68, docs-link 531, test-fixture 135, branding-or-other 68, content 5,517).
- `golangci-lint` upstream: `v2.14.0` commit `114493f9b3e7257d29e4130f2b4a4aadefbb6845` installed with `go install` in `.github/workflows/golangci-lint.yml:74,132`; org allowlist now allows `golangci/golangci-lint-action@*`.
- M1 acceptance caveat: `git log --all --stat -- ee/ docs/` was 0 bytes at base commit `58c9311` before the required M1 docs commit. After committing `docs/GROUND_TRUTH.md` + `docs/FEATURE_DISCOVERY.md` + `docs/NOTES.md` (commit `b560c0c`), `git log --all --stat -- ee/` is still 0 bytes, `git cat-file -e 58c9311:docs` and `58c9311:ee` both fail (neither path exists in the base tree), and upstream `docs/` paths (`docs/Contributing/`, `docs/Using-Fleet/`, etc.) have 0 objects in the entire repository history. The M1 acceptance command as written cannot be literally empty once the required in-repo `docs/` files are committed; verified with `git log --all --stat -- ee/` (0 bytes) plus absence of `ee/` and upstream docs in base tree and object history.
- Push of the filtered history emitted `remote: warning: GH001: Large files detected.` (no rejection; largest blob <100 MB). No Git LFS was configured upstream; history push succeeded.

## M2 — Sever `ee/` imports and restore clean MIT build

- Branch: `m2/sever-ee-imports` (PR opened against `main`).
- Replaced all 113 remaining `…/v4/ee/...` imports and removed all 6 license notices + root `ee/[LICENSE]` reference. `rg -n '…/v4/ee|Fleet EE-License|ee/[LICENSE]' .` exits 1 with zero matches (including docs; marker-redacted evidence uses `…/v4/ee`, `Fleet EE-License`, `ee/[LICENSE]`).
- New MIT-clean packages (replacing deleted proprietary packages; full behavior rebuilt in M5–M8):
  - `server/hostidentity/types` (HostIdentityCertificate model), `server/hostidentity` (SCEP registration stub), `server/hostidentity/httpsig` (signature context + middleware plumbing), `server/hostidentity/depot`
  - `server/licensing` (no-key FOSS license loader; currently returns a non-expiring `fleet.TierFree` entitlement, key ignored; M5 unlocks gates)
  - `server/certs/scep` (SCEPConfigService + SCEPProxyService + NDES error helpers), `server/certs/digicert`, `server/certs/ejbca`, `server/certs/est`, `server/certs/googlecas`, `server/certs/condaccess` (+ `depot`), `server/certs/sceptest`, `server/certs/ejbcatest`, `server/certs/certissue` (test-helper stubs compile-compatible; behavior restored in M7)
  - `server/scim` (registration + validation-route stub), `server/googleworkspace` (directory factory stub), `server/calendar` + `server/calendar/loadtest` (UserCalendar stub + mock helpers)
  - `server/service/extensions` (replaces `ee/server/service`; `NewService` returns base service, cron/catalog helpers return nil)
  - `server/mdm/android/enterprise` (wraps core Android service unchanged)
  - `pkg/appcatalog` + `pkg/appcatalog/ingesters/{homebrew,winget}` (manifest types + `OutputPath = pkg/appcatalog/outputs`; ingesters are stubs until M6)
  - `orbit/pkg/securehw` (TPM abstraction stub returning `ErrSecureHWUnavailable`), `orbit/pkg/hostidentity` (Setup stub), `orbit/pkg/httpsigproxy` (proxy stub), `orbit/pkg/scep` (`PublicKeysEqual` implemented)
  - `cmd/fleetctl/fleetctl/enterprise` (replaces `ee/fleetctl`: `UpdatesCommand` hidden stub, `LocalWixDirFlag`)
- `LICENSE` rewritten to MIT-only with `Copyright (c) 2020-present Fleet Device Management Inc`, `Copyright (c) 2017 Kolide`, and `Copyright (c) 2026 Heretek-AI`; removed docs/EE exceptions.
- `.golangci.yml` securehw linter exclusions repointed to `orbit/pkg/securehw`.
- `tools/tuf/test/main.sh` ldflags referencing the deleted `ee/fleetctl` symbols removed.
- `go mod tidy` exits 0 and drops unused direct dependencies that only the deleted proprietary packages used (e.g., `github.com/elimity-com/scim`, `github.com/foxboron/go-tpm-keyfiles`, `github.com/google/go-tpm`, `github.com/scim2/filter-parser/v2`, `github.com/di-wu/*`); several cloud SDKs become indirect.
- Frontend build verified on the pinned engines (host tools installed under scratch, not committed): Node `v24.24.0` + Yarn `1.22.22` (installed via npm into scratch), `yarn install --frozen-lockfile` exit 0 (34.70s), `yarn generate:osquery-sql-parser` exit 0, `NODE_ENV=production yarn run webpack` exit 0 (`webpack 5.105.0 compiled successfully in 26106 ms`). Command matches `Makefile:471-473` (`generate-js`).
- Verification:
  - `go build ./cmd/fleet ./cmd/fleetctl` exit 0; `go build ./...` exit 0.
  - `go test ./server/fleet/...` exit 0 (`ok github.com/fleetdm/fleet/v4/server/fleet`, `2801 passed in 2 packages`).
  - `rg -n '…/v4/ee|Fleet EE-License|ee/[LICENSE]' .` exit 1 (zero matches).
- Known follow-ups (future milestones): stubs for SCEP/digicert/ejbca/SCIM/calendar/Android/agent secure hardware/ingesters return not-implemented or placeholder values; server/service integration tests that assert those behaviors are not expected to pass until M6–M8. Test-helper packages were verified only for import-level compile; full `go test ./...` pending clean-room implementations.

## M3 — Trademark rebrand (`Noosphere`, `nooctl`, `noosphered`)

- Branch: `m3/rebrand`.
- Go module renamed from `github.com/fleetdm/fleet/v4` to `github.com/Heretek-AI/noosphere` across 2,085 tracked files (Go imports, `go.mod`, tool modules, Makefile/ldflags, scripts, workflows); content directories (`docs/`, `articles/`, `handbook/`, `website/`, `CHANGELOG.md`, `proposals/`, `changes/`, `openspec/`) intentionally keep historical upstream text except the M1/M2 spike evidence.
- Binaries moved:
  - `cmd/fleet` -> `cmd/noosphere`
  - `cmd/fleetctl` -> `cmd/nooctl`
  - `orbit/cmd/orbit` -> `cmd/noosphered`
  - All import/text references in the module updated (`github.com/Heretek-AI/noosphere/cmd/nooctl/...`, `./cmd/noosphere`, `./cmd/nooctl`, `cmd/noosphered`).
- Version commands:
  - `server/version.appName` defaults to `noosphere`.
  - `cmd/noosphere` root command is `noosphere` and sets `rootCmd.Version` with template `{{.Name}} version {{.Version}}`.
  - `cmd/nooctl` app name is `nooctl`; `--version` prints the shared noosphere version metadata through `version.PrintFull()`.
  - `cmd/noosphered` app name is `noosphered`; `orbit/pkg/build` defaults to `dev`/`unknown` when no ldflags are set; `--version` prints `noosphere version <ver>`.
  - Verified (built with plain `go build`):
    - `noosphere --version` -> `noosphere version unknown` (exit 0)
    - `nooctl --version` -> `noosphere - version unknown` + branch/revision/build/go metadata (exit 0)
    - `noosphered --version` -> `noosphere version dev` (exit 0)
  - Fixed `pkg/removednames` command names/contexts from `fleetctl ...` to `nooctl ...` (the removed-command table validates its entries against `app.Name`, which panicked before this rename).
- Environment variables:
  - `server/config` now uses `NOOSPHERE_` as the canonical prefix, binds `NOOSPHERE_<KEY>` before legacy `FLEET_<KEY>`, and prints a one-time warning when a legacy variable is used (`WARNING: environment variable FLEET_X is deprecated; use NOOSPHERE_X instead`). Added `server/config/env_compat_test.go` (4 assertions pass).
  - Added `pkg/envcompat` (`Getenv`/`LookupEnv` with NOOSPHERE_->FLEET_ fallback + warning) and switched direct `FLEET_*` lookups in server/CLI/tooling to it; `cmd/nooctl/fleetctl` flag env vars prefer `NOOSPHERE_*` with `FLEET_*` legacy fallback; preview sets `NOOSPHERE_SERVER_PRIVATE_KEY`, `NOOSPHERE_MDM_WINDOWS_WSTEP_IDENTITY_{CERT,KEY}`.
  - `FLEET_MYSQL_IMAGE` etc. in `docker-compose.yml` are dev/test interpolation variables (not server config env) and remain for now; server config envs all resolve NOOSPHERE_* first.
- Branding:
  - Replaced all case-insensitive `FleetDM`, `Fleet Device Management`, `fleetdm.com`, `fleetdm/fleet` hits across `frontend/` and `cmd/` (245 tracked files): docs/site links now point at `heretek-ai.github.io/noosphere-site`, GitHub links at `Heretek-AI/noosphere`, org references at Noosphere.
  - Renamed `profilegenerator.FleetdmComModels` -> `profilegenerator.NoosphereModels`.
  - Updated `frontend/templates/react.ejs` / `react.tmpl` title to `Noosphere`, OTA enrollment + Windows TOS templates copy to Noosphere/Heretek-AI.
  - Acceptance grep note: the plan says `frontend/src/`, but this codebase has no `frontend/src/` directory (UI is under `frontend/`). Verified `rg -i 'FleetDM|Fleet Device Management|Upgrade to Fleet Premium' frontend cmd` -> exit 1 (zero matches).
- Packaging/Makefile: `DOCKER_IMAGE_NAME = ghcr.io/heretek-ai/noosphere`; Makefile targets renamed to `noosphere` / `nooctl` (`noosphere-static`, `noosphere-dev`, `nooctl-dev`). `make noosphere` requires generated bindata (`make generate-go`) as in upstream; direct `go build ./cmd/noosphere ./cmd/nooctl ./cmd/noosphered` succeeds.
- Verification:
  - `go build ./...` exit 0.
  - `go test ./server/fleet/...` exit 0; `go test ./server/config` exit 0.

## M4 — Automated upstream MIT-only sync & `ee/`-zero taint gate

- Branch: `m4/upstream-sync`.
- Added `scripts/upstream-sync/sync-upstream-mit.sh`: clones `fleetdm/fleet` (`main` by default) into a temp dir, runs `git filter-repo --invert-paths --path ee/ --path docs/ --force`, verifies zero `ee/`/`docs/` paths in filtered history and in the diff against `upstream-mit-base` (falling back to the full filtered history if the base commit is absent), and in non-dry-run mode updates `upstream-mit`, merges into `upstream-sync/<date>`, runs the license-taint gate, pushes, and opens/updates a PR labeled `upstream`.
- Added `.github/workflows/upstream-sync.yml`: weekly Monday schedule + `workflow_dispatch` (optional `dry_run` input), installs pinned `git-filter-repo==2.47.0`, runs the sync script with `GH_TOKEN`.
- Added `scripts/ci/license-taint-gate.sh` and `.github/workflows/license-taint-gate.yml` (on every `pull_request` + `workflow_dispatch`):
  - blocks any tracked/untracked path under `ee/`;
  - blocks any `docs/` path outside Noosphere's own MIT docs allowlist (`docs/GROUND_TRUTH.md`, `docs/FEATURE_DISCOVERY.md`, `docs/NOTES.md`, `docs/spikes/*`) so upstream CC BY-SA docs are rejected while our required M1 docs are allowed (resolves the M1 docs/ vs M4 `^docs/` contradiction recorded above);
  - blocks tracked/untracked files containing the upstream proprietary module import path, proprietary license name, or license-file reference (patterns built dynamically so the gate/test files never self-match); zero matches in the current tree already verified in M2/M3;
  - requires root `LICENSE` to keep both upstream MIT copyright notices (`Fleet Device Management Inc`, `Kolide`), `Heretek-AI`, and the MIT permission grant.
- Added `scripts/ci/test-license-taint-gate.sh` regression test (clean repo passes; `ee/test.go`, non-allowlisted docs path, proprietary import text, proprietary license text, and missing Kolide notice each fail).
- Verification:
  - `shellcheck scripts/ci/license-taint-gate.sh scripts/ci/test-license-taint-gate.sh scripts/upstream-sync/sync-upstream-mit.sh` -> exit 0.
  - `bash scripts/ci/test-license-taint-gate.sh` -> `all checks passed` (exit 0).
  - `bash scripts/ci/license-taint-gate.sh` -> `license-taint-gate: OK ...` (exit 0).
  - `actionlint ... .github/workflows/license-taint-gate.yml .github/workflows/upstream-sync.yml` -> exit 0.
  - Sabotage test in sibling worktree `../noosphere-wt/m4-sabotage` with dummy `ee/test.go`: gate exited 1 (`forbidden path in proprietary tree: ee/test.go`).
  - `bash scripts/upstream-sync/sync-upstream-mit.sh --dry-run` -> exit 0. Upstream HEAD at run `774cb009243e5ca909ca374016be073de089d3b0` (a commit touching only `ee/maintained-apps`); after `git filter-repo --invert-paths --path ee/ --path docs/` the filtered HEAD equals `58c93114352f004268ed39746b55188c29fa5226` (`upstream-mit-base`) with `0 changed path(s), zero ee/ or docs/ paths` (`DRY RUN OK`).

## M5 — Wave A license-gate removal

- Branch: `m5/wave-a`.
- Entitlement: `server/licensing.LoadLicense` returns a non-expiring `fleet.TierPremium` (`Organization: "Noosphere"`, `AllowDisableTelemetry: true`); `LicenseInfo.IsExpired()` treats zero expiration as non-expiring and `IsAllowDisableTelemetry()` always returns true. Removed `LicenseChecker.IsPremium`, `license.IsPremium`, `fleet.LicenseInfo.IsPremium`, and all `isPremiumTier` frontend state/helpers.
- Removed remaining tier booleans from `server/fleet` profile/agent/script/role validators, `server/service` Apple MDM check-in/declaration/software paths, `cmd/noosphere` chart/audit cron, and `cmd/nooctl` GitOps generation/apply. Replaced license branches with the always-on path and rewrote free-tier denial tests to unlocked behavior.
- Restored MIT-clean service behavior behind former gates and severed seams: team CRUD/membership/enroll secrets/`ApplyTeamSpecs`, Microsoft Graph credential list/apply, SSO JIT provisioning, setup experience, software label validation and installer/token flows, Apple MDM EULA/setup/enrollment/escrow helpers, software title icon deletion, FileVault/profile reconcilers, and enterprise default overrides in `server/service/extensions`. Added `server/service/software_labels.go`.
- Cleaned GitOps CLI scaffolding left by gate removal (no `if true` / `if false` branches), rebranded the expired-license banner link to the Noosphere site, restored `docs/solutions/macos/scripts/delete-duplicate-scep-certificates.sh` to the taint-gate allowlist, and added SCIM validation route declarations so the always-present SCIM catalog entries pass endpoint validation while the clean-room server waits for M8.
- Verification:
  - `rg -n 'LicenseRequiredError|isPremiumTier|IsPremium\(' server/ frontend/ cmd/ pkg/` -> exit 1 (0 hits; `frontend/src/` does not exist, verified `frontend/`).
  - `go test ./server/service/...` -> exit 0.
  - `go test ./server/fleet/... ./server/mdm/apple/mobileconfig/... ./cmd/noosphere` -> exit 0.
  - `go test ./cmd/nooctl/fleetctl` -> exit 0.
  - Frontend Jest `yarn test --ci` (Node 24 + Yarn 1.22.22 from scratch tools) -> Test Suites: 594 passed, 594 total; Tests: 2 todo, 6813 passed, 6815 total.
  - `go build ./...` -> exit 0.
  - `bash scripts/ci/license-taint-gate.sh` -> `license-taint-gate: OK ...`; `bash scripts/ci/test-license-taint-gate.sh` -> `all checks passed`.
- Remaining `ErrMissingLicense` returns are clean-room stubs for M6-M8 features (VPP batch association, SCIM, certificate authorities, calendar, Android zero-touch, AI Profile Builder, etc.), not tier gates.


## M6 — Wave B: self-hosted app catalog, direct VPP/Android, BYOK AI, update registry

- Branch: `m6/wave-b` (from `main` at `14c8ffa2fa`).
- AI BYOK: added `openai-compatible` provider/client (`pkg/profilegenerator/llm/openai_compatible.go`) using `NOOSPHERE_AI_BASE_URL` (`/v1/models`, `/v1/chat/completions`), `NOOSPHERE_AI_API_KEY` (optional for local gateways), and `NOOSPHERE_AI_MODEL` (or `NOOSPHERE_AI_LOW_MODEL` / `NOOSPHERE_AI_HIGH_MODEL`). Removed the `https://fleetdm.com` default from profile autofill and policy SQL autofill; `NOOSPHERE_POLICY_AUTOFILL_URL` and `FLEET_DEV_AI_AUTOFILL_BASE_URL` are explicit compatibility overrides only. Added unit coverage in `server/service/m6_wave_b_test.go`, `pkg/profilegenerator/llm/openai_compatible_test.go`, and existing autofill tests.
- App catalog: `pkg/appcatalog` bundles `outputs/` via `BundledOutput`; `server/mdm/maintainedapps/sync.go` uses `NOOSPHERE_MAINTAINED_APPS_BASE_URL` (+ fallback) or bundled outputs with no external host default. Implemented Homebrew cask, WinGet/Chocolatey, and Linux (`.deb`/`.rpm`/Flatpak) ingesters under `pkg/appcatalog/ingesters/` plus `WriteCatalog`, with tests; `cmd/maintained-apps` includes all three ingesters and skips missing input directories.
- Direct VPP/Android: VPP token upload/update/list/delete/team assignment, app catalog add/update/batch association, and download/install flows implemented against Apple's VPP/metadata endpoints; `apple_apps` uses Apple directly by default and requires a configured bearer token (`mdm.apple_vpp_app_metadata_api_bearer_token`, env `NOOSPHERE_MDM_APPLE_VPP_APP_METADATA_API_BEARER_TOKEN`, or stored asset). Android client selects Google direct credentials when configured (`NOOSPHERE_ANDROID_GOOGLE_SERVICE_CREDENTIALS`/`NOOSPHERE_ANDROID_GOOGLE_CLIENT`) and accepts explicit `NOOSPHERE_ANDROID_PROXY_ENDPOINT` (legacy `FLEET_DEV_*` overrides still work); no Fleet-hosted Android proxy default.
- Other Fleet-host cleanup: telemetry requires `NOOSPHERE_ANALYTICS_ENDPOINT` (no-op if unset); APNs CSR signing requires `NOOSPHERE_APNS_CSR_SIGNING_URL`; fleetd base downloads require `NOOSPHERE_DOWNLOAD_BASE_URL`; conditional-access proxy/relay defaults are empty and self-hosted `proxy_uri` must be configured; MCP schema refresh requires `NOOSPHERE_MCP_SCHEMA_URL` (embedded schema by default, no GitHub Fleet fetch); email assets use `NOOSPHERE_EMAIL_ASSET_BASE_URL`; TUF defaults use `NOOSPHERE_UPDATE_URL`/`NOOSPHERE_UPDATE_ROOT_KEYS`.
- Self-service/app deployment: added categories CRUD/device list (`server/service/categories.go`), maintained-app list/get/add, software installer upload/update/download/token/install/uninstall, in-house app token manifest/package delivery, and self-service install/install-all flows. Added `software_installers_impl.go` helpers and tests in `server/service/m6_wave_b_test.go`.
- Private update registry / agent versions: added `pkg/updates` and `nooctl updates init|add|roots|timestamp|serve` with encrypted-or-unencrypted key support, channel/version metadata, and HTTP serving; tests in `cmd/nooctl/fleetctl/enterprise/updates_test.go` verify an end-to-end `orbit/pkg/update` client fetch. Removed embedded Fleet root metadata and old Fleet TUF migration defaults; `DefaultURL` comes from `NOOSPHERE_UPDATE_URL`.
- Branding/cleanup: removed all `fleetdm.com` / `fleetctl.com` strings from `server/`, `orbit/`, `cmd/`, `pkg/`, and `frontend/`; email templates, docs links, ACME error URI, migration dialogs, and agent metadata point at the Noosphere site or self-hosted configuration. Restored NDES variable naming in profile failure details and made unknown NDES errors retryable.
- Verification: `go build ./...` exit 0; `go test ./server/service/...` exit 0; `go test ./cmd/nooctl/fleetctl ./cmd/nooctl/fleetctl/enterprise ./cmd/noosphere` exit 0; `go test ./server/fleet/... ./server/fleetmcp ./server/mdm/maintainedapps/... ./server/mdm/apple ./server/mdm/android/... ./pkg/appcatalog/... ./orbit/pkg/update/...` exit 0; `bash scripts/ci/license-taint-gate.sh` and `bash scripts/ci/test-license-taint-gate.sh` exit 0; `rg -n 'fleetdm\.com|fleetctl\.com' server orbit cmd pkg frontend` -> 0 matches.
- Remaining `ErrMissingLicense` stubs after M6 are Wave C features (SCIM, certificate authorities, calendar, Android zero-touch, setup-experience orchestration, AI sessions, and similar), not license-tier gates; notably `GetOrbitSetupExperienceStatus` and `SetupExperienceInit` remain stubs under zero-touch/setup-experience scope (F17).
- Additional M6 unit coverage in `server/service/m6_wave_b_test.go`: `UpdateAppStoreApp`, `BatchAssociateVPPApps` direct Apple metadata, `AddFleetMaintainedApp`, in-house app token package/manifest delivery, installer upload/token one-time download, and software install/uninstall requests.
- Note: `pkg/spec` tests that open deleted upstream `docs/` fixtures and `server/mail` bindata placeholder tests fail on the base tree independent of M6 changes; they were not weakened or skipped.

## M7 — Wave C Part 1: clean-room MDM and endpoint controls (in progress)

- Branch: `m7/wave-c` (stacked on `m6/wave-b` at `e0927a863a`). Provenance and public specification citations are recorded in `docs/CLEAN_ROOM_LOG.md`.
- Implemented clean-room replacements (all previously proprietary or stubbed):
  - Host controls: BitLocker PIN flow (`server/service/bitlocker_pin.go`), recovery lock password get/rotate, disk-encryption key rotation, managed local account password get/rotate (`server/service/hosts.go`), `ClearPasscode` and `CancelHostMDMCommand` (`server/service/mdm.go`).
  - Apple MDM/ABM: bootstrap packages (store wiring, upload/download/meta/delete/summary), default setup assistant profile, DDM assets CRUD/batch set, self-service profile install/uninstall, FileVault profile reconciliation override, ABM token upload/list/count/delete/update teams/default/renew, and device release (`server/service/apple_mdm.go`, `server/service/extensions/extensions.go`).
  - Android zero-touch configuration (`server/mdm/android/service/zero_touch.go`) with unit tests (`zero_touch_test.go`).
  - Setup experience: software selection service endpoints, next-step orchestration, Orbit/device status, software/VPP/in-house setup steps, and VPP/in-house/Microsoft Store preflight and seat association (`server/service/setup_experience.go`, `server/service/orbit.go`, `server/service/devices.go`, `server/service/software_installers.go`).
  - Certificates (F27): clean-room clients in `server/certs/{digicert,ejbca,est,googlecas,scep}` (AWS-free DigiCert/EST/EJBCA/Google CAS issuance/profile verification, SCEP/NDES/smallstep challenge/URL validation); certificate authority list/get/create/update/delete, GitOps batch apply with change reporting and activities, and base `RequestCertificate` (Google CAS, EST/Hydrant) in `server/service/certificate_authorities.go`.
  - Device endpoints: `ListDevicePolicies` (hidden policy filtering) and `BypassConditionalAccess` (bypass enable check, critical CA policy block, bypass record, activity with SCIM display name) in `server/service/devices.go`.
- Unit tests added/updated: `server/service/certificate_authorities_test.go`, `server/service/m7_wave_c_test.go`, `server/service/zero_touch_test.go`, rewritten free-license expectations in `bitlocker_pin_test.go` and `apple_mdm_test.go`.
- Verification: `go build ./...`; `go test ./server/service ./server/mdm/android/service -count=1`; `bash scripts/ci/license-taint-gate.sh`; `bash scripts/ci/test-license-taint-gate.sh` (see command output in the commit handoff).
- Known gaps carried forward: Apple account-driven enrollment/PSSO/device SSO flows, MDM migration and calendar webhooks, team MDM OS-update persistence + DDM/Windows OS-update/DEP sync overrides, VerifyAppleAccountProvisioning, CSR issuance via DigiCert/EJBCA/SCEP, and `certs/sceptest`/`certs/ejbcatest` test-helper bodies; integration tests requiring MySQL/Redis were not executed. See `docs/CLEAN_ROOM_LOG.md`.

### M7 follow-up (`m7/wave-c-followups`)

- Implemented `TriggerMigrateMDMDevice` (macOS migration eligibility, webhook POST, critical-query refetch window suppression) with unit tests in `server/service/devices_migration_test.go`.
- Implemented clean-room `server/certs/sceptest` and `server/certs/ejbcatest` test servers (SCEP/RFC 8894 issuance/challenge/RA chain/crafted responses; EJBCA mTLS REST API with client-cert validation, CA/profile/end-entity checks, enrollment and snapshots) and `server/certs/certissue.UPNs`.
- Improved `server/certs/ejbca`: UPN SubjectAltName extension on CSR, and transient error classification for 5xx/429/network failures so profile retries work.
- Wired `VerifyAppleAccountProvisioning` override to an OAuth 2.0 client-credentials check against the configured IdP token URL; wired setup-assistant/bootstrap delete overrides to existing service methods.
- Verification: `go build ./...`; `go test ./server/service ./server/service/extensions ./server/certs/... ./server/mdm/scep/enrollment ./server/mdm/android/service -count=1` all passed.
- Remaining follow-ups: team MDM OS-update persistence and DDM/Windows OS-update/DEP-sync profile overrides; CSR issuance through DigiCert/EJBCA/SCEP in `RequestCertificate`.

## M8 — Wave C Part 2 (in progress)

### Visibility slice (`m8/visibility`)

- Implemented `GetPatchDeadlineSettings` / `UpdatePatchDeadlineSettings` with required `fleet_id` validation, authz, team existence check, day/time normalization, no-op detection, and `edited_patch_deadline_settings` activity.
- Implemented host AI session endpoints/state: `ListHostAISessions`, `GetHostAISession`, `ListHostAISessionEvents` with host-scoped authz, agent/category/order-key validation, default page size 50, metadata, and event ownership checks.
- Unlocked vulnerability intelligence: removed the `KnownExploit` license gate and always project CVSS/EPSS/CISA KEV/description metadata; added CVSS sort keys; updated `integration_core_software_test.go` legacy license expectations to unlocked behavior.
- Verification: `go build ./...`; `go test ./server/service -run 'TestPatchDeadlineSettings|TestHostAISessionsService|TestListVulnerabilities...'` passed; full service suite run pending.
- Identity slice (`m8/identity`): implemented the clean-room SCIM 2.0 server in `server/scim` (Users/Groups CRUD, PATCH, filters including Entra's `emails[type eq ...].value eq ...`, pagination, discovery endpoints, API-token auth restricted to global admins, Google Workspace mutual exclusion, durable Fleet-user linking/deprovisioning, last-request telemetry), `ScimDetails` via `ds.ScimLastRequest` with SCIM read authz, and the Google Workspace Admin SDK directory client in `server/googleworkspace` (service-account JWT with domain-wide delegation, pagination, sync limits, `FLEET_TEST_GOOGLE_WORKSPACE_ENDPOINT` seam, OAuth/API calls through `fleethttp`).
- Verification (identity slice): `go build ./...`; `go test ./server/scim ./server/googleworkspace ./server/cron ./server/service -count=1` (8334 passed); `bash scripts/ci/license-taint-gate.sh`; `bash scripts/ci/test-license-taint-gate.sh`. MySQL/Redis integration suites were not run because those services are unavailable in this environment.
- SSO slice (`m8/sso`): implemented account-driven enrollment SSO URL/profile, MDM SAML SSO initiation/callback, IdP account upsert and host binding (including Windows zero-touch token validation), Fleet Desktop device SSO with native one-time code exchange and session gate, DEP profile resync job on SSO/server URL config changes, and fixed setup-experience EULA token length and public tokenized download authz exposed by the SSO flow.
- Verification (SSO slice): `go build ./...`; `go test ./server/service -count=1` (8259 passed); `go test ./server/scim ./server/googleworkspace ./server/cron -count=1`; integration tests with local MySQL 8.0.44, Redis, and SimpleSAMLphp: `TestIntegrationsMDM/TestSSO`, `TestDeviceSSO`, `TestMDMSSOSetupExperienceHostBinding`, `TestSSOWithSCIM`, `TestReenrollKeepsManuallyMappedIdPUser`, `TestAppleMDMAccountDrivenUserEnrollment`, `TestBYODEnrollmentWithIdPEnabled`, `TestOTAEnrollSSOWithoutAppleDEPProfile`, `TestSetupExperienceBYODiOS`, `TestWindowsZeroTouchHold`; `TestIntegrationsEnterprise/TestFleetDesktopSSOGate`, `TestFleetDesktopSSOGateEndToEnd`, `TestDeviceSSOWithoutAppleMDM`, `TestFleetDesktopSettingsSSOEnabled`; `bash scripts/ci/license-taint-gate.sh`; `bash scripts/ci/test-license-taint-gate.sh`. Existing `TestAppleMDMActionsOnPersonalHost` still fails on pre-existing personal-host lock enforcement outside this slice.
- Cleanup slice (`m8/cleanup`): enforced personal Apple host refusals for lock/wipe (Android BYOD work-profile lock/wipe stays allowed), implemented `/api/v1/fleet/rest_api` catalog listing with authz, and implemented available-team summaries for login/`/me`.
- Verification (cleanup slice): `go build ./...`; `go test ./server/service -run '^(TestLockUnlockWipeHostAuth|TestWipeHostFreeTierAndroid|TestHostMDMEndpointsMaskCrossFleetDenial|TestListAvailableTeamsForUser|TestListAPIEndpointsAuthz)$' -count=1`; integration tests `TestIntegrationsMDM/TestAppleMDMActionsOnPersonalHost`, `TestIntegrationsEnterprise/TestAvailableTeams`, `TestIntegrationsEnterprise/TestListAPIEndpoints` passed. `TestAppleMDMActionsOnPersonalHost` now passes instead of failing on missing personal-host lock/wipe enforcement.
- Platform SSO slice (`m8/psso`): implemented OIDC ROPG IdP client, PSSO nonce issuance, device registration/token validation, JWKS/AASA publishing, Password and encrypted-assertion login with Fleet-signed id_token issuance and claim forwarding, and offline unlock key request/ECDH key exchange. Wired the Redis nonce store from `extensions.NewService` into the core service.
- Verification (Platform SSO slice): `go build ./...`; `go vet ./server/service ./server/mdm/psso`; `go test ./server/service ./server/mdm/psso -count=1`; integration `TestIntegrationsMDM/TestApplePlatformSSO` passed.
- Calendar slice (`m8/calendar`): implemented the Google Calendar client (service-account JWT delegation, business-day slot scheduling, event create/get/update-body/delete, watch channels) with the existing in-memory mock provider, wired the distributed lock into the service, and implemented calendar push-callback channel validation, recent-update suppression, lock/queue processing, event recreation, and pass/delete cleanup.
- Verification (calendar slice): `go build ./...`; `go vet ./server/service ./server/calendar`; `go test ./server/service ./server/calendar ./server/cron -count=1`; `TestIntegrationsEnterprise/TestCalendarEvents`, `TestCalendarEventsTransferringHosts`, `TestCalendarCallback`, `TestCalendarEventBodyUpdate` passed.
- Software title icons slice (`m8/software-icons`): implemented admin icon fetch with VPP fallback, icon upload (multipart validation/hash/store or GitOps hash+filename validation, unchanged-icon no-op, activity records), device-token icon fetch/redirect path, and wired the `SoftwareTitleIconStore` into the service.
- Verification (software title icons slice): `go build ./...`; `go vet ./server/service ./server/service/extensions`; `go test ./server/service -count=1`; integration `TestIntegrationsEnterprise/TestSoftwareTitleIcons` and `TestIntegrationsMDM/TestSoftwareTitleCustomIconsPermissions` passed.
- Audit closeout (`m8/audit-closeout`): re-verified Munki visibility (host macadmins/aggregation) and AI governance/sessions (AI provider/autofill, embedded MCP, host AI sessions) against existing clean-room code and integration tests; fixed host AI session order-key validation to match the datastore allowlist (`started_at`, `ended_at`, `agent`, `username`, `model`, `output_token_count`). Verified with 75 focused unit tests and integration `TestGetMacadminsData`, `TestAIProviderSettings`, `TestAIProviderGeneration`, `TestEmbeddedMCP`, `TestHostAISessions`.
- MDM override slice (`m7/mdm-overrides`): implemented reserved Apple DDM OS-update declaration upsert/delete (fixed version and `latest` host-target variables) and the six-LocURI Windows OS Updates SyncML profile for no-team and team scopes; brought team disk-encryption override parity (PIN/conflict validation, FileVault reconciliation, per-platform activities).
- Verification (MDM override slice): `go test ./server/service/extensions -count=1`; integration `TestIntegrationsEnterprise/TestMDMAppleOSUpdates` and `TestMDMWindowsUpdates` passed.
- Still to do: full `ModifyTeam`/`ApplyTeamSpecs` team settings, SCEP proxy, CSR issuance, and full integration sweep.

### Team PATCH slice (`m7/team-patch`)

- Implemented full `PATCH /fleets/{id}` (`ModifyTeam`) handling in `server/service/teams.go` and `server/service/team_config.go`: name normalization/validation (trim, NFC, reserved-name/name-key checks, case-insensitive conflict 409), enroll secrets and masking, host expiry, PATCH-merged features with historical-data activities, team/default-team webhooks, Jira/Zendesk/Google Calendar/conditional-access integrations, disk-encryption flat/per-platform conflict resolution with BitLocker PIN validation, FileVault reconciliation and per-platform activities, Apple/Windows OS-update declarations and update activities, recovery-lock password activities, setup-experience validation/activities, and host name template enforcement/activity.
- Completed team CRUD edges required by the contract: `NewTeam` defaults and secret generation, `ModifyTeamAgentOptions` validation/dry-run/force/activity, `ModifyTeamEnrollSecrets` validation/set-diff/activity, team listing observer visibility, secret masking across read/write responses, team-user role change/delete activities, and 404 handling for unknown teams on list/delete.
- Verification: `go test ./server/service -run 'TestTeam|TestApplyTeamSpecs' -count=1` (97 passed); MySQL/Redis integration `TestIntegrationsEnterprise/TestTeamEndpoints`, `TestModifyTeamEnrollSecrets`, `TestModifyTeamHistoricalData`, `TestModifyTeamEnableSoftwareInventory`, `TestTeamSecretsAreObfuscated`, `TestExternalIntegrationsTeamConfig`, `TestNoTeamWebhookConfig`, `TestTeamConfigIgnoresStoredDetailQueryOverrides`, `TestWindowsUpdatesTeamConfig`, `TestAppleOSUpdatesTeamConfig`, `TestAvailableTeams`, `TestConditionalAccessPolicies`, `TestConditionalAccessBypass`; `TestIntegrationsMDM/TestTeamPatchPerPlatformDiskEncryption` and `TestManualAgentInstallChecksUploadedBootstrapPackage` passed. Spec-apply-dependent portions (`TestTeamSpecs`, `TestFleetNameRules`, `TestTeamHostNameTemplate`, full disk-encryption MDM suite) remain for `m7/team-specs`.
