# Noosphere Ground Truth (M1 Spike)

Spike date: 2026-12-28 (UTC)
Scope: verified facts about the upstream `fleetdm/fleet` tree (post `ee/` + `docs/` purge) that the implementation milestones depend on. Everything below was produced by running commands against the live repository; raw grep output is preserved under `docs/spikes/`.

## 0. Provenance and History Purge

- Upstream repository: `https://github.com/fleetdm/fleet.git`
- Upstream branch cloned: `main`
- Upstream HEAD at clone (`git log -1 --format='%H %cI %s'`):
  `da8d8fd04432d21eb16f6eab60aba40b32848de0 2026-12-28T16:54:19-03:00 Vendor elimity-com/scim under third_party/scim (#62882)`
- Latest upstream release tag observed (`gh api repos/fleetdm/fleet/releases/latest`): `fleet-v5.0.1` (published `2026-12-19T04:48:51Z`, tag commit `defd63780853faebf39369e2238bdc41e62a0641`). The plan baseline tag `fleet-v5.0.0` resolves to `640c9bed79478a129ee232d927d1bc0bd6624abc`. `main` has diverged from the release tag (`ahead_by: 1448`, `behind_by: 50` vs `fleet-v5.0.1`), so this fork is based on `main` HEAD and records the tag separately.
- Purge command: `git filter-repo --invert-paths --path ee/ --path docs/ --force`
  - Before: 31,935 commits; 22,655 tracked files (`ee/`: 4,763 files, `docs/`: 837 files).
  - After: 27,714 commits; 17,055 tracked files.
  - Apply date: 2026-12-28.
- Pushed MIT-only history to `Heretek-AI/noosphere` `main`:
  - Base commit: `58c93114352f004268ed39746b55188c29fa5226`
  - Tag: `upstream-mit-base` (annotated; points at the same commit)
  - `gh api repos/Heretek-AI/noosphere --jq '.fork'` prints `false` (standalone non-fork; GitHub Search eligible).
  - `git log --all --stat -- ee/ docs/` in `Heretek-AI/noosphere` produces 0 bytes.
- Upstream mirror fork: `Heretek-AI/fleet-upstream` (`fork: true`, parent `fleetdm/fleet`, Actions disabled in `fleet-manifest.json`).

## 1. Exact Toolchain Versions (spike item 1)

| Component | Verified value | Evidence |
| --- | --- | --- |
| Go | `go 1.27.5` | `go.mod:3`; local `go version` -> `go version go1.27.5 linux/amd64` |
| Node (engine) | `^24.10.0` | `package.json` `.engines.node`; `jq '{name, version, packageManager, engines}' package.json` |
| Yarn | `1.22.22` (SHA1 pinned), `>=1.22.21` | `package.json` `.packageManager` = `yarn@1.22.22+sha1.ac34549e6aa8e7ead463a7407e1c7390f61a6610`, `.engines.yarn` |
| Root package | `@fleetdm/fleet@0.99.99` | `package.json` |
| Local Node/npm/bun | `node v26.15.1`, `npm 11.21.3`, `bun 1.4.4`; `yarn` and `corepack` not installed on the spike host | `node --version`, `npm --version`, `bun --version`, `command -v yarn` |
| Frontend layout | Single root `package.json`; no `frontend/package.json`; lockfile `yarn.lock` | `ls frontend/package.json` (absent), repo root listing |
| Upstream CI Node setup | `node-version-file: package.json` | `.github/workflows/test-js.yml:56`, `.github/workflows/build-binaries.yaml:58` |
| Frontend install | `yarn` | `Makefile:511-512` (`deps-js: yarn`) |
| Frontend codegen | `yarn generate:osquery-sql-parser` (`peggy`) | `package.json` scripts; `Makefile:466-467` |
| Frontend bundle build | `NODE_ENV=production yarn run webpack --progress` (CI/dev variant: `NODE_OPTIONS=--openssl-legacy-provider NODE_ENV=development yarn run webpack`) | `Makefile:471-473`, `Makefile:462-464`; there is **no** `package.json` `build` script |
| Frontend tests | `yarn test` (`jest --config ./frontend/test/jest.config.js`), `yarn test:ci` (adds `--ci --coverage`) | `package.json` scripts; `Makefile:446-447`; `.github/workflows/test-js.yml:70-74` |
| Frontend lint | `yarn lint` (`eslint frontend --ext .js,.jsx,.ts,.tsx`), `yarn prettier:check` | `package.json` scripts |
| MySQL | `mysql:8.0.44` images in Compose | `docker-compose.yml:7,34,62`; MySQL 8.0.44+ required, MariaDB unsupported |
| golangci-lint | `v2.14.0`, commit `114493f9b3e7257d29e4130f2b4a4aadefbb6845` | `.github/workflows/golangci-lint.yml:74,132` (`go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@114493f... # v2.14.0`), `.github/workflows/check-go-patch-release.yml:112`, `Makefile:259` |
| Org Actions pin | `actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0` | Added in `Heretek-AI/.github` M0 (PR #92) to `coverage.yml` and `dead-code-and-deps.yml`; `actions/setup-go` is allowed by `github_owned_allowed` |
| golangci-lint Action allowlist | `golangci/golangci-lint-action@*` | Added to `Heretek-AI/.github` `org-actions-allowlist.json` in M0 (PR #92); upstream does not use the action (it runs `go install` directly) |

Notes:

- Upstream `.github/workflows/golangci-lint.yml:66,124` pins `actions/setup-go@4b73464bb391d4059bd26b0524d20df3927bd417 # v6.3.0` with `go-version-file: go.mod`; the org reusable workflows use the newer org pin above.
- `yarn` is not installed on the host and `corepack` is absent. M2 must install Yarn `1.22.22` and use Node 24 (`^24.10.0`); local Node is v26.15.1. Record the chosen install command in `docs/NOTES.md`.
- Frontend build is webpack-driven through `Makefile` (`generate-js`), not `npm run build`; the M2 acceptance command must use the verified command above.

## 2. Complete `ee/` Taint Inventory Outside `ee/` (spike item 2)

Command (on filtered working tree `58c9311`):

```text
git grep -nIE 'fleetdm/fleet/v4/ee|Fleet EE License|ee/LICENSE'
```

Totals: **120 hits in 62 files**.

| Kind | Hits |
| --- | ---: |
| `ee/` import paths (`github.com/fleetdm/fleet/v4/ee/...`) | 113 |
| Explicit `Fleet EE License` notices | 6 |
| `ee/LICENSE` reference (root `LICENSE:6`) | 1 |

Raw output: `docs/spikes/ee-taint.txt`.

### File-level inventory (every site)

| File | Hits | Kind(s) | Lines |
| --- | ---: | --- | --- |
| `.golangci.yml` | 2 | import | 168, 169 |
| `LICENSE` | 1 | license-ref | 6 |
| `cmd/fleet/cron.go` | 2 | import | 15, 16 |
| `cmd/fleet/cron_registration.go` | 1 | import | 11 |
| `cmd/fleet/serve.go` | 12 | import | 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40 |
| `cmd/fleetctl/fleetctl/fleetctl.go` | 1 | import | 10 |
| `cmd/fleetctl/fleetctl/generate_gitops_test.go` | 1 | import | 31 |
| `cmd/fleetctl/fleetctl/package.go` | 6 | import, notice | 14, 67, 72, 163, 168, 284 |
| `cmd/fleetctl/fleetctl/preview.go` | 1 | import | 29 |
| `cmd/fleetctl/integrationtest/gitops/gitops_enterprise_integration_test.go` | 4 | import | 27, 28, 29, 30 |
| `cmd/maintained-apps/main.go` | 3 | import | 16, 17, 18 |
| `cmd/maintained-apps/main_test.go` | 1 | import | 11 |
| `cmd/maintained-apps/validate/main.go` | 1 | import | 23 |
| `orbit/cmd/fetch_cert/main.go` | 2 | import | 16, 17 |
| `orbit/cmd/orbit/orbit.go` | 4 | import, notice | 36, 37, 38, 276 |
| `server/cron/calendar_cron_test.go` | 1 | import | 16 |
| `server/datastore/mysql/host_agent_enrollment.go` | 1 | import | 7 |
| `server/datastore/mysql/host_identity_scep.go` | 1 | import | 9 |
| `server/datastore/mysql/host_identity_scep_test.go` | 1 | import | 14 |
| `server/datastore/mysql/microsoft_mdm_test.go` | 1 | import | 20 |
| `server/datastore/mysql/mysql.go` | 2 | import | 22, 23 |
| `server/fleet/datastore.go` | 1 | import | 13 |
| `server/fleet/orbit.go` | 1 | import | 7 |
| `server/fleet/osquery.go` | 1 | import | 7 |
| `server/mdm/apple/profile_processor.go` | 3 | import | 15, 16, 17 |
| `server/mdm/apple/profile_processor_test.go` | 2 | import | 15, 16 |
| `server/mdm/maintainedapps/sync.go` | 1 | import | 14 |
| `server/mdm/maintainedapps/sync_test.go` | 1 | import | 11 |
| `server/mdm/scep/enrollment/enrollment_test.go` | 1 | import | 17 |
| `server/mock/datastore_mock.go` | 1 | import | 14 |
| `server/service/calendar/calendar.go` | 1 | import | 15 |
| `server/service/handler.go` | 1 | import | 19 |
| `server/service/host_one_time_enroll_secrets_test.go` | 1 | import | 14 |
| `server/service/integration_apple_vpp_config_test.go` | 1 | import | 18 |
| `server/service/integration_certificate_authorities_test.go` | 2 | import | 19, 20 |
| `server/service/integration_enterprise_calendar_test.go` | 1 | import | 22 |
| `server/service/integration_enterprise_software_batch_test.go` | 1 | import | 31 |
| `server/service/integration_enterprise_software_conditional_download_test.go` | 1 | import | 17 |
| `server/service/integration_enterprise_software_fma_test.go` | 2 | import | 32, 33 |
| `server/service/integration_enterprise_software_installers_test.go` | 1 | import | 37 |
| `server/service/integration_mdm_scep_test.go` | 3 | import | 38, 39, 40 |
| `server/service/integration_mdm_test.go` | 1 | import | 44 |
| `server/service/integration_software_titles_test.go` | 1 | import | 16 |
| `server/service/integrationtest/android/suite.go` | 1 | import | 9 |
| `server/service/microsoft_mdm.go` | 1 | import | 28 |
| `server/service/middleware/auth/auth.go` | 1 | import | 11 |
| `server/service/middleware/auth/auth_test.go` | 2 | import | 10, 11 |
| `server/service/orbit.go` | 1 | import | 16 |
| `server/service/orbit_eua_test.go` | 1 | import | 20 |
| `server/service/orbit_test.go` | 1 | import | 18 |
| `server/service/orbit_windows_one_time_secret_test.go` | 1 | import | 9 |
| `server/service/osquery.go` | 1 | import | 27 |
| `server/service/osquery_test.go` | 1 | import | 28 |
| `server/service/script_variables.go` | 1 | import | 11 |
| `server/service/script_variables_test.go` | 1 | import | 13 |
| `server/service/software_installers_test.go` | 1 | import | 20 |
| `server/service/svctest/server.go` | 5 | import | 15, 16, 17, 18, 19 |
| `server/service/svctest/service.go` | 6 | import | 11, 12, 13, 14, 15, 16 |
| `server/service/testing_utils_test.go` | 11 | import | 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37 |
| `tools/calendar/calendar.go` | 1 | import | 11 |
| `tools/software/fma-script-hashes/main.go` | 1 | import | 28 |
| `tools/tuf/test/main.sh` | 4 | import | 26, 29, 32, 35 |

### Import targets

| ee package | import sites |
| --- | ---: |
| `github.com/fleetdm/fleet/v4/ee/pkg/hostidentity/types` | 14 |
| `github.com/fleetdm/fleet/v4/ee/server/service/scep` | 13 |
| `github.com/fleetdm/fleet/v4/ee/maintained-apps` | 13 |
| `github.com/fleetdm/fleet/v4/ee/server/service` | 8 |
| `github.com/fleetdm/fleet/v4/ee/server/service/hostidentity/httpsig` | 7 |
| `github.com/fleetdm/fleet/v4/ee/server/service/digicert` | 6 |
| `github.com/fleetdm/fleet/v4/ee/server/service/ejbca` | 4 |
| `github.com/fleetdm/fleet/v4/ee/server/scim` | 3 |
| `github.com/fleetdm/fleet/v4/ee/server/service/condaccess` | 3 |
| `github.com/fleetdm/fleet/v4/ee/server/service/est` | 3 |
| `github.com/fleetdm/fleet/v4/ee/server/service/googlecas` | 3 |
| `github.com/fleetdm/fleet/v4/ee/server/service/hostidentity` | 3 |
| `github.com/fleetdm/fleet/v4/ee/server/service/ejbca/ejbcatest` | 3 |
| `github.com/fleetdm/fleet/v4/ee/server/calendar` | 3 |
| `github.com/fleetdm/fleet/v4/ee/server/licensing` | 2 |
| `github.com/fleetdm/fleet/v4/ee/server/mdm/android` | 2 |
| `github.com/fleetdm/fleet/v4/ee/fleetctl` | 2 |
| `github.com/fleetdm/fleet/v4/ee/orbit/pkg/securehw` | 2 |
| `github.com/fleetdm/fleet/v4/ee/server/service/scep/sceptest` | 2 |
| `github.com/fleetdm/fleet/v4/ee/server/webhooks` | 1 |
| `github.com/fleetdm/fleet/v4/ee/server/googleworkspace` | 1 |
| `github.com/fleetdm/fleet/v4/ee/maintained-apps/ingesters/homebrew` | 1 |
| `github.com/fleetdm/fleet/v4/ee/maintained-apps/ingesters/winget` | 1 |
| `github.com/fleetdm/fleet/v4/ee/orbit/pkg/scep` | 1 |
| `github.com/fleetdm/fleet/v4/ee/orbit/pkg/hostidentity` | 1 |
| `github.com/fleetdm/fleet/v4/ee/orbit/pkg/httpsigproxy` | 1 |
| `github.com/fleetdm/fleet/v4/ee/server/service/condaccess/depot` | 1 |
| `github.com/fleetdm/fleet/v4/ee/server/service/hostidentity/depot` | 1 |
| `github.com/fleetdm/fleet/v4/ee/server/service/certissue` | 1 |
| `github.com/fleetdm/fleet/v4/ee/server/calendar/load_test` | 1 |

Highlighted facts:

- `ee/` leaks into MIT-scoped code in every layer: server startup (`cmd/fleet/serve.go`, `cmd/fleet/cron.go`, `cmd/fleet/cron_registration.go`), CLI (`cmd/fleetctl/fleetctl/fleetctl.go`, `package.go`, `preview.go`), agent (`orbit/cmd/orbit/orbit.go`, `orbit/cmd/fetch_cert/main.go`), certificates (`server/mdm/apple/profile_processor.go`, `server/service/handler.go`, `server/service/microsoft_mdm.go`, `server/service/script_variables.go`), host identity (`server/fleet/{datastore,orbit,osquery}.go`, `server/datastore/mysql/*`, `server/service/middleware/auth/auth.go`, `server/service/orbit.go`, `server/service/osquery.go`), SCIM/conditional access (`server/service/svctest/*`, `server/service/testing_utils_test.go`), maintained apps (`server/mdm/maintainedapps/sync.go`, `cmd/maintained-apps/*`), calendar (`server/service/calendar/calendar.go`, `tools/calendar/calendar.go`), and tests.
- `Fleet EE License` text sites: `cmd/fleetctl/fleetctl/package.go:67,72,163,168,284` and `orbit/cmd/orbit/orbit.go:276`.
- Root `LICENSE:6` still points at `ee/LICENSE`; it must be rewritten in M2/M3 to an MIT-only license notice while preserving `Fleet Device Management Inc.` and `Kolide` copyright lines.
- `.golangci.yml:168-169` references `ee/orbit/pkg/securehw.*` in linter exclusions and must be cleaned.
- Every file in the table is a required M2 remediation target; M4's license-taint gate must fail closed on any reintroduction.

## 3. Complete Premium Gate Inventory (spike item 3)

Command:

```text
git grep -nIE 'IsPremium|TierPremium|LicenseRequiredError|isPremiumTier'
```

Totals: **2,329 hits in 420 files**.

| Token | Hits |
| --- | ---: |
| `IsPremium` | 285 |
| `TierPremium` | 603 |
| `isPremiumTier` | 1,441 |
| `LicenseRequiredError` | 0 (type lived only in purged `ee/server/licensing`) |

Raw output: `docs/spikes/premium-gates.txt`. Full per-file path:line table and pricing-feature mapping: `docs/FEATURE_DISCOVERY.md`.

### Gate lines by path bucket

| Path bucket | Gate lines |
| --- | ---: |
| `frontend/pages` | 1296 |
| `server/service` | 652 |
| `frontend/components` | 108 |
| `cmd/fleetctl` | 100 |
| `server/fleet` | 25 |
| `server/worker` | 24 |
| `cmd/fleet` | 21 |
| `pkg/spec` | 21 |
| `server/datastore` | 16 |
| `server/mdm` | 16 |
| `frontend/docs` | 15 |
| `.claude/skills` | 8 |
| `server/contexts` | 7 |
| `frontend/context` | 5 |
| `frontend/hooks` | 3 |
| `frontend/router` | 2 |
| `frontend/utilities` | 2 |
| `server/chart` | 2 |
| `.claude` | 1 |
| `.claude/rules` | 1 |
| `cmd/osquery-perf` | 1 |
| `server/platform` | 1 |
| `tools/jira-integration` | 1 |
| `tools/zendesk-integration` | 1 |

Surprises confirmed:

- Premium gating lives in MIT-licensed files outside `ee/` (e.g., `server/service/appconfig.go` 46 hits, `server/service/client.go` 19, `server/service/mdm.go` 18, `server/service/hosts.go` 16, `frontend/pages/...` 1,296 hits in `frontend/pages`).
- The largest single file is a frontend test (`frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tests.tsx`, 227 hits), so tests/fixtures must be updated alongside production gates in M5.
- `LicenseRequiredError` has zero remaining references outside `ee/`; M5 replaces the licensing stub rather than chasing this type.

## 4. Complete `fleetdm.com` Inventory and Classification (spike item 4)

Command:

```text
git grep -nI 'fleetdm\.com'
```

Totals: **6,460 hits in 1,281 files**. Host breakdown (top 25):

| Host | Mentions |
| --- | ---: |
| `dogfood.fleetdm.com` | 49 |
| `updates.fleetdm.com` | 47 |
| `download.fleetdm.com` | 26 |
| `www.fleetdm.com` | 23 |
| `updates-staging.fleetdm.com` | 21 |
| `trust.fleetdm.com` | 17 |
| `download-testing.fleetdm.com` | 13 |
| `maintained-apps.fleetdm.com` | 9 |
| `.loadtest.fleetdm.com` | 9 |
| `blog.fleetdm.com` | 7 |
| `.try.fleetdm.com` | 7 |
| `free.fleetdm.com` | 6 |
| `loadtest.fleetdm.com` | 5 |
| `sso.fleetdm.com` | 5 |
| `example.fleetdm.com` | 4 |
| `foobar.fleetdm.com` | 4 |
| `status.fleetdm.com` | 3 |
| `chrome.fleetdm.com` | 2 |
| `fleet.loadtest.fleetdm.com` | 2 |
| `osquery.fleetdm.com` | 2 |
| `.sandbox.fleetdm.com` | 2 |
| `sandbox.fleetdm.com` | 2 |
| `otlp.signoz.dogfood.fleetdm.com` | 2 |
| `okta.dogfood.fleetdm.com` | 2 |
| `download-test.fleetdm.com` | 2 |

### Classification

Heuristic classification (full per-line TSV: `docs/spikes/fleetdm-com-classified.tsv`; raw: `docs/spikes/fleetdm-com.txt`):

| Category | Lines | Files |
| --- | ---: | ---: |
| `telemetry` | 1 | 1 |
| `proxy` | 140 | 29 |
| `update-endpoint` | 68 | 27 |
| `docs-link` | 531 | 285 |
| `test-fixture` | 135 | 31 |
| `branding-or-other` | 68 | 40 |
| `content` | 5517 | 893 |
| **Total** | **6460** | **1281** |

Category rules:

- `telemetry`: usage-analytics webhook.
- `proxy`: Fleet-hosted SaaS proxies/relays and their default config/env references (Fleet's servers, not docs links).
- `update-endpoint`: update/download/catalog/TUF hosts (`updates*.fleetdm.com`, `maintained-apps.fleetdm.com`, `download*.fleetdm.com`, `chrome.fleetdm.com`, `trust.fleetdm.com`, `tuf.fleetdm.com`).
- `docs-link`: URLs to `fleetdm.com/{docs,guides,learn-more-about,contact,support,pricing,...}` in code/UI strings.
- `test-fixture`: tests, mocks, testdata, stories.
- `branding-or-other`: remaining code references (branding, images, emails, ACME URI, sandbox hostname logic, eval fixtures).
- `content`: `articles/`, `handbook/`, `website/`, `schema/`, `CHANGELOG.md`, `proposals/`, `changes/`, `openspec/`, `it-and-security/`, and Markdown docs.

### Runtime SaaS endpoints, proxies, telemetry, and update feeds (M6 targets)

| Surface | Default endpoint / config | Exact site(s) |
| --- | --- | --- |
| Usage analytics telemetry | `https://fleetdm.com/api/v1/webhooks/receive-usage-analytics` | `cmd/fleet/cron.go:2218` (called from scheduled statistics job; `trySendStatistics` at `cmd/fleet/cron.go:2226`) |
| AI configuration profile autofill / generator | `https://fleetdm.com` + `FLEET_DEV_AI_AUTOFILL_BASE_URL` | `server/service/autofill_configuration_profiles.go:27,29`; registration/limits at `:393-596`; `server/fleet/service.go:1322,1326`; credential fields at `server/fleet/mdm.go:1245` |
| Policy SQL human interpretation (AI) | `https://fleetdm.com/api/v1/get-human-interpretation-from-osquery-sql` | `server/service/global_policies.go:504` |
| Android Management API proxy | `https://fleetdm.com/api/android/` | `server/mdm/android/service/androidmgmt/proxy_client.go:25,27`; `server/mdm/android/service/androidmgmt/client.go:112`; `server/fleet/mdm.go:1228` |
| Apple VPP metadata/auth proxy | `https://fleetdm.com/api/vpp/v1/metadata/{region}...`, `https://fleetdm.com/api/vpp/v1/auth` | `server/mdm/apple/apple_apps/api.go:317,356`; bearer token `server/fleet/mdm.go:1243` |
| APNs CSR signing API | `https://fleetdm.com` | `server/mdm/apple/cert.go:22,83,98`; `server/service/mdm.go:4412-4419` |
| Microsoft Compliance Partner proxy | `microsoft_compliance_partner.proxy_uri` default `https://fleetdm.com` | `server/config/config.go:2379`; `server/fleet/microsoft_mdm.go`; `cmd/fleet/serve.go:524` |
| Google Conditional Access relay | `google_conditional_access.proxy_uri` default `https://fleetdm.com` | `server/config/config.go:2381`; relay client `server/service/conditional_access_google/relay.go`; wiring `cmd/fleet/serve.go:537`; `server/service/conditional_access_google.go` |
| Fleet-maintained apps catalog (FMA) | `https://maintained-apps.fleetdm.com/manifests` | `server/mdm/maintainedapps/sync.go:35` |
| TUF update feed (orbit/fleetd) | `https://updates.fleetdm.com` (`DefaultURL`) | `orbit/pkg/update/update.go:57`; `orbit/pkg/update/options_*.go`; `orbit/cmd/orbit/orbit.go:135,782,844` |
| fleetd base download | `https://download.fleetdm.com` | `pkg/fleetdbase/fleetd_base.go:27` |
| Chrome browser updates URL | `https://chrome.fleetdm.com/updates.xml` | `frontend/components/AddHostsModal/PlatformWrapper/PlatformWrapper.tsx:258` |
| Sandbox hostname coupling | `https://sandbox.fleetdm.com/expires`, `.sandbox.fleetdm.com` login redirects | `frontend/services/entities/config.ts:86`; `frontend/router/components/AuthenticatedRoutes/AuthenticatedRoutes.tsx:111-112`; `frontend/router/components/UnauthenticatedRoutes/UnauthenticatedRoutes.tsx:8-9` |
| ACME client error namespace | `https://fleetdm.com/acme/error/` | `server/mdm/acme/internal/types/errors.go:11` |
| Branding images / website URL | `https://fleetdm.com/images/...`, `FLEET_WEBSITE_URL` | `frontend/utilities/constants.tsx:22,25,69`; `orbit/pkg/useraction/mdm_migration_darwin.go` |
| MCP schema refresh source | `https://raw.githubusercontent.com/fleetdm/fleet/main/schema/osquery_fleet_schema.json` (GitHub, not `fleetdm.com`) | `server/fleetmcp/schema.go:64`, `server/fleetmcp/mcp_server.go:33` |

## 5. Resolution of the Five "Not Verified" Items

| # | Item from the plan | Resolution |
| --- | --- | --- |
| 1 | Exact Go / Node / npm-yarn versions | Go `1.27.5`; Node engine `^24.10.0`; Yarn `1.22.22` pinned via `packageManager`; single root `package.json`; no `npm run build` script; build via `Makefile` `generate-js` (webpack). See section 1. |
| 2 | Files outside `ee/` importing `ee/` or mentioning Fleet EE License | 62 files / 120 hits (113 imports, 6 license notices, 1 `ee/LICENSE` ref). Full table in section 2 and `docs/spikes/ee-taint.txt`. |
| 3 | `IsPremium` / `TierPremium` / `LicenseRequiredError` / `isPremiumTier` sites | 2,329 lines / 420 files (`IsPremium` 285, `TierPremium` 603, `isPremiumTier` 1,441, `LicenseRequiredError` 0). Full table and 37-feature mapping in `docs/FEATURE_DISCOVERY.md`; raw in `docs/spikes/premium-gates.txt`. |
| 4 | Hardcoded `fleetdm.com` URLs | 6,460 hits / 1,281 files, classified into telemetry (1), proxy (140), update-endpoint (68), docs-link (531), test-fixture (135), branding-or-other (68), content (5,517). Runtime endpoints table in section 4; full TSV in `docs/spikes/fleetdm-com-classified.tsv`. |
| 5 | `golangci-lint` version and permitted action pin | `golangci-lint` v2.14.0 at commit `114493f9b3e7257d29e4130f2b4a4aadefbb6845` (`.github/workflows/golangci-lint.yml:74,132`); upstream installs via `go install`, not an Action. Org allowlist now includes `golangci/golangci-lint-action@*` (M0 PR #92) and `actions/setup-go` is covered by `github_owned_allowed`. |
