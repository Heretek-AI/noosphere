# Noosphere Feature Discovery (M1 Spike)

Spike date: 2026-12-28 (UTC). Upstream base: `fleetdm/fleet@da8d8fd04432d21eb16f6eab60aba40b32848de0` (`main`, post `ee/` + `docs/` purge; see `docs/GROUND_TRUTH.md`).

## 1. Gate Inventory Summary

Command (filtered working tree `58c9311`):

```text
git grep -nIE 'IsPremium|TierPremium|LicenseRequiredError|isPremiumTier'
```

- Total: **2,329 lines in 420 files**.
- Token counts: `IsPremium` **285**, `TierPremium` **603**, `isPremiumTier` **1,441**, `LicenseRequiredError` **0**.
- Raw output: `docs/spikes/premium-gates.txt`.
- Only **21 files** with premium gates also import `ee/` (all listed in `docs/spikes/ee-taint.txt`): `server/service/script_variables_test.go`, `server/service/orbit_test.go`, `server/service/software_installers_test.go`, `cmd/fleet/serve.go`, `server/service/testing_utils_test.go`, `server/service/orbit.go`, `server/mdm/apple/profile_processor_test.go`, `server/service/svctest/service.go`, `server/mdm/apple/profile_processor.go`, `cmd/fleet/cron_registration.go`, `cmd/fleet/cron.go`, `server/service/svctest/server.go`, `server/service/script_variables.go`, `server/service/osquery_test.go`, `server/service/osquery.go`, `server/service/orbit_eua_test.go`, `server/service/integration_mdm_test.go`, `server/service/integration_apple_vpp_config_test.go`, `server/service/host_one_time_enroll_secrets_test.go`, `server/service/handler.go`, `cmd/fleetctl/integrationtest/gitops/gitops_enterprise_integration_test.go`.
- Every other premium gate lives in MIT-licensed files outside `ee/` (Surprise #1 confirmed). Wave A (M5) unlocks those MIT gates; `ee/`-backed implementations are rebuilt clean-room in M7/M8; `fleetdm.com` SaaS proxies are replaced in M6.

### Gate count discrepancy to track

The plan text refers to "31 pricing-table features" / "31 code-level features", while Section 5's pricing table enumerates **37** distinct feature rows: **32** Wave A→C features (F01–F32) and **5** Wave B features (F33–F37). This document tracks all 37 rows explicitly; `M8`/`M11` completion must check all 37 (not 31). Non-goal rows from Section 5 (Application management\*, Asset discovery\*, Managed cloud, Unlimited email support, Phone and video call support) are excluded from the matrix.

## 2. Pricing Feature Classification Matrix (37 rows)

| Code | Pricing feature | Wave | Strategy | Gate evidence on MIT tree |
| --- | --- | --- | --- | --- |
| F01 | Fleets (Teams) | A → C | Unlock MIT gates in M5; clean-room any `ee/`-backed multi-tenant/fleet logic in M8 | `server/fleet/teams.go`, `server/service/appconfig.go`, `cmd/fleetctl/fleetctl/generate_gitops.go`, `frontend/pages/admin/ManageFleetsPage/*`, tests |
| F02 | Labels (advanced) | A → C | M5 gate removal + M8 clean-room RBAC/label scoping checks | `server/service/labels.go`, `frontend/components/TargetLabelSelector/*`, `frontend/pages/labels/NewLabelPage/*` |
| F03 | Targeted device scoping | A → C | M5 | `frontend/components/LiveQuery/SelectTargets.tests.tsx`, `frontend/components/forms/fields/SelectTargetsDropdown/*`, `server/service/labels.go` |
| F04 | Report on groups of devices | A → C | M5 | `frontend/pages/DashboardPage/*`, `frontend/pages/hosts/ManageHostsPage/*`, `frontend/pages/policies/ManagePoliciesPage/*` |
| F05 | Role-based access control (RBAC) | A → C | M5 gates; M8 clean-room RBAC + GitOps roles | `cmd/fleetctl/fleetctl/gitops*.go`, `frontend/pages/admin/ManageUsersPage/*`, `frontend/utilities/permissions/permissions.ts`, `cmd/fleet/serve.go` |
| F06 | Audit logging | A → C | M5 | `server/service/activities.go`, `frontend/pages/DashboardPage/cards/ActivityFeed/*`, `frontend/pages/admin/OrgSettingsPage/cards/Advanced/*` |
| F07 | Custom tables | A → C | M5 (queries/reports gates) | `server/service/queries.go`, `frontend/pages/queries/**` |
| F08 | Device remediation | A → C | M5 | `server/service/global_policies.go`, `server/service/policies.go`, `server/service/scripts.go`, `frontend/pages/hosts/details/HostDetailsPage/modals/RunScriptModal/*`, `frontend/pages/policies/**` |
| F09 | Incident response | A → C | M5/M7 replacement for ticket/workflow integration gates | `frontend/pages/admin/IntegrationsPage/cards/ChangeManagement/*`, `frontend/pages/SoftwarePage/components/modals/PreviewTicketModal/*` (shared with F32) |
| F10 | Maintenance windows | A → C | M5 gates; M7 clean-room scheduler/config | `frontend/pages/admin/IntegrationsPage/cards/Calendars/Calendars.tsx`, `server/service/calendar/calendar.go` (calendar pipeline) |
| F11 | Vulnerability scores (CVSS) | A → C | M5 gates; M6/M8 direct NVD/OSV feed + CVSS logic | `cmd/fleet/vuln_process.go`, `server/service/vulnerabilities.go`, `server/fleet/vulnerabilities.go`, `server/datastore/mysql/vulnerabilities.go`, `cmd/govulndb-mirror/*`, `cmd/osv-processor/*`, `frontend/pages/SoftwarePage/SoftwareVulnerabilit*` |
| F12 | CISA KEVs | A → C | No direct MIT gate found; `ee/`-backed data path → clean-room KEV ingestion in M6/M8 | None outside `ee/` (0 gate hits); `docs/spikes/premium-gates.txt` |
| F13 | Munki compatibility + visibility | A → C | M5 gates; M7/M8 Munki visibility clean-room | `frontend/pages/hosts/details/cards/Software/HostSoftware.tsx` (13), tests (17); `cmd/fleet/cron.go` Munki cron |
| F14 | Human-endpoint mapping (IdP groups) | A → C | M5 gates; M8 clean-room IdP group mapping | `server/service/conditional_access_idp.go`, `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/*`, `frontend/pages/hosts/details/DeviceUserPage/*` |
| F15 | Automatic user creation (JIT, SCIM) | A → C | M5; SCIM server (`ee/server/scim`) → clean-room M8 | `server/service/invites.go`, `frontend/pages/admin/IntegrationsPage/cards/AccountProvisioning/*`; `cmd/fleet/serve.go:31` imports `ee/server/scim` |
| F16 | MDM migration | A → C | M5 gates; M7 clean-room (macOS migration + Windows Autopilot) | `server/service/appconfig.go`, `server/service/mdm.go`, `frontend/.../EndUserMigrationSection/*`, `orbit/pkg/useraction/mdm_migration_darwin.go` |
| F17 | Zero-touch setup | A → C | M5; M7 clean-room ADE/DEP + Android zero-touch | `server/service/apple_mdm.go`, `server/service/windows_zero_touch.go`, `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/*`, `frontend/pages/ManageControlsPage/SetupExperience/*` |
| F18 | Fully-managed Android | A → C | M5; Android proxy + `ee/server/mdm/android` → clean-room M6/M7 | `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/Android*`, `server/mdm/android/service/*`, `server/service/integrationtest/android/suite.go` (imports `ee/server/mdm/android`) |
| F19 | Account-based user enrollment (iOS/iPadOS) | A → C | M5 gates; M7 clean-room | `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/AppleBusinessManager*` |
| F20 | User account sync | A → C | M5 gates; M8 clean-room | `frontend/pages/hosts/details/DeviceUserPage/*`, `frontend/pages/hosts/details/cards/User/*` |
| F21 | Account creation & password sync | A → C | M5 gates; M8 clean-room | `server/service/users.go`, `server/service/invites.go`, `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/*`, `Sso` |
| F22 | Enforce disk encryption | A → C | M5 gates; M7 clean-room escrow/enforcement (FileVault/BitLocker/LUKS) | `server/service/appconfig.go`, `server/service/mdm.go`, `server/service/bitlocker_pin.go`, `frontend/pages/ManageControlsPage/OSSettings/cards/DiskEncryption/*` |
| F23 | Recovery lock passcodes | A → C | M5 gates; M7 clean-room rotation/escrow | `frontend/pages/ManageControlsPage/OSSettings/cards/Passwords/Passwords.tsx` (6), `cmd/fleet/cron.go` recovery-lock schedule, `server/service/mdm.go:695` |
| F24 | Enforce OS updates | A → C | M5 gates; M7 clean-room DDM/Windows update enforcement | `server/service/apple_mdm.go`, `server/service/client_profiles.go`, `frontend/pages/ManageControlsPage/OSUpdates/*` |
| F25 | Conditional access | A → C | M5 gates; **M6: removed Fleet-hosted relay/proxy defaults (self-hosted `microsoft_compliance_partner.proxy_uri` and `google_conditional_access.proxy_uri` required)**; M7 direct IdP adapters | `server/service/conditional_access_{google,microsoft,idp}*.go`, `frontend/pages/admin/IntegrationsPage/cards/ConditionalAccess/*`, `server/config/config.go:2379,2381` |
| F26 | Send lock and wipe commands | A → C | M5 gates; M7 clean-room MDM commands | `server/service/mdm.go`, `server/service/apple_mdm.go`, `frontend/pages/hosts/details/HostActionsDropdown/*`, `server/mdm/lifecycle/lifecycle.go` |
| F27 | Deploy certificates | A → C | M5 gates; M7 clean-room SCEP/ACME/NDES + `ee/` cert services removed | `server/mdm/apple/profile_processor.go` (imports `ee/server/service/{digicert,ejbca,scep}`), `server/service/certificates.go`, `server/service/handler.go` (imports `ee/scep`), `frontend/pages/ManageControlsPage/OSSettings/cards/Certificates/*` |
| F28 | Two-factor authentication | A → C | M5 gates; M8 clean-room TOTP (RFC 6238) | `server/service/sessions.go`, `server/service/users.go`, `server/service/smtp`/mail templates, `frontend/pages/admin/...` |
| F29 | Multi-tenancy | A → C | M5 gates; M8 clean-room scoping | `server/contexts/license/license.go`, `server/fleet/app.go`, `server/service/appconfig.go`, `pkg/spec/gitops.go` |
| F30 | AI governance | A → C | M5 gates; **M6: BYOK AI provider + env OpenAI-compatible provider**; M8 AI governance/session inventory | `server/service/mcp.go`, `frontend/pages/admin/OrgSettingsPage/cards/AiAndMcp/*`, `server/service/ai_provider.go` |
| F31 | AI sessions | A → C | M5 gates; M8 clean-room osquery tables/inventory | `cmd/osquery-perf/ai_sessions_test.go` (1); runtime code in `ee/` |
| F32 | Third-party orchestration | A → C | M5 gates; M8 clean-room ticket integrations | `frontend/pages/admin/IntegrationsPage/cards/ChangeManagement/*`, `frontend/pages/policies/ManagePoliciesPage/components/AutomationsModal/*`, `server/service/conditional_access_*` |
| F33 | Application deployment | B | **M6 complete:** bundled/self-hosted FMA catalog + Homebrew/WinGet/Linux ingesters; direct Apple VPP token/metadata handling; direct Android client defaults; no `fleetdm.com` defaults | `pkg/appcatalog/*`, `server/mdm/maintainedapps/sync.go`, `server/service/vpp.go`, `server/service/software_installers.go`, `server/mdm/apple/apple_apps/api.go`, `server/mdm/android/service/androidmgmt/*`, `frontend/pages/SoftwarePage/*` |
| F34 | Self-service application installation | B | **M6 complete:** self-service categories CRUD, installer/VPP self-service install flows, device categories endpoint, and self-hosted catalog | `server/service/categories.go`, `server/service/software_installers.go` (self-service install/install-all, token delivery), `frontend/pages/SoftwarePage/SoftwareLibrary/*`, `frontend/pages/SoftwarePage/SoftwareAddPage/*` |
| F35 | Private update registry | B | **M6 complete:** `pkg/updates` + `nooctl updates init/add/roots/timestamp/serve`; `NOOSPHERE_UPDATE_URL`/`NOOSPHERE_UPDATE_ROOT_KEYS`; no Fleet TUF default | `pkg/updates/*`, `cmd/nooctl/fleetctl/enterprise/updates.go`, `orbit/pkg/update/update.go`, `frontend/pages/admin/OrgSettingsPage/cards/FleetDesktop/*` |
| F36 | Control agent versions | B | **M6 complete:** self-hosted TUF channels/versions + `noosphered` update defaults from env; embedded Fleet root keys removed | `pkg/updates/*`, `orbit/pkg/update/update.go`, `cmd/noosphered/orbit.go`, `orbit/cmd/orbit/*`, `frontend/pages/admin/OrgSettingsPage/cards/Agents/Agents.tsx` |
| F37 | AI Profile Builder | B | **M6 complete:** `NOOSPHERE_AI_BASE_URL`/`_API_KEY`/`_MODEL` OpenAI-compatible client, keyless local gateways supported, no Fleet-hosted autofill default | `server/service/ai_provider.go`, `server/service/autofill_configuration_profiles.go`, `server/service/global_policies.go`, `pkg/profilegenerator/llm/openai_compatible.go`, `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/.../AIProfileGenerator/*` |

### Heuristic feature rollup (path-keyword based)

The rollup below maps the 2,329 gate lines to Section 5 features by file path/name heuristics. Gates in shared files (`server/service/appconfig.go`, `server/service/client.go`, `server/service/mdm.go`, `frontend/` shell) count toward multiple features; the authoritative exact path:line list is the per-file table in section 3 and `docs/spikes/premium-gates.txt`.

| Code | Pricing feature | Gate hits | Files | Representative files (hits) |
| --- | --- | ---: | ---: | --- |
| F01 | Fleets (Teams) | 448 | 34 | `frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tests.tsx` (227), `frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tsx` (59), `pkg/spec/gitops_test.go` (20), `cmd/fleetctl/fleetctl/generate_gitops.go` (20), `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tsx` (19), `frontend/components/LiveQuery/SelectTargets.tests.tsx` (17) |
| F02 | Labels (advanced) | 54 | 16 | `frontend/components/LiveQuery/SelectTargets.tests.tsx` (17), `server/service/labels.go` (6), `frontend/components/forms/fields/SelectTargetsDropdown/SelectTargetsDropdown.jsx` (4), `frontend/components/TargetLabelSelector/DropdownTargetLabelSelector.stories.tsx` (3), `frontend/components/TargetLabelSelector/labelScopes.tsx` (3), `frontend/pages/labels/NewLabelPage/NewLabelPage.tsx` (3) |
| F03 | Targeted device scoping | 54 | 16 | `frontend/components/LiveQuery/SelectTargets.tests.tsx` (17), `server/service/labels.go` (6), `frontend/components/forms/fields/SelectTargetsDropdown/SelectTargetsDropdown.jsx` (4), `frontend/components/TargetLabelSelector/DropdownTargetLabelSelector.stories.tsx` (3), `frontend/components/TargetLabelSelector/labelScopes.tsx` (3), `frontend/pages/labels/NewLabelPage/NewLabelPage.tsx` (3) |
| F04 | Report on groups of devices | 394 | 22 | `frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tests.tsx` (227), `frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tsx` (59), `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tsx` (19), `frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTable.tests.tsx` (18), `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tests.tsx` (11), `frontend/pages/policies/ManagePoliciesPage/ManagePoliciesPage.tsx` (10) |
| F05 | Role-based access control (RBAC) | 620 | 102 | `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tests.tsx` (80), `server/service/appconfig.go` (46), `cmd/fleetctl/fleetctl/gitops_test.go` (37), `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/helpers.tsx` (22), `frontend/pages/hosts/details/cards/HostSummary/HostSummary.tests.tsx` (21), `cmd/fleetctl/fleetctl/generate_gitops.go` (20) |
| F06 | Audit logging | 345 | 24 | `frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tests.tsx` (227), `frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tsx` (59), `server/datastore/mysql/statistics_test.go` (6), `frontend/pages/DashboardPage/cards/ActivityFeed/ActivityFeed.tests.tsx` (5), `frontend/pages/admin/OrgSettingsPage/cards/FleetDesktop/FleetDesktop.tests.tsx` (4), `frontend/pages/admin/OrgSettingsPage/cards/Advanced/Advanced.tsx` (4) |
| F07 | Custom tables | 74 | 16 | `frontend/pages/queries/edit/components/EditQueryForm/EditQueryForm.tests.tsx` (16), `frontend/pages/queries/edit/components/EditQueryForm/EditQueryForm.tsx` (11), `frontend/pages/queries/edit/components/SaveNewQueryModal/SaveNewQueryModal.tests.tsx` (10), `frontend/pages/queries/edit/components/SaveNewQueryModal/SaveNewQueryModal.tsx` (8), `frontend/pages/queries/ManageQueriesPage/components/QueriesTable/QueriesTable.tests.tsx` (7), `frontend/pages/queries/ManageQueriesPage/components/QueriesTable/QueriesTable.tsx` (4) |
| F08 | Device remediation | 291 | 36 | `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tests.tsx` (80), `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/helpers.tsx` (22), `frontend/pages/policies/edit/components/PolicyForm/PolicyForm.tests.tsx` (18), `frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTable.tests.tsx` (18), `frontend/pages/hosts/details/modals/MDMStatusModal/MDMStatusModal.tests.tsx` (17), `frontend/pages/hosts/details/HostDetailsPage/modals/RunScriptModal/RunScriptModal.tests.tsx` (13) |
| F09 | Incident response | 9 | 4 | `frontend/pages/SoftwarePage/components/modals/PreviewTicketModal/PreviewTicketModal.tsx` (3), `frontend/pages/policies/ManagePoliciesPage/components/AutomationsModal/components/OtherWorkflowsModal/ExampleTicket/ExampleTicket.tsx` (3), `frontend/pages/admin/IntegrationsPage/cards/ChangeManagement/ChangeManagement.tsx` (2), `frontend/pages/admin/IntegrationsPage/cards/ChangeManagement/ChangeManagement.tests.tsx` (1) |
| F10 | Maintenance windows | 2 | 1 | `frontend/pages/admin/IntegrationsPage/cards/Calendars/Calendars.tsx` (2) |
| F11 | Vulnerability scores (CVSS) | 45 | 15 | `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnerabilityDetailsPage.tsx` (5), `frontend/pages/SoftwarePage/SoftwareVulnerabilities/SoftwareVulnerabilitiesTable/SoftwareVulnerabilitiesTable.tsx` (5), `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnOSVersions/SoftwareVulnOSVersions.tsx` (4), `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnSoftwareVersions/SoftwareVulnSoftwareVersions.tsx` (4), `frontend/pages/SoftwarePage/components/tables/SoftwareVulnerabilitiesTable/SoftwareVulnerabilitiesTable.tsx` (4), `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnSummary/SoftwareVulnSummary.tsx` (4) |
| F12 | CISA KEVs | 0 | 0 | — (no direct gate site; `ee/`-backed upstream) |
| F13 | Munki compatibility + visibility | 30 | 2 | `frontend/pages/hosts/details/cards/Software/HostSoftware.tests.tsx` (17), `frontend/pages/hosts/details/cards/Software/HostSoftware.tsx` (13) |
| F14 | Human-endpoint mapping (IdP groups) | 41 | 12 | `frontend/pages/hosts/details/DeviceUserPage/DeviceUserPage.tsx` (11), `server/service/conditional_access_idp_test.go` (9), `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/components/EndUserAuthSection/EndUserAuthSection.tests.tsx` (4), `frontend/pages/hosts/details/cards/User/components/UpdateEndUserModal/UpdateEndUserModal.tsx` (3), `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/IdentityProviders.tsx` (3), `server/service/invites_test.go` (2) |
| F15 | Automatic user creation (JIT, SCIM) | 5 | 3 | `server/service/invites_test.go` (2), `frontend/pages/admin/IntegrationsPage/cards/AccountProvisioning/AccountProvisioning.tsx` (2), `server/service/invites.go` (1) |
| F16 | MDM migration | 159 | 20 | `server/service/appconfig.go` (46), `server/service/windows_mdm_profiles_test.go` (21), `server/service/client.go` (19), `server/service/mdm.go` (18), `server/service/hosts.go` (16), `server/service/apple_mdm.go` (10) |
| F17 | Zero-touch setup | 222 | 38 | `server/service/appconfig.go` (46), `server/service/windows_mdm_profiles_test.go` (21), `server/service/client.go` (19), `server/service/mdm.go` (18), `server/service/hosts.go` (16), `server/service/apple_mdm.go` (10) |
| F18 | Fully-managed Android | 183 | 27 | `server/service/appconfig.go` (46), `server/service/windows_mdm_profiles_test.go` (21), `server/service/client.go` (19), `server/service/mdm.go` (18), `server/service/hosts.go` (16), `server/service/apple_mdm.go` (10) |
| F19 | Account-based user enrollment (iOS/iPadOS) | 8 | 3 | `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/AppleBusinessManagerPage/AppleBusinessManagerPage.tsx` (4), `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/AppleBusinessManagerSection/AppleBusinessManagerSection.tsx` (3), `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/AppleBusinessManagerPage/AppleBusinessManagerPage.tests.tsx` (1) |
| F20 | User account sync | 14 | 2 | `frontend/pages/hosts/details/DeviceUserPage/DeviceUserPage.tsx` (11), `frontend/pages/hosts/details/cards/User/components/UpdateEndUserModal/UpdateEndUserModal.tsx` (3) |
| F21 | Account creation & password sync | 50 | 19 | `server/service/conditional_access_idp_test.go` (9), `frontend/pages/admin/ManageUsersPage/helpers/userManagementHelpers.tests.ts` (4), `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/components/EndUserAuthSection/EndUserAuthSection.tests.tsx` (4), `server/service/users.go` (3), `server/mdm/apple/profile_processor_test.go` (3), `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/IdentityProviders.tsx` (3) |
| F22 | Enforce disk encryption | 162 | 21 | `server/service/appconfig.go` (46), `server/service/windows_mdm_profiles_test.go` (21), `server/service/client.go` (19), `server/service/mdm.go` (18), `server/service/hosts.go` (16), `server/service/apple_mdm.go` (10) |
| F23 | Recovery lock passcodes | 7 | 2 | `frontend/pages/ManageControlsPage/OSSettings/cards/Passwords/Passwords.tsx` (6), `frontend/pages/ManageControlsPage/OSSettings/cards/Passwords/Passwords.tests.tsx` (1) |
| F24 | Enforce OS updates | 166 | 24 | `server/service/appconfig.go` (46), `server/service/windows_mdm_profiles_test.go` (21), `server/service/client.go` (19), `server/service/mdm.go` (18), `server/service/hosts.go` (16), `server/service/apple_mdm.go` (10) |
| F25 | Conditional access | 644 | 89 | `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tests.tsx` (80), `server/service/apple_mdm_test.go` (74), `server/service/appconfig.go` (46), `server/service/mdm_test.go` (46), `frontend/pages/admin/IntegrationsPage/cards/ConditionalAccess/ConditionalAccess.tests.tsx` (28), `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/helpers.tsx` (22) |
| F26 | Send lock and wipe commands | 642 | 85 | `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tests.tsx` (80), `server/service/apple_mdm_test.go` (74), `server/service/appconfig.go` (46), `server/service/mdm_test.go` (46), `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/helpers.tsx` (22), `frontend/pages/hosts/details/cards/HostSummary/HostSummary.tests.tsx` (21) |
| F27 | Deploy certificates | 181 | 28 | `server/service/appconfig.go` (46), `server/service/windows_mdm_profiles_test.go` (21), `server/service/client.go` (19), `server/service/mdm.go` (18), `server/service/hosts.go` (16), `server/service/apple_mdm.go` (10) |
| F28 | Two-factor authentication | 26 | 11 | `frontend/pages/admin/ManageUsersPage/helpers/userManagementHelpers.tests.ts` (4), `server/mdm/apple/profile_processor_test.go` (3), `frontend/pages/admin/IntegrationsPage/cards/Sso/Sso.tests.tsx` (3), `server/service/users.go` (3), `frontend/pages/admin/ManageUsersPage/helpers/userManagementHelpers.ts` (3), `frontend/pages/admin/OrgSettingsPage/cards/Smtp/Smtp.tsx` (2) |
| F29 | Multi-tenancy | 622 | 131 | `server/service/appconfig_test.go` (72), `server/service/appconfig.go` (46), `server/service/script_variables_test.go` (30), `server/service/hosts_test.go` (26), `server/service/orbit_test.go` (20), `cmd/fleetctl/fleetctl/generate_gitops.go` (20) |
| F30 | AI governance | 7 | 4 | `frontend/pages/admin/OrgSettingsPage/cards/AiAndMcp/AiAndMcp.tests.tsx` (3), `frontend/pages/admin/OrgSettingsPage/cards/AiAndMcp/AiAndMcp.tsx` (2), `server/service/mcp.go` (1), `server/service/mcp_test.go` (1) |
| F31 | AI sessions | 1 | 1 | `cmd/osquery-perf/ai_sessions_test.go` (1) |
| F32 | Third-party orchestration | 9 | 4 | `frontend/pages/SoftwarePage/components/modals/PreviewTicketModal/PreviewTicketModal.tsx` (3), `frontend/pages/policies/ManagePoliciesPage/components/AutomationsModal/components/OtherWorkflowsModal/ExampleTicket/ExampleTicket.tsx` (3), `frontend/pages/admin/IntegrationsPage/cards/ChangeManagement/ChangeManagement.tsx` (2), `frontend/pages/admin/IntegrationsPage/cards/ChangeManagement/ChangeManagement.tests.tsx` (1) |
| F33 | Application deployment | 198 | 57 | `frontend/pages/SoftwarePage/SoftwarePage.tsx` (12), `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/SoftwareSummaryCard/SoftwareSummaryCard.tests.tsx` (9), `frontend/pages/SoftwarePage/SoftwarePage.tests.tsx` (9), `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareAppStore/SoftwareAppStoreVpp/SoftwareAppStoreVpp.tests.tsx` (9), `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/SoftwareSummaryCard/SoftwareSummaryCard.tsx` (8), `server/service/software_installers_test.go` (6) |
| F34 | Self-service application installation | 32 | 10 | `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareAppStore/SoftwareAppStoreVpp/SoftwareAppStoreVpp.tests.tsx` (9), `frontend/pages/SoftwarePage/SoftwareLibrary/SoftwareLibrarySettingsPage/SoftwareLibrarySettingsPage.tsx` (5), `frontend/pages/SoftwarePage/SoftwareLibrary/SoftwareLibrarySettingsPage/sections/SelfServiceCategoriesSection/SelfServiceCategoriesSection.tests.tsx` (4), `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/VppPage/VppPage.tsx` (4), `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareAppStore/SoftwareAppStoreVpp/SoftwareAppStoreVpp.tsx` (3), `frontend/pages/SoftwarePage/SoftwareLibrary/SoftwareLibrarySettingsPage/sections/PatchDeadlineSection/PatchDeadlineSection.tests.tsx` (2) |
| F35 | Private update registry | 8 | 3 | `frontend/pages/admin/OrgSettingsPage/cards/FleetDesktop/FleetDesktop.tests.tsx` (4), `frontend/pages/admin/OrgSettingsPage/cards/Agents/Agents.tsx` (2), `frontend/pages/admin/OrgSettingsPage/cards/FleetDesktop/FleetDesktop.tsx` (2) |
| F36 | Control agent versions | 8 | 3 | `frontend/pages/admin/OrgSettingsPage/cards/FleetDesktop/FleetDesktop.tests.tsx` (4), `frontend/pages/admin/OrgSettingsPage/cards/Agents/Agents.tsx` (2), `frontend/pages/admin/OrgSettingsPage/cards/FleetDesktop/FleetDesktop.tsx` (2) |
| F37 | AI Profile Builder | 29 | 5 | `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ProfileFormPage/components/AIProfileGenerator/AIProfileGenerator.tests.tsx` (11), `server/service/autofill_configuration_profiles_test.go` (9), `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ProfileFormPage/components/AIProfileGenerator/AIProfileGenerator.tsx` (6), `server/service/autofill_configuration_profiles.go` (2), `server/service/integration_mdm_autofill_profiles_test.go` (1) |

## 3. Exhaustive Per-File Gate Inventory (420 files, 2,329 lines)

Columns: total gate hits, per-token counts, mapped feature(s), and every line number with a gate token. This table is generated from `docs/spikes/premium-gates.txt`; raw file:line:content evidence is committed there verbatim.

| File | Hits | IsPremium | TierPremium | isPremiumTier | Mapped feature(s) | Lines |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `.claude/README.md` | 1 | 0 | 0 | 1 | docs/guidance | 207 |
| `.claude/rules/fleet-frontend.md` | 1 | 0 | 0 | 1 | docs/guidance | 70 |
| `.claude/skills/command-palette/SKILL.md` | 2 | 0 | 0 | 2 | docs/guidance | 22, 28 |
| `.claude/skills/tier-modes/SKILL.md` | 6 | 0 | 0 | 6 | docs/guidance | 3, 16, 18, 20, 28, 36 |
| `cmd/fleet/cron.go` | 2 | 2 | 0 | 0 | F29 Multi-tenancy | 307, 343 |
| `cmd/fleet/cron_registration.go` | 2 | 2 | 0 | 0 | F29 Multi-tenancy | 97, 378 |
| `cmd/fleet/logging.go` | 1 | 1 | 0 | 0 | F06 Audit logging | 84 |
| `cmd/fleet/logging_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 12 |
| `cmd/fleet/serve.go` | 5 | 5 | 0 | 0 | F29 Multi-tenancy | 209, 627, 854, 998, 1060 |
| `cmd/fleet/serve_test.go` | 9 | 1 | 8 | 0 | F29 Multi-tenancy | 184, 222, 276, 403, 648, 948, 1025, 1079, 1751 |
| `cmd/fleet/vuln_process.go` | 1 | 1 | 0 | 0 | F11 Vulnerability scores (CVSS) | 51 |
| `cmd/fleetctl/fleetctl/api_test.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC) | 20 |
| `cmd/fleetctl/fleetctl/apply_deprecated_test.go` | 3 | 0 | 3 | 0 | F05 Role-based access control (RBAC) | 76, 594, 2617 |
| `cmd/fleetctl/fleetctl/apply_test.go` | 6 | 0 | 6 | 0 | F05 Role-based access control (RBAC) | 131, 643, 1274, 2065, 4448, 4551 |
| `cmd/fleetctl/fleetctl/generate_gitops.go` | 20 | 20 | 0 | 0 | F05 Role-based access control (RBAC), F01 Fleets (Teams), F29 Multi-tenancy | 445, 461, 475, 617, 644, 1040, 1172, 1218, 1299, 1602, 1736, 1770, 1838, 2216, 2290, 2293, 2296, 2299, 2349, 2619 |
| `cmd/fleetctl/fleetctl/get_test.go` | 13 | 0 | 13 | 0 | F05 Role-based access control (RBAC) | 178, 183, 332, 367, 1005, 1458, 1529, 1766, 1893, 1946, 2511, 2527, 2649 |
| `cmd/fleetctl/fleetctl/gitops.go` | 9 | 9 | 0 | 0 | F05 Role-based access control (RBAC) | 186, 284, 389, 406, 528, 583, 738, 889, 1163 |
| `cmd/fleetctl/fleetctl/gitops_test.go` | 37 | 0 | 37 | 0 | F05 Role-based access control (RBAC) | 525, 862, 1193, 1515, 1616, 1863, 1989, 2200, 2418, 2703, 3096, 3459, 7728, 8128, 8149, 8459, 8689, 9012, 9163, 9291, 9392, 9441, 9482, 9656, 9729, 9744, 9758, 9773, 9803, 9818, 9833, 9860, 10042, 10111, 10642, 10765, 10909 |
| `cmd/fleetctl/fleetctl/hosts_test.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC) | 192 |
| `cmd/fleetctl/fleetctl/mdm_test.go` | 2 | 0 | 2 | 0 | F05 Role-based access control (RBAC), F26 Send lock and wipe commands, F25 Conditional access | 192, 1729 |
| `cmd/fleetctl/fleetctl/package_fleet_name_test.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC) | 25 |
| `cmd/fleetctl/fleetctl/scripts_test.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC), F08 Device remediation | 27 |
| `cmd/fleetctl/fleetctl/sso_warning_test.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC), F21 Account creation & password sync, F28 Two-factor authentication | 24 |
| `cmd/fleetctl/fleetctl/testing_utils/testing_utils.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC) | 351 |
| `cmd/fleetctl/fleetctl/user.go` | 1 | 1 | 0 | 0 | F05 Role-based access control (RBAC) | 141 |
| `cmd/fleetctl/integrationtest/gitops/gitops_enterprise_integration_test.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC) | 116 |
| `cmd/fleetctl/integrationtest/gitops/starter_library_integration_enterprise_test.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC) | 48 |
| `cmd/fleetctl/integrationtest/package/package_test.go` | 1 | 0 | 1 | 0 | F05 Role-based access control (RBAC) | 70 |
| `cmd/osquery-perf/ai_sessions_test.go` | 1 | 0 | 1 | 0 | F31 AI sessions | 26 |
| `frontend/components/App/App.tsx` | 6 | 0 | 0 | 6 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 113, 155, 212, 226, 229, 240 |
| `frontend/components/CommandPalette/CommandPalette.tests.tsx` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC) | 60, 93, 645 |
| `frontend/components/CommandPalette/CommandPalette.tsx` | 6 | 0 | 0 | 6 | F05 Role-based access control (RBAC) | 103, 277, 460, 499, 993, 1028 |
| `frontend/components/CommandPalette/components/PolicyPicker.tsx` | 3 | 0 | 0 | 3 | F08 Device remediation, F05 Role-based access control (RBAC) | 24, 34, 94 |
| `frontend/components/CommandPalette/groups/automations.ts` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC) | 17, 70 |
| `frontend/components/CommandPalette/groups/commands.ts` | 4 | 0 | 0 | 4 | F05 Role-based access control (RBAC) | 21, 85, 229, 507 |
| `frontend/components/CommandPalette/groups/controls.ts` | 6 | 0 | 0 | 6 | F05 Role-based access control (RBAC) | 14, 28, 63, 92, 118, 137 |
| `frontend/components/CommandPalette/groups/derivations.ts` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC) | 41, 64 |
| `frontend/components/CommandPalette/groups/mdm.ts` | 4 | 0 | 0 | 4 | F05 Role-based access control (RBAC), F26 Send lock and wipe commands, F25 Conditional access | 13, 66, 157, 215 |
| `frontend/components/CommandPalette/groups/pages.ts` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC) | 14, 58 |
| `frontend/components/CommandPalette/groups/settings.ts` | 7 | 0 | 0 | 7 | F05 Role-based access control (RBAC) | 6, 130, 165, 176, 215, 232, 262 |
| `frontend/components/CommandPalette/groups/software.ts` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC) | 11, 76 |
| `frontend/components/CommandPalette/helpers.tests.ts` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC) | 42, 800, 806 |
| `frontend/components/CommandPalette/helpers.ts` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC) | 76, 461 |
| `frontend/components/LiveQuery/SelectTargets.tests.tsx` | 17 | 0 | 0 | 17 | F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 70, 96, 122, 149, 186, 212, 248, 274, 302, 336, 363, 390, 418, 452, 484, 520, 614 |
| `frontend/components/LiveQuery/SelectTargets.tsx` | 2 | 0 | 0 | 2 | F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 130, 159 |
| `frontend/components/MainContent/MainContent.tests.tsx` | 7 | 0 | 0 | 7 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 26, 33, 96, 105, 109, 115, 158 |
| `frontend/components/MainContent/MainContent.tsx` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 103, 133 |
| `frontend/components/TargetLabelSelector/DropdownTargetLabelSelector.stories.tsx` | 3 | 0 | 0 | 3 | F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 20, 24, 28 |
| `frontend/components/TargetLabelSelector/labelScopes.tsx` | 3 | 0 | 0 | 3 | F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 19, 26, 44 |
| `frontend/components/forms/fields/SelectTargetsDropdown/SelectTargetsDropdown.jsx` | 4 | 0 | 0 | 4 | F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 27, 210, 216, 260 |
| `frontend/components/forms/fields/SelectTargetsDropdown/SelectTargetsMenu/SelectTargetsMenu.jsx` | 2 | 0 | 0 | 2 | F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 20, 118 |
| `frontend/components/top_nav/SiteTopNav/SiteTopNav.tests.tsx` | 9 | 0 | 0 | 9 | F29 Multi-tenancy | 31, 58, 88, 118, 145, 175, 205, 235, 265 |
| `frontend/components/top_nav/UserMenu/UserMenu.tests.tsx` | 5 | 0 | 0 | 5 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 16, 66, 117, 173, 220 |
| `frontend/components/top_nav/UserMenu/UserMenu.tsx` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 97, 163 |
| `frontend/context/app.tsx` | 5 | 0 | 0 | 5 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 173, 256, 337, 674, 751 |
| `frontend/docs/patterns.md` | 15 | 0 | 0 | 15 | docs/guidance | 488, 498, 499, 504, 511, 520, 585, 590, 591, 599, 663, 949, 954, 986, 1101 |
| `frontend/hooks/useTeamIdParam.hook.tests.tsx` | 1 | 0 | 0 | 1 | F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 17 |
| `frontend/hooks/useTeamIdParam.ts` | 2 | 0 | 0 | 2 | F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 379, 456 |
| `frontend/pages/AccountPage/AccountSidePanel/AccountSidePanel.tsx` | 3 | 0 | 0 | 3 | F29 Multi-tenancy | 38, 136, 181 |
| `frontend/pages/DashboardPage/DashboardPage.tsx` | 6 | 0 | 0 | 6 | F04 Report on groups of devices, F01 Fleets (Teams) | 95, 190, 417, 529, 625, 694 |
| `frontend/pages/DashboardPage/cards/ActivityFeed/ActivityFeed.tests.tsx` | 5 | 0 | 0 | 5 | F06 Audit logging, F04 Report on groups of devices, F01 Fleets (Teams) | 34, 56, 79, 101, 124 |
| `frontend/pages/DashboardPage/cards/ActivityFeed/ActivityFeed.tsx` | 3 | 0 | 0 | 3 | F06 Audit logging, F04 Report on groups of devices, F01 Fleets (Teams) | 75, 128, 558 |
| `frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tests.tsx` | 227 | 0 | 0 | 227 | F06 Audit logging, F04 Report on groups of devices, F01 Fleets (Teams) | 21, 36, 59, 71, 81, 89, 101, 116, 136, 160, 171, 182, 193, 205, 216, 228, 243, 254, 269, 288, 308, 322, 335, 345, 356, 366, 385, 397, 417, 436, 453, 467, 484, 499, 517, 539, 562, 588, 607, 634, 655, 680, 697, 714, 729, 748, 765, 782, 804, 818, 836, 853, 868, 884, 902, 927, 943, 961, 975, 990, 1006, 1018, 1029, 1046, 1064, 1081, 1108, 1138, 1157, 1172, 1191, 1209, 1226, 1243, 1260, 1281, 1300, 1319, 1339, 1360, 1377, 1422, 1432, 1454, 1473, 1492, 1509, 1524, 1541, 1556, 1570, 1584, 1603, 1622, 1638, 1658, 1675, 1697, 1723, 1835, 1853, 1869, 1886, 1903, 1921, 1941, 1960, 1979, 1999, 2016, 2036, 2057, 2077, 2093, 2115, 2138, 2160, 2176, 2191, 2212, 2238, 2254, 2280, 2305, 2323, 2341, 2357, 2374, 2390, 2407, 2427, 2461, 2478, 2496, 2513, 2534, 2551, 2572, 2589, 2614, 2631, 2652, 2669, 2692, 2713, 2732, 2748, 2765, 2781, 2797, 2814, 2830, 2846, 2862, 2879, 2896, 2912, 2930, 2948, 2966, 2986, 3007, 3025, 3043, 3061, 3070, 3083, 3096, 3114, 3127, 3143, 3159, 3175, 3191, 3207, 3225, 3239, 3255, 3271, 3289, 3305, 3319, 3337, 3353, 3368, 3384, 3398, 3409, 3420, 3435, 3448, 3463, 3479, 3501, 3516, 3531, 3544, 3559, 3570, 3581, 3594, 3611, 3621, 3633, 3654, 3681, 3707, 3727, 3748, 3768, 3794, 3826, 3845, 3858, 3871, 3884, 3900, 3917, 3938, 3953, 3974, 3988, 4007, 4024, 4041, 4059, 4075 |
| `frontend/pages/DashboardPage/cards/ActivityFeed/GlobalActivityItem/GlobalActivityItem.tsx` | 59 | 0 | 0 | 59 | F06 Audit logging, F04 Report on groups of devices, F01 Fleets (Teams) | 86, 92, 117, 122, 375, 382, 390, 394, 401, 409, 843, 858, 866, 881, 889, 890, 892, 907, 915, 930, 938, 939, 941, 947, 994, 1009, 1017, 1032, 1040, 1041, 1566, 1575, 1583, 1590, 1598, 1601, 2693, 2695, 2835, 2880, 2883, 2972, 2975, 2978, 2981, 2984, 2987, 2990, 3036, 3039, 3042, 3173, 3179, 3183, 3418, 3476, 3487, 3492, 3567 |
| `frontend/pages/DashboardPage/cards/ChartCard/ChartCard.tests.tsx` | 2 | 0 | 0 | 2 | F04 Report on groups of devices, F01 Fleets (Teams) | 271, 352 |
| `frontend/pages/DashboardPage/cards/ChartCard/ChartCard.tsx` | 2 | 0 | 0 | 2 | F04 Report on groups of devices, F01 Fleets (Teams) | 132, 160 |
| `frontend/pages/ManageControlsPage/ManageControlsPage.tests.tsx` | 2 | 0 | 0 | 2 | F29 Multi-tenancy | 25, 37 |
| `frontend/pages/ManageControlsPage/ManageControlsPage.tsx` | 4 | 0 | 0 | 4 | F29 Multi-tenancy | 96, 126, 131, 220 |
| `frontend/pages/ManageControlsPage/OSSettings/OSSettings.tests.tsx` | 1 | 0 | 0 | 1 | F29 Multi-tenancy | 30 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/Certificates/Certificates.tests.tsx` | 4 | 0 | 0 | 4 | F27 Deploy certificates | 51, 68, 88, 109 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/Certificates/Certificates.tsx` | 6 | 0 | 0 | 6 | F27 Deploy certificates | 58, 85, 98, 118, 142, 244 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ConfigurationProfiles.tests.tsx` | 4 | 0 | 0 | 4 | F29 Multi-tenancy | 171, 224, 279, 350 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ConfigurationProfiles.tsx` | 4 | 0 | 0 | 4 | F29 Multi-tenancy | 65, 79, 169, 370 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ProfileFormPage/ProfileFormPage.tests.tsx` | 9 | 0 | 0 | 9 | F29 Multi-tenancy | 113, 436, 505, 576, 625, 727, 763, 1024, 1212 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ProfileFormPage/ProfileFormPage.tsx` | 8 | 0 | 0 | 8 | F29 Multi-tenancy | 48, 69, 72, 121, 161, 220, 225, 238 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ProfileFormPage/components/AIProfileGenerator/AIProfileGenerator.tests.tsx` | 11 | 0 | 0 | 11 | F37 AI Profile Builder | 114, 119, 129, 141, 298, 623, 674, 682, 694, 699, 847 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ProfileFormPage/components/AIProfileGenerator/AIProfileGenerator.tsx` | 6 | 0 | 0 | 6 | F37 AI Profile Builder | 224, 239, 284, 352, 442, 454 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/ProfileFormPage/components/ProfileForm/ProfileForm.tsx` | 5 | 0 | 0 | 5 | F29 Multi-tenancy | 131, 150, 301, 454, 618 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/components/ConfigProfileStatusModal/ConfigProfileStatusModal.stories.tsx` | 1 | 0 | 0 | 1 | F29 Multi-tenancy | 53 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/ConfigurationProfiles/components/DeleteProfileModal/DeleteProfileModal.tsx` | 4 | 0 | 0 | 4 | F29 Multi-tenancy | 21, 22, 36, 38 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/DiskEncryption/DiskEncryption.tests.tsx` | 4 | 0 | 0 | 4 | F22 Enforce disk encryption | 72, 80, 91, 143 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/DiskEncryption/DiskEncryption.tsx` | 2 | 0 | 0 | 2 | F22 Enforce disk encryption | 109, 481 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/HostNameTemplate/HostNameTemplate.tests.tsx` | 11 | 0 | 0 | 11 | F29 Multi-tenancy | 42, 62, 82, 106, 154, 204, 244, 304, 338, 370, 399 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/HostNameTemplate/HostNameTemplate.tsx` | 3 | 0 | 0 | 3 | F29 Multi-tenancy | 37, 57, 132 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/Passwords/Passwords.tests.tsx` | 1 | 0 | 0 | 1 | F23 Recovery lock passcodes | 20 |
| `frontend/pages/ManageControlsPage/OSSettings/cards/Passwords/Passwords.tsx` | 6 | 0 | 0 | 6 | F23 Recovery lock passcodes | 49, 144, 145, 146, 158, 159 |
| `frontend/pages/ManageControlsPage/OSUpdates/OSUpdates.tsx` | 2 | 0 | 0 | 2 | F24 Enforce OS updates | 54, 92 |
| `frontend/pages/ManageControlsPage/OSUpdates/components/AppleOSTargetForm/AppleOSTargetForm.tests.tsx` | 2 | 0 | 0 | 2 | F24 Enforce OS updates | 823, 829 |
| `frontend/pages/ManageControlsPage/OSUpdates/components/AppleOSTargetForm/AppleOSTargetForm.tsx` | 2 | 0 | 0 | 2 | F24 Enforce OS updates | 201, 395 |
| `frontend/pages/ManageControlsPage/OSUpdates/components/WindowsTargetForm/WindowsTargetForm.tests.tsx` | 2 | 0 | 0 | 2 | F24 Enforce OS updates | 10, 13 |
| `frontend/pages/ManageControlsPage/OSUpdates/components/WindowsTargetForm/WindowsTargetForm.tsx` | 2 | 0 | 0 | 2 | F24 Enforce OS updates | 114, 199 |
| `frontend/pages/ManageControlsPage/Scripts/cards/ScriptLibrary/ScriptLibrary.tsx` | 2 | 0 | 0 | 2 | F08 Device remediation | 48, 103 |
| `frontend/pages/ManageControlsPage/Scripts/components/RerunScriptModal/RerunScriptModal.tsx` | 4 | 0 | 0 | 4 | F08 Device remediation | 16, 17, 29, 31 |
| `frontend/pages/ManageControlsPage/SetupExperience/SetupExperience.tsx` | 2 | 0 | 0 | 2 | F17 Zero-touch setup | 27, 30 |
| `frontend/pages/ManageControlsPage/Variables/Variables.tsx` | 2 | 0 | 0 | 2 | F29 Multi-tenancy | 26, 49 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareAppStore/SoftwareAppStoreAndroid/SoftwareAppStoreAndroid.tests.tsx` | 6 | 0 | 0 | 6 | F33 Application deployment, F18 Fully-managed Android | 24, 47, 84, 123, 159, 203 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareAppStore/SoftwareAppStoreAndroid/SoftwareAppStoreAndroid.tsx` | 3 | 0 | 0 | 3 | F33 Application deployment, F18 Fully-managed Android | 58, 77, 128 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareAppStore/SoftwareAppStoreMsStore/SoftwareAppStoreMsStore.tsx` | 3 | 0 | 0 | 3 | F33 Application deployment | 31, 47, 90 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareAppStore/SoftwareAppStoreVpp/SoftwareAppStoreVpp.tests.tsx` | 9 | 0 | 0 | 9 | F33 Application deployment, F34 Self-service application installation | 76, 103, 134, 169, 213, 253, 293, 330, 387 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareAppStore/SoftwareAppStoreVpp/SoftwareAppStoreVpp.tsx` | 3 | 0 | 0 | 3 | F33 Application deployment, F34 Self-service application installation | 167, 209, 298 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareCustomPackage/SoftwareCustomPackage.tsx` | 3 | 0 | 0 | 3 | F33 Application deployment | 61, 88, 206 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareFleetMaintained/FleetMaintainedAppDetailsPage/FleetMaintainedAppDetailsPage.tests.tsx` | 4 | 0 | 0 | 4 | F33 Application deployment | 29, 77, 122, 158 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareFleetMaintained/FleetMaintainedAppDetailsPage/FleetMaintainedAppDetailsPage.tsx` | 3 | 0 | 0 | 3 | F33 Application deployment | 133, 151, 256 |
| `frontend/pages/SoftwarePage/SoftwareAddPage/SoftwareFleetMaintained/SoftwareFleetMaintained.tsx` | 2 | 0 | 0 | 2 | F33 Application deployment | 54, 106 |
| `frontend/pages/SoftwarePage/SoftwareLibrary/SoftwareLibrarySettingsPage/SoftwareLibrarySettingsPage.tests.tsx` | 2 | 0 | 0 | 2 | F33 Application deployment, F34 Self-service application installation | 16, 50 |
| `frontend/pages/SoftwarePage/SoftwareLibrary/SoftwareLibrarySettingsPage/SoftwareLibrarySettingsPage.tsx` | 5 | 0 | 0 | 5 | F33 Application deployment, F34 Self-service application installation | 36, 80, 87, 100, 118 |
| `frontend/pages/SoftwarePage/SoftwareLibrary/SoftwareLibrarySettingsPage/sections/PatchDeadlineSection/PatchDeadlineSection.tests.tsx` | 2 | 0 | 0 | 2 | F33 Application deployment, F34 Self-service application installation | 86, 95 |
| `frontend/pages/SoftwarePage/SoftwareLibrary/SoftwareLibrarySettingsPage/sections/SelfServiceCategoriesSection/SelfServiceCategoriesSection.tests.tsx` | 4 | 0 | 0 | 4 | F33 Application deployment, F34 Self-service application installation | 96, 150, 195, 678 |
| `frontend/pages/SoftwarePage/SoftwareOSDetailsPage/SoftwareOSDetailsPage.tsx` | 2 | 0 | 0 | 2 | F33 Application deployment | 151, 243 |
| `frontend/pages/SoftwarePage/SoftwarePage.tests.tsx` | 9 | 0 | 0 | 9 | F33 Application deployment | 190, 194, 207, 211, 240, 310, 328, 346, 358 |
| `frontend/pages/SoftwarePage/SoftwarePage.tsx` | 12 | 0 | 0 | 12 | F33 Application deployment | 186, 218, 375, 377, 382, 392, 420, 472, 542, 577, 618, 619 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/AddPackageModal/AddPackageModal.tests.tsx` | 1 | 0 | 0 | 1 | F33 Application deployment | 25 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/AddVersionModal/AddVersionModal.tests.tsx` | 1 | 0 | 0 | 1 | F33 Application deployment | 40 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/EditAutoUpdateConfigModal/EditAutoUpdateConfigModal.tests.tsx` | 1 | 0 | 0 | 1 | F33 Application deployment | 63 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/EditConfigurationModal/EditConfigurationModal.tests.tsx` | 2 | 0 | 0 | 2 | F33 Application deployment | 74, 101 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/EditIconModal/EditIconModal.tests.tsx` | 2 | 0 | 0 | 2 | F33 Application deployment | 50, 74 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/EditVersionModal/EditVersionModal.tests.tsx` | 1 | 0 | 0 | 1 | F33 Application deployment | 48 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/SoftwareSummaryCard/SoftwareSummaryCard.tests.tsx` | 9 | 0 | 0 | 9 | F33 Application deployment | 65, 68, 187, 437, 504, 546, 622, 664, 1135 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/SoftwareSummaryCard/SoftwareSummaryCard.tsx` | 8 | 0 | 0 | 8 | F33 Application deployment | 89, 367, 373, 377, 379, 388, 391, 452 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/SoftwareTitleDetailsPage.tests.tsx` | 1 | 0 | 0 | 1 | F33 Application deployment | 34 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/SoftwareTitleDetailsPage.tsx` | 5 | 0 | 0 | 5 | F33 Application deployment | 115, 228, 238, 343, 1080 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/VersionFormFields/VersionFormFields.tests.tsx` | 4 | 0 | 0 | 4 | F33 Application deployment | 43, 54, 69, 88 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/VersionsModal/VersionsModal.tests.tsx` | 1 | 0 | 0 | 1 | F33 Application deployment | 51 |
| `frontend/pages/SoftwarePage/SoftwareTitleDetailsPage/perItemUrls.tests.tsx` | 1 | 0 | 0 | 1 | F33 Application deployment | 81 |
| `frontend/pages/SoftwarePage/SoftwareVersionDetailsPage/SoftwareVersionDetailsPage.tsx` | 2 | 0 | 0 | 2 | F33 Application deployment | 72, 166 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilities/SoftwareVulnerabilitiesTable/SoftwareVulnerabilitiesTable.tests.tsx` | 2 | 0 | 0 | 2 | F11 Vulnerability scores (CVSS), F33 Application deployment | 266, 300 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilities/SoftwareVulnerabilitiesTable/SoftwareVulnerabilitiesTable.tsx` | 5 | 0 | 0 | 5 | F11 Vulnerability scores (CVSS), F33 Application deployment | 70, 151, 160, 241, 260 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilities/SoftwareVulnerabilitiesTable/VulnerabilitiesTableConfig.tsx` | 2 | 0 | 0 | 2 | F11 Vulnerability scores (CVSS), F33 Application deployment | 64, 279 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilities/SoftwareVulnerabilitiesTable/helpers.ts` | 3 | 0 | 0 | 3 | F11 Vulnerability scores (CVSS), F33 Application deployment | 2, 14, 19 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnOSVersions/SoftwareVulnOSVersions.tsx` | 4 | 0 | 0 | 4 | F11 Vulnerability scores (CVSS), F33 Application deployment | 27, 34, 39, 40 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnOSVersions/SwVulnOSTableConfig.tsx` | 2 | 0 | 0 | 2 | F11 Vulnerability scores (CVSS), F33 Application deployment | 25, 111 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnSoftwareVersions/SoftwareVulnSoftwareVersions.tsx` | 4 | 0 | 0 | 4 | F11 Vulnerability scores (CVSS), F33 Application deployment | 26, 33, 38, 39 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnSoftwareVersions/SwVulnSwTableConfig.tsx` | 2 | 0 | 0 | 2 | F11 Vulnerability scores (CVSS), F33 Application deployment | 28, 116 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnSummary/SoftwareVulnSummary.tests.tsx` | 2 | 0 | 0 | 2 | F11 Vulnerability scores (CVSS), F33 Application deployment | 18, 34 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnSummary/SoftwareVulnSummary.tsx` | 4 | 0 | 0 | 4 | F11 Vulnerability scores (CVSS), F33 Application deployment | 20, 26, 57, 61 |
| `frontend/pages/SoftwarePage/SoftwareVulnerabilityDetailsPage/SoftwareVulnerabilityDetailsPage.tsx` | 5 | 0 | 0 | 5 | F11 Vulnerability scores (CVSS), F33 Application deployment | 44, 101, 107, 116, 130 |
| `frontend/pages/SoftwarePage/components/forms/PackageForm/PackageForm.tests.tsx` | 2 | 0 | 0 | 2 | F33 Application deployment | 35, 276 |
| `frontend/pages/SoftwarePage/components/forms/SoftwareVppForm/SoftwareVppForm.tests.tsx` | 1 | 0 | 0 | 1 | F33 Application deployment, F34 Self-service application installation | 87 |
| `frontend/pages/SoftwarePage/components/modals/PreviewTicketModal/PreviewTicketModal.tsx` | 3 | 0 | 0 | 3 | F33 Application deployment, F32 Third-party orchestration, F09 Incident response | 25, 29, 35 |
| `frontend/pages/SoftwarePage/components/modals/SoftwareFiltersModal/SoftwareFiltersModal.tests.tsx` | 4 | 0 | 0 | 4 | F33 Application deployment | 27, 38, 420, 502 |
| `frontend/pages/SoftwarePage/components/modals/SoftwareFiltersModal/SoftwareFiltersModal.tsx` | 4 | 0 | 0 | 4 | F33 Application deployment | 29, 47, 178, 195 |
| `frontend/pages/SoftwarePage/components/tables/SoftwareVulnerabilitiesTable/EmptyVulnerabilitiesTable/EmptyVulnerabilitiesTable.tsx` | 3 | 0 | 0 | 3 | F11 Vulnerability scores (CVSS), F33 Application deployment | 9, 54, 93 |
| `frontend/pages/SoftwarePage/components/tables/SoftwareVulnerabilitiesTable/SoftwareVulnerabilitiesTable.tsx` | 4 | 0 | 0 | 4 | F11 Vulnerability scores (CVSS), F33 Application deployment | 90, 110, 111, 123 |
| `frontend/pages/SoftwarePage/components/tables/SoftwareVulnerabilitiesTable/SoftwareVulnerabilitiesTableConfig.tsx` | 2 | 0 | 0 | 2 | F11 Vulnerability scores (CVSS), F33 Application deployment | 49, 232 |
| `frontend/pages/admin/AdminWrapper.tests.tsx` | 7 | 0 | 0 | 7 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 20, 43, 66, 88, 110, 132, 154 |
| `frontend/pages/admin/AdminWrapper.tsx` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 33, 53 |
| `frontend/pages/admin/IntegrationsPage/IntegrationsPage.tsx` | 2 | 0 | 0 | 2 | F29 Multi-tenancy | 29, 109 |
| `frontend/pages/admin/IntegrationsPage/cards/AccountProvisioning/AccountProvisioning.tsx` | 2 | 0 | 0 | 2 | F15 Automatic user creation (JIT, SCIM), F21 Account creation & password sync, F14 Human-endpoint mapping (IdP groups) | 22, 158 |
| `frontend/pages/admin/IntegrationsPage/cards/Calendars/Calendars.tsx` | 2 | 0 | 0 | 2 | F10 Maintenance windows | 81, 156 |
| `frontend/pages/admin/IntegrationsPage/cards/CertificateAuthorities/CertificateAuthorities.tests.tsx` | 1 | 0 | 0 | 1 | F27 Deploy certificates | 38 |
| `frontend/pages/admin/IntegrationsPage/cards/CertificateAuthorities/CertificateAuthorities.tsx` | 2 | 0 | 0 | 2 | F27 Deploy certificates | 26, 90 |
| `frontend/pages/admin/IntegrationsPage/cards/ChangeManagement/ChangeManagement.tests.tsx` | 1 | 0 | 0 | 1 | F32 Third-party orchestration, F09 Incident response | 44 |
| `frontend/pages/admin/IntegrationsPage/cards/ChangeManagement/ChangeManagement.tsx` | 2 | 0 | 0 | 2 | F32 Third-party orchestration, F09 Incident response | 92, 94 |
| `frontend/pages/admin/IntegrationsPage/cards/ConditionalAccess/ConditionalAccess.stories.tsx` | 5 | 0 | 0 | 5 | F25 Conditional access | 43, 75, 107, 141, 175 |
| `frontend/pages/admin/IntegrationsPage/cards/ConditionalAccess/ConditionalAccess.tests.tsx` | 28 | 0 | 0 | 28 | F25 Conditional access | 140, 195, 225, 252, 287, 328, 397, 457, 483, 545, 586, 621, 651, 689, 734, 797, 864, 877, 904, 939, 979, 1043, 1058, 1098, 1115, 1137, 1220, 1266 |
| `frontend/pages/admin/IntegrationsPage/cards/ConditionalAccess/ConditionalAccess.tsx` | 3 | 0 | 0 | 3 | F25 Conditional access | 249, 282, 417 |
| `frontend/pages/admin/IntegrationsPage/cards/ConditionalAccess/components/OktaConditionalAccessModal/OktaConditionalAccessModal.tests.tsx` | 1 | 0 | 0 | 1 | F25 Conditional access | 44 |
| `frontend/pages/admin/IntegrationsPage/cards/ConditionalAccess/components/OktaProfilesModal/OktaProfilesModal.tests.tsx` | 1 | 0 | 0 | 1 | F25 Conditional access | 52 |
| `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/IdentityProviders.tests.tsx` | 1 | 0 | 0 | 1 | F14 Human-endpoint mapping (IdP groups), F21 Account creation & password sync | 19 |
| `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/IdentityProviders.tsx` | 3 | 0 | 0 | 3 | F14 Human-endpoint mapping (IdP groups), F21 Account creation & password sync | 14, 19, 24 |
| `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/components/EndUserAuthSection/EndUserAuthSection.tests.tsx` | 4 | 0 | 0 | 4 | F14 Human-endpoint mapping (IdP groups), F21 Account creation & password sync | 40, 45, 54, 85 |
| `frontend/pages/admin/IntegrationsPage/cards/IdentityProviders/components/EndUserAuthSection/EndUserAuthSection.tsx` | 2 | 0 | 0 | 2 | F14 Human-endpoint mapping (IdP groups), F21 Account creation & password sync | 43, 102 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/AndroidZeroTouchPage/AndroidZeroTouchPage.tests.tsx` | 4 | 0 | 0 | 4 | F17 Zero-touch setup, F18 Fully-managed Android, F25 Conditional access, F26 Send lock and wipe commands | 20, 44, 52, 71 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/AndroidZeroTouchPage/AndroidZeroTouchPage.tsx` | 5 | 0 | 0 | 5 | F17 Zero-touch setup, F18 Fully-managed Android, F25 Conditional access, F26 Send lock and wipe commands | 35, 60, 63, 81, 124 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/AppleBusinessManagerPage/AppleBusinessManagerPage.tests.tsx` | 1 | 0 | 0 | 1 | F17 Zero-touch setup, F19 Account-based user enrollment (iOS/iPadOS), F25 Conditional access, F26 Send lock and wipe commands | 37 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/AppleBusinessManagerPage/AppleBusinessManagerPage.tsx` | 4 | 0 | 0 | 4 | F17 Zero-touch setup, F19 Account-based user enrollment (iOS/iPadOS), F25 Conditional access, F26 Send lock and wipe commands | 47, 97, 223, 288 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/MdmSettings.tests.tsx` | 3 | 0 | 0 | 3 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 42, 45, 52 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/MdmSettings.tsx` | 10 | 0 | 0 | 10 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 26, 32, 72, 89, 105, 151, 155, 162, 166, 184 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/MicrosoftGraphPage/MicrosoftGraphPage.tests.tsx` | 3 | 0 | 0 | 3 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 34, 45, 65 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/MicrosoftGraphPage/MicrosoftGraphPage.tsx` | 3 | 0 | 0 | 3 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 91, 116, 414 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/VppPage/VppPage.tsx` | 4 | 0 | 0 | 4 | F17 Zero-touch setup, F25 Conditional access, F33 Application deployment, F34 Self-service application installation, F26 Send lock and wipe commands | 48, 70, 134, 194 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/WindowsMdmPage/WindowsMdmPage.tests.tsx` | 2 | 0 | 0 | 2 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 16, 21 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/WindowsMdmPage/WindowsMdmPage.tsx` | 6 | 0 | 0 | 6 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 41, 55, 78, 205, 215, 224 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/AddEntraClientIDModal/AddEntraClientIDModal.tests.tsx` | 1 | 0 | 0 | 1 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 28 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/AndroidZeroTouchSection/AndroidZeroTouchSection.tests.tsx` | 4 | 0 | 0 | 4 | F17 Zero-touch setup, F18 Fully-managed Android, F25 Conditional access, F26 Send lock and wipe commands | 20, 36, 51, 70 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/AndroidZeroTouchSection/AndroidZeroTouchSection.tsx` | 3 | 0 | 0 | 3 | F17 Zero-touch setup, F18 Fully-managed Android, F25 Conditional access, F26 Send lock and wipe commands | 16, 21, 30 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/AppleBusinessManagerSection/AppleBusinessManagerSection.tsx` | 3 | 0 | 0 | 3 | F17 Zero-touch setup, F19 Account-based user enrollment (iOS/iPadOS), F25 Conditional access, F26 Send lock and wipe commands | 16, 22, 37 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/EndUserMigrationSection/EndUserMigrationSection.tests.tsx` | 2 | 0 | 0 | 2 | F16 MDM migration, F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 23, 28 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/EndUserMigrationSection/EndUserMigrationSection.tsx` | 2 | 0 | 0 | 2 | F16 MDM migration, F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 51, 137 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/EulaSection/EulaSection.tests.tsx` | 1 | 0 | 0 | 1 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 83 |
| `frontend/pages/admin/IntegrationsPage/cards/MdmSettings/components/MicrosoftEntraSection/MicrosoftEntraSection.tsx` | 4 | 0 | 0 | 4 | F17 Zero-touch setup, F25 Conditional access, F26 Send lock and wipe commands | 21, 28, 40, 60 |
| `frontend/pages/admin/IntegrationsPage/cards/Sso/Sso.tests.tsx` | 3 | 0 | 0 | 3 | F21 Account creation & password sync, F28 Two-factor authentication | 13, 28, 164 |
| `frontend/pages/admin/IntegrationsPage/cards/Sso/Sso.tsx` | 2 | 0 | 0 | 2 | F21 Account creation & password sync, F28 Two-factor authentication | 28, 178 |
| `frontend/pages/admin/ManageFleetsPage/ManageFleetsPage.tests.tsx` | 1 | 0 | 0 | 1 | F01 Fleets (Teams), F29 Multi-tenancy | 75 |
| `frontend/pages/admin/ManageFleetsPage/TeamDetailsWrapper/AgentOptionsPage/AgentOptionsPage.tests.tsx` | 1 | 0 | 0 | 1 | F01 Fleets (Teams), F29 Multi-tenancy | 73 |
| `frontend/pages/admin/ManageFleetsPage/TeamDetailsWrapper/TeamDetailsWrapper.tests.tsx` | 1 | 0 | 0 | 1 | F01 Fleets (Teams), F29 Multi-tenancy | 62 |
| `frontend/pages/admin/ManageFleetsPage/TeamDetailsWrapper/TeamDetailsWrapper.tsx` | 2 | 0 | 0 | 2 | F01 Fleets (Teams), F29 Multi-tenancy | 99, 260 |
| `frontend/pages/admin/ManageFleetsPage/TeamDetailsWrapper/TeamSettings/TeamSettings.tests.tsx` | 1 | 0 | 0 | 1 | F01 Fleets (Teams), F29 Multi-tenancy | 59 |
| `frontend/pages/admin/ManageFleetsPage/TeamDetailsWrapper/UsersPage/UsersPage.tsx` | 3 | 0 | 0 | 3 | F01 Fleets (Teams), F29 Multi-tenancy | 44, 426, 449 |
| `frontend/pages/admin/ManageUsersPage/CreateApiUserPage/CreateApiUserPage.tsx` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 26, 36, 94 |
| `frontend/pages/admin/ManageUsersPage/CreateUserPage/CreateUserPage.tsx` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 28, 37, 111 |
| `frontend/pages/admin/ManageUsersPage/EditUserPage/EditUserPage.tsx` | 5 | 0 | 0 | 5 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 40, 73, 79, 225, 235 |
| `frontend/pages/admin/ManageUsersPage/components/AddUserModal/AddUserModal.tsx` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 18, 38, 61 |
| `frontend/pages/admin/ManageUsersPage/components/ApiUserForm/ApiUserForm.tests.tsx` | 4 | 0 | 0 | 4 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 52, 156, 177, 254 |
| `frontend/pages/admin/ManageUsersPage/components/ApiUserForm/ApiUserForm.tsx` | 8 | 0 | 0 | 8 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 39, 48, 60, 64, 92, 132, 193, 194 |
| `frontend/pages/admin/ManageUsersPage/components/ApiUserForm/helpers.tests.ts` | 4 | 0 | 0 | 4 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 78, 87, 96, 105 |
| `frontend/pages/admin/ManageUsersPage/components/ApiUserForm/helpers.ts` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 17, 40, 48 |
| `frontend/pages/admin/ManageUsersPage/components/EditUserModal/EditUserModal.tsx` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 21, 45, 74 |
| `frontend/pages/admin/ManageUsersPage/components/SelectRoleForm/SelectRoleForm.tsx` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 43, 65 |
| `frontend/pages/admin/ManageUsersPage/components/SelectedTeamsForm/SelectedTeamsForm.tsx` | 1 | 0 | 0 | 1 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 144 |
| `frontend/pages/admin/ManageUsersPage/components/UserForm/UserForm.tests.tsx` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 17, 79, 80 |
| `frontend/pages/admin/ManageUsersPage/components/UserForm/UserForm.tsx` | 8 | 0 | 0 | 8 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 70, 95, 124, 236, 254, 333, 619, 622 |
| `frontend/pages/admin/ManageUsersPage/components/UserForm/helpers.tests.ts` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 23, 29, 176 |
| `frontend/pages/admin/ManageUsersPage/components/UserForm/helpers.ts` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 30, 92 |
| `frontend/pages/admin/ManageUsersPage/components/UsersTable/UsersTable.tsx` | 3 | 0 | 0 | 3 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 60, 293, 294 |
| `frontend/pages/admin/ManageUsersPage/components/UsersTable/UsersTableConfig.tsx` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 155, 270 |
| `frontend/pages/admin/ManageUsersPage/helpers/userManagementHelpers.tests.ts` | 4 | 0 | 0 | 4 | F28 Two-factor authentication, F21 Account creation & password sync, F05 Role-based access control (RBAC), F29 Multi-tenancy | 48, 57, 68, 73 |
| `frontend/pages/admin/ManageUsersPage/helpers/userManagementHelpers.ts` | 3 | 0 | 0 | 3 | F28 Two-factor authentication, F21 Account creation & password sync, F05 Role-based access control (RBAC), F29 Multi-tenancy | 17, 57, 82 |
| `frontend/pages/admin/OrgSettingsPage/OrgSettingsPage.tsx` | 3 | 0 | 0 | 3 | F06 Audit logging, F29 Multi-tenancy | 32, 110, 139 |
| `frontend/pages/admin/OrgSettingsPage/cards/Advanced/Advanced.tests.tsx` | 1 | 0 | 0 | 1 | F06 Audit logging, F29 Multi-tenancy | 41 |
| `frontend/pages/admin/OrgSettingsPage/cards/Advanced/Advanced.tsx` | 4 | 0 | 0 | 4 | F06 Audit logging, F29 Multi-tenancy | 10, 49, 258, 267 |
| `frontend/pages/admin/OrgSettingsPage/cards/Advanced/components/ActivityDataRetentionSection/ActivityDataRetentionSection.tsx` | 3 | 0 | 0 | 3 | F06 Audit logging, F29 Multi-tenancy | 18, 154, 215 |
| `frontend/pages/admin/OrgSettingsPage/cards/Advanced/components/HostLifecycleSection/HostLifecycleSection.tsx` | 2 | 0 | 0 | 2 | F06 Audit logging, F29 Multi-tenancy | 17, 82 |
| `frontend/pages/admin/OrgSettingsPage/cards/Agents/Agents.tsx` | 2 | 0 | 0 | 2 | F36 Control agent versions, F35 Private update registry, F06 Audit logging, F29 Multi-tenancy | 36, 113 |
| `frontend/pages/admin/OrgSettingsPage/cards/AiAndMcp/AiAndMcp.tests.tsx` | 3 | 0 | 0 | 3 | F30 AI governance, F06 Audit logging, F29 Multi-tenancy | 42, 62, 68 |
| `frontend/pages/admin/OrgSettingsPage/cards/AiAndMcp/AiAndMcp.tsx` | 2 | 0 | 0 | 2 | F30 AI governance, F06 Audit logging, F29 Multi-tenancy | 85, 275 |
| `frontend/pages/admin/OrgSettingsPage/cards/FleetDesktop/FleetDesktop.tests.tsx` | 4 | 0 | 0 | 4 | F36 Control agent versions, F35 Private update registry, F06 Audit logging, F29 Multi-tenancy | 29, 30, 35, 47 |
| `frontend/pages/admin/OrgSettingsPage/cards/FleetDesktop/FleetDesktop.tsx` | 2 | 0 | 0 | 2 | F36 Control agent versions, F35 Private update registry, F06 Audit logging, F29 Multi-tenancy | 43, 123 |
| `frontend/pages/admin/OrgSettingsPage/cards/Smtp/Smtp.tsx` | 2 | 0 | 0 | 2 | F28 Two-factor authentication, F21 Account creation & password sync, F06 Audit logging, F29 Multi-tenancy | 87, 183 |
| `frontend/pages/admin/OrgSettingsPage/cards/Statistics/Statistics.tsx` | 2 | 0 | 0 | 2 | F06 Audit logging, F29 Multi-tenancy, F04 Report on groups of devices | 22, 51 |
| `frontend/pages/admin/OrgSettingsPage/cards/constants.ts` | 1 | 0 | 0 | 1 | F06 Audit logging, F29 Multi-tenancy | 15 |
| `frontend/pages/hosts/ManageHostsPage/HostsPageConfig.tsx` | 2 | 0 | 0 | 2 | F04 Report on groups of devices, F01 Fleets (Teams) | 83, 132 |
| `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tests.tsx` | 11 | 0 | 0 | 11 | F04 Report on groups of devices, F01 Fleets (Teams) | 27, 316, 370, 444, 662, 668, 674, 681, 706, 707, 723 |
| `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tsx` | 19 | 0 | 0 | 19 | F04 Report on groups of devices, F01 Fleets (Teams) | 175, 312, 326, 577, 600, 1288, 1299, 1302, 1346, 1413, 1758, 1961, 2000, 2032, 2040, 2174, 2175, 2226, 2228 |
| `frontend/pages/hosts/ManageHostsPage/components/DeleteLabelModal/DeleteLabelModal.tests.tsx` | 2 | 0 | 0 | 2 | F03 Targeted device scoping, F02 Labels (advanced), F04 Report on groups of devices, F01 Fleets (Teams) | 19, 41 |
| `frontend/pages/hosts/ManageHostsPage/components/DeleteLabelModal/DeleteLabelModal.tsx` | 2 | 0 | 0 | 2 | F03 Targeted device scoping, F02 Labels (advanced), F04 Report on groups of devices, F01 Fleets (Teams) | 20, 29 |
| `frontend/pages/hosts/details/DeviceUserPage/DeviceUserPage.tsx` | 11 | 0 | 0 | 11 | F20 User account sync, F14 Human-endpoint mapping (IdP groups), F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 433, 473, 764, 942, 962, 970, 992, 1038, 1040, 1056, 1064 |
| `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tests.tsx` | 80 | 0 | 0 | 80 | F26 Send lock and wipe commands, F08 Device remediation, F25 Conditional access, F05 Role-based access control (RBAC) | 21, 48, 75, 102, 247, 712, 739, 767, 795, 822, 878, 908, 950, 980, 1010, 1046, 1080, 1110, 1140, 1170, 1200, 1231, 1275, 1310, 1348, 1379, 1410, 1456, 1468, 1478, 1552, 1901, 1940, 1981, 2026, 2058, 2099, 2139, 2173, 2207, 2281, 2332, 2373, 2417, 2453, 2486, 2519, 2551, 2583, 2625, 2656, 2687, 2718, 2750, 2782, 2815, 2845, 2875, 2907, 2939, 2979, 3019, 3063, 3101, 3135, 3168, 3249, 3290, 3320, 3350, 3390, 3431, 3471, 3505, 3542, 3579, 3697, 3704, 3712, 3806 |
| `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tsx` | 2 | 0 | 0 | 2 | F26 Send lock and wipe commands, F08 Device remediation, F25 Conditional access, F05 Role-based access control (RBAC) | 76, 104 |
| `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/helpers.tsx` | 22 | 0 | 0 | 22 | F26 Send lock and wipe commands, F08 Device remediation, F25 Conditional access, F05 Role-based access control (RBAC) | 112, 156, 163, 203, 239, 250, 289, 292, 304, 335, 345, 359, 365, 371, 391, 398, 419, 425, 449, 457, 490, 502 |
| `frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tests.tsx` | 5 | 0 | 0 | 5 | F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 136, 147, 156, 1081, 1100 |
| `frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx` | 13 | 0 | 0 | 13 | F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 344, 557, 748, 1008, 1015, 1840, 1863, 1877, 1886, 2043, 2376, 2675, 2726 |
| `frontend/pages/hosts/details/HostDetailsPage/helpers.tests.ts` | 10 | 0 | 0 | 10 | F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 259, 270, 282, 296, 308, 321, 335, 345, 358, 373 |
| `frontend/pages/hosts/details/HostDetailsPage/helpers.ts` | 7 | 0 | 0 | 7 | F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 57, 78, 110, 113, 118, 122, 126 |
| `frontend/pages/hosts/details/HostDetailsPage/modals/RunScriptModal/RunScriptModal.tests.tsx` | 13 | 0 | 0 | 13 | F08 Device remediation, F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 46, 70, 98, 118, 145, 168, 193, 223, 257, 290, 325, 356, 387 |
| `frontend/pages/hosts/details/HostDetailsPage/modals/RunScriptModal/RunScriptModal.tsx` | 2 | 0 | 0 | 2 | F08 Device remediation, F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 81, 140 |
| `frontend/pages/hosts/details/HostDetailsPage/modals/ScriptModalGroup/ScriptModalGroup.tests.tsx` | 1 | 0 | 0 | 1 | F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 26 |
| `frontend/pages/hosts/details/cards/Activity/PastActivityFeed/PastActivityFeed.tests.tsx` | 2 | 0 | 0 | 2 | F06 Audit logging, F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 33, 34 |
| `frontend/pages/hosts/details/cards/Activity/PastActivityFeed/PastActivityFeed.tsx` | 3 | 0 | 0 | 3 | F06 Audit logging, F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 31, 48, 71 |
| `frontend/pages/hosts/details/cards/Activity/UpcomingActivityFeed/UpcomingActivityFeed.tests.tsx` | 2 | 0 | 0 | 2 | F06 Audit logging, F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 39, 40 |
| `frontend/pages/hosts/details/cards/Activity/UpcomingActivityFeed/UpcomingActivityFeed.tsx` | 3 | 0 | 0 | 3 | F06 Audit logging, F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 35, 52, 68 |
| `frontend/pages/hosts/details/cards/Controls/Controls.tests.tsx` | 6 | 0 | 0 | 6 | F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 561, 574, 603, 631, 643, 657 |
| `frontend/pages/hosts/details/cards/Controls/Controls.tsx` | 3 | 0 | 0 | 3 | F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 41, 95, 266 |
| `frontend/pages/hosts/details/cards/HostSummary/HostSummary.tests.tsx` | 21 | 0 | 0 | 21 | F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 18, 37, 44, 55, 65, 82, 92, 109, 122, 137, 155, 167, 228, 253, 276, 295, 313, 331, 348, 362, 374 |
| `frontend/pages/hosts/details/cards/HostSummary/HostSummary.tsx` | 5 | 0 | 0 | 5 | F26 Send lock and wipe commands, F25 Conditional access, F05 Role-based access control (RBAC) | 37, 49, 180, 188, 190 |
| `frontend/pages/hosts/details/cards/Software/HostSoftware.tests.tsx` | 17 | 0 | 0 | 17 | F13 Munki compatibility + visibility, F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 21, 26, 37, 50, 354, 373, 399, 417, 418, 419, 420, 422, 423, 431, 438, 441, 449 |
| `frontend/pages/hosts/details/cards/Software/HostSoftware.tsx` | 13 | 0 | 0 | 13 | F13 Munki compatibility + visibility, F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 78, 82, 164, 167, 171, 172, 173, 179, 181, 201, 411, 430, 447 |
| `frontend/pages/hosts/details/cards/User/components/UpdateEndUserModal/UpdateEndUserModal.tsx` | 3 | 0 | 0 | 3 | F20 User account sync, F14 Human-endpoint mapping (IdP groups), F26 Send lock and wipe commands, F05 Role-based access control (RBAC) | 14, 23, 40 |
| `frontend/pages/hosts/details/modals/MDMStatusModal/MDMStatusModal.tests.tsx` | 17 | 0 | 0 | 17 | F26 Send lock and wipe commands, F08 Device remediation, F25 Conditional access, F05 Role-based access control (RBAC) | 138, 162, 195, 230, 265, 289, 316, 345, 369, 399, 428, 459, 497, 530, 602, 630, 723 |
| `frontend/pages/hosts/details/modals/MDMStatusModal/MDMStatusModal.tsx` | 3 | 0 | 0 | 3 | F26 Send lock and wipe commands, F08 Device remediation, F25 Conditional access, F05 Role-based access control (RBAC) | 55, 178, 591 |
| `frontend/pages/labels/NewLabelPage/NewLabelPage.tsx` | 3 | 0 | 0 | 3 | F03 Targeted device scoping, F02 Labels (advanced) | 117, 229, 255 |
| `frontend/pages/policies/ManagePoliciesPage/ManagePoliciesPage.tests.tsx` | 2 | 0 | 0 | 2 | F08 Device remediation, F04 Report on groups of devices | 101, 271 |
| `frontend/pages/policies/ManagePoliciesPage/ManagePoliciesPage.tsx` | 10 | 0 | 0 | 10 | F08 Device remediation, F04 Report on groups of devices | 131, 355, 378, 405, 793, 834, 852, 905, 937, 969 |
| `frontend/pages/policies/ManagePoliciesPage/components/AutomationsModal/AutomationsModal.tsx` | 2 | 0 | 0 | 2 | F08 Device remediation, F04 Report on groups of devices | 62, 109 |
| `frontend/pages/policies/ManagePoliciesPage/components/AutomationsModal/components/OtherWorkflowsModal/ExampleTicket/ExampleTicket.tsx` | 3 | 0 | 0 | 3 | F08 Device remediation, F04 Report on groups of devices, F32 Third-party orchestration, F09 Incident response | 21, 26, 32 |
| `frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTable.tests.tsx` | 18 | 0 | 0 | 18 | F08 Device remediation, F04 Report on groups of devices | 62, 96, 128, 162, 195, 229, 269, 303, 335, 375, 418, 467, 499, 540, 574, 619, 659, 705 |
| `frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTable.tsx` | 5 | 0 | 0 | 5 | F08 Device remediation, F04 Report on groups of devices | 71, 106, 160, 165, 228 |
| `frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTableConfig.tsx` | 3 | 0 | 0 | 3 | F08 Device remediation, F04 Report on groups of devices | 277, 308, 309 |
| `frontend/pages/policies/components/PolicyAutomationsFields/PolicyAutomationsFields.tests.tsx` | 2 | 0 | 0 | 2 | F08 Device remediation | 145, 981 |
| `frontend/pages/policies/details/PolicyDetailsPage/PolicyDetailsPage.tests.tsx` | 2 | 0 | 0 | 2 | F08 Device remediation | 254, 379 |
| `frontend/pages/policies/edit/components/PolicyForm/PolicyForm.tests.tsx` | 18 | 0 | 0 | 18 | F08 Device remediation | 90, 111, 128, 187, 319, 391, 471, 547, 632, 689, 752, 813, 857, 1078, 1523, 1568, 1626, 1682 |
| `frontend/pages/policies/edit/components/PolicyForm/PolicyForm.tsx` | 11 | 0 | 0 | 11 | F08 Device remediation | 225, 500, 553, 606, 827, 877, 889, 907, 910, 920, 923 |
| `frontend/pages/policies/edit/components/SaveNewPolicyModal/SaveNewPolicyModal.tests.tsx` | 5 | 0 | 0 | 5 | F08 Device remediation | 77, 98, 125, 142, 165 |
| `frontend/pages/policies/edit/components/SaveNewPolicyModal/SaveNewPolicyModal.tsx` | 5 | 0 | 0 | 5 | F08 Device remediation | 96, 219, 356, 377, 399 |
| `frontend/pages/policies/edit/screens/QueryEditor.tsx` | 2 | 0 | 0 | 2 | F07 Custom tables, F08 Device remediation | 54, 168 |
| `frontend/pages/policies/hooks/usePolicyLabelTargets.tests.tsx` | 2 | 0 | 0 | 2 | F08 Device remediation, F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 47, 93 |
| `frontend/pages/policies/hooks/usePolicyLabelTargets.tsx` | 2 | 0 | 0 | 2 | F08 Device remediation, F03 Targeted device scoping, F02 Labels (advanced), F01 Fleets (Teams) | 128, 147 |
| `frontend/pages/queries/ManageQueriesPage/ManageQueriesPage.tsx` | 3 | 0 | 0 | 3 | F07 Custom tables | 98, 280, 327 |
| `frontend/pages/queries/ManageQueriesPage/components/QueriesTable/QueriesTable.tests.tsx` | 7 | 0 | 0 | 7 | F07 Custom tables | 135, 182, 205, 222, 239, 253, 270 |
| `frontend/pages/queries/ManageQueriesPage/components/QueriesTable/QueriesTable.tsx` | 4 | 0 | 0 | 4 | F07 Custom tables | 45, 94, 178, 185 |
| `frontend/pages/queries/details/QueryDetailsPage/QueryDetailsPage.tests.tsx` | 1 | 0 | 0 | 1 | F07 Custom tables | 95 |
| `frontend/pages/queries/edit/components/EditQueryForm/EditQueryForm.tests.tsx` | 16 | 0 | 0 | 16 | F07 Custom tables | 61, 147, 214, 282, 348, 412, 483, 559, 645, 716, 918, 952, 984, 1019, 1058, 1104 |
| `frontend/pages/queries/edit/components/EditQueryForm/EditQueryForm.tsx` | 11 | 0 | 0 | 11 | F07 Custom tables | 113, 119, 188, 215, 216, 240, 247, 259, 276, 287, 839 |
| `frontend/pages/queries/edit/components/SaveAsNewQueryModal/SaveAsNewQueryModal.tsx` | 2 | 0 | 0 | 2 | F07 Custom tables | 64, 197 |
| `frontend/pages/queries/edit/components/SaveNewQueryModal/SaveNewQueryModal.tests.tsx` | 10 | 0 | 0 | 10 | F07 Custom tables | 68, 94, 117, 134, 153, 173, 193, 217, 269, 297 |
| `frontend/pages/queries/edit/components/SaveNewQueryModal/SaveNewQueryModal.tsx` | 8 | 0 | 0 | 8 | F07 Custom tables | 82, 110, 111, 124, 146, 212, 218, 378 |
| `frontend/pages/queries/live/LiveQueryPage/LiveQueryPage.tests.tsx` | 1 | 0 | 0 | 1 | F07 Custom tables | 43 |
| `frontend/router/components/PremiumRoutes/PremiumRoutes.tsx` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 15, 21 |
| `frontend/utilities/permissions/permissions.ts` | 2 | 0 | 0 | 2 | F05 Role-based access control (RBAC), F29 Multi-tenancy | 12, 256 |
| `pkg/spec/gitops.go` | 1 | 1 | 0 | 0 | F05 Role-based access control (RBAC), F01 Fleets (Teams), F29 Multi-tenancy | 706 |
| `pkg/spec/gitops_test.go` | 20 | 0 | 20 | 0 | F05 Role-based access control (RBAC), F01 Fleets (Teams), F29 Multi-tenancy | 106, 231, 1227, 2152, 2264, 2293, 2361, 2616, 2644, 2690, 2741, 2772, 2798, 2808, 2934, 5667, 6235, 6250, 7325, 7664 |
| `server/chart/internal/service/service.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 131 |
| `server/chart/internal/service/service_test.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy | 69 |
| `server/contexts/license/license.go` | 4 | 4 | 0 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 12, 38, 41, 43 |
| `server/contexts/license/license_test.go` | 3 | 2 | 1 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 11, 19, 23 |
| `server/datastore/mysql/app_configs.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 332 |
| `server/datastore/mysql/apple_mdm_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC), F26 Send lock and wipe commands, F25 Conditional access | 15320 |
| `server/datastore/mysql/hosts.go` | 3 | 3 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android, F29 Multi-tenancy, F05 Role-based access control (RBAC) | 7877, 7895, 8176 |
| `server/datastore/mysql/hosts_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 15455 |
| `server/datastore/mysql/labels_test.go` | 1 | 0 | 1 | 0 | F03 Targeted device scoping, F02 Labels (advanced), F29 Multi-tenancy, F05 Role-based access control (RBAC) | 2285 |
| `server/datastore/mysql/statistics.go` | 3 | 3 | 0 | 0 | F06 Audit logging, F04 Report on groups of devices, F29 Multi-tenancy, F05 Role-based access control (RBAC) | 176, 437, 455 |
| `server/datastore/mysql/statistics_test.go` | 6 | 0 | 6 | 0 | F06 Audit logging, F04 Report on groups of devices, F29 Multi-tenancy, F05 Role-based access control (RBAC) | 63, 536, 1062, 1173, 1191, 1295 |
| `server/fleet/app.go` | 6 | 2 | 4 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 2249, 2250, 2292, 2293, 2302, 2308 |
| `server/fleet/microsoft_mdm.go` | 3 | 3 | 0 | 0 | F25 Conditional access, F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 1314, 1318, 1321 |
| `server/fleet/microsoft_mdm_test.go` | 2 | 2 | 0 | 0 | F25 Conditional access, F26 Send lock and wipe commands | 1212, 1232 |
| `server/fleet/teams.go` | 1 | 1 | 0 | 0 | F01 Fleets (Teams), F29 Multi-tenancy | 1000 |
| `server/fleet/teams_test.go` | 13 | 0 | 13 | 0 | F01 Fleets (Teams), F29 Multi-tenancy | 77, 89, 101, 113, 125, 137, 149, 161, 173, 185, 197, 209, 267 |
| `server/mdm/android/service/enrollment_token_test.go` | 1 | 0 | 1 | 0 | F18 Fully-managed Android, F26 Send lock and wipe commands, F25 Conditional access | 231 |
| `server/mdm/android/service/service.go` | 1 | 1 | 0 | 0 | F18 Fully-managed Android, F29 Multi-tenancy, F05 Role-based access control (RBAC), F26 Send lock and wipe commands, F25 Conditional access | 627 |
| `server/mdm/apple/pkcs12_ca.go` | 1 | 1 | 0 | 0 | F27 Deploy certificates, F26 Send lock and wipe commands, F25 Conditional access | 141 |
| `server/mdm/apple/profile_processor.go` | 2 | 2 | 0 | 0 | F21 Account creation & password sync, F28 Two-factor authentication, F27 Deploy certificates, F26 Send lock and wipe commands, F25 Conditional access | 779, 794 |
| `server/mdm/apple/profile_processor_test.go` | 3 | 0 | 3 | 0 | F21 Account creation & password sync, F28 Two-factor authentication, F27 Deploy certificates, F26 Send lock and wipe commands, F25 Conditional access | 99, 410, 1391 |
| `server/mdm/apple/reconcile_test.go` | 1 | 0 | 1 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 1491 |
| `server/mdm/lifecycle/lifecycle.go` | 1 | 1 | 0 | 0 | F26 Send lock and wipe commands, F08 Device remediation, F25 Conditional access | 345 |
| `server/mdm/lifecycle/lifecycle_test.go` | 3 | 0 | 3 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 75, 226, 281 |
| `server/mdm/microsoft/custom_host_vitals_test.go` | 1 | 0 | 1 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 24 |
| `server/mdm/microsoft/profile_variables_test.go` | 1 | 0 | 1 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 534 |
| `server/mdm/profiles/profile_variables.go` | 1 | 1 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 248 |
| `server/platform/endpointer/endpoint_utils.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 890 |
| `server/service/activities.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy | 37 |
| `server/service/activities_test.go` | 10 | 0 | 10 | 0 | F29 Multi-tenancy | 165, 346, 359, 375, 399, 417, 427, 436, 451, 459 |
| `server/service/appconfig.go` | 46 | 46 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android, F29 Multi-tenancy, F05 Role-based access control (RBAC) | 223, 228, 232, 382, 436, 845, 924, 929, 1090, 1195, 1266, 1357, 1477, 1506, 2038, 2120, 2274, 2323, 2341, 2381, 2538, 2555, 2558, 2561, 2564, 2567, 2570, 2574, 2578, 2581, 2584, 2587, 2590, 2593, 2598, 2690, 2777, 2789, 2857, 2925, 2930, 2958, 2990, 3098, 3238, 3660 |
| `server/service/appconfig_test.go` | 72 | 0 | 72 | 0 | F29 Multi-tenancy | 256, 265, 274, 328, 787, 1015, 1029, 1036, 1189, 1204, 1215, 1238, 1283, 1326, 1368, 2153, 2312, 2400, 2475, 2487, 2493, 2499, 2506, 2513, 2520, 2527, 2533, 2539, 2545, 2551, 2558, 2567, 2575, 2585, 2594, 2603, 2610, 2617, 2624, 2631, 2700, 2912, 2919, 3288, 3462, 3510, 3613, 3670, 3722, 3925, 3984, 4085, 4094, 4103, 4112, 4121, 4130, 4146, 4167, 4175, 4317, 4377, 4385, 4392, 4401, 4409, 4568, 4666, 4667, 4668, 4693, 4759 |
| `server/service/apple_mdm.go` | 10 | 10 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 195, 206, 252, 343, 824, 959, 969, 1359, 1389, 1409 |
| `server/service/apple_mdm_test.go` | 74 | 0 | 74 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 251, 577, 790, 833, 834, 902, 933, 1030, 1065, 1087, 1109, 1155, 1175, 1199, 1222, 1240, 1264, 1281, 1385, 1449, 1523, 1558, 1623, 1664, 1685, 1718, 1746, 1772, 1808, 1855, 1880, 1915, 1933, 1951, 1968, 1985, 1997, 2079, 2098, 2124, 2143, 2201, 2330, 2536, 3040, 3077, 3167, 5205, 5340, 5356, 5413, 5451, 5551, 5576, 5830, 6071, 8911, 9338, 9418, 9868, 9885, 10024, 10496, 10679, 11067, 11187, 11636, 11652, 11660, 11667, 11686, 11703, 11738, 12351 |
| `server/service/autofill_configuration_profiles.go` | 2 | 2 | 0 | 0 | F37 AI Profile Builder | 406, 408 |
| `server/service/autofill_configuration_profiles_test.go` | 9 | 0 | 9 | 0 | F37 AI Profile Builder | 218, 231, 265, 301, 425, 517, 522, 542, 720 |
| `server/service/bitlocker_pin.go` | 1 | 1 | 0 | 0 | F22 Enforce disk encryption | 103 |
| `server/service/certificate_templates_test.go` | 4 | 0 | 4 | 0 | F27 Deploy certificates | 24, 189, 353, 890 |
| `server/service/certificates.go` | 2 | 2 | 0 | 0 | F27 Deploy certificates | 96, 491 |
| `server/service/client.go` | 19 | 19 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 342, 679, 865, 1207, 1912, 2012, 2640, 2675, 2869, 2991, 3035, 3281, 3493, 3601, 3828, 3875, 4512, 4780, 4786 |
| `server/service/client_mdm_test.go` | 2 | 0 | 2 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 240, 271 |
| `server/service/client_profiles.go` | 1 | 1 | 0 | 0 | F24 Enforce OS updates, F27 Deploy certificates | 75 |
| `server/service/client_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 1697 |
| `server/service/conditional_access_google.go` | 4 | 4 | 0 | 0 | F25 Conditional access | 71, 212, 273, 324 |
| `server/service/conditional_access_google_devices.go` | 1 | 1 | 0 | 0 | F25 Conditional access, F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 39 |
| `server/service/conditional_access_google_test.go` | 2 | 0 | 2 | 0 | F25 Conditional access | 201, 955 |
| `server/service/conditional_access_idp.go` | 1 | 1 | 0 | 0 | F25 Conditional access, F14 Human-endpoint mapping (IdP groups), F21 Account creation & password sync | 338 |
| `server/service/conditional_access_idp_test.go` | 9 | 0 | 9 | 0 | F25 Conditional access, F14 Human-endpoint mapping (IdP groups), F21 Account creation & password sync | 81, 186, 219, 255, 272, 294, 322, 353, 383 |
| `server/service/conditional_access_idp_windows_profiles_test.go` | 2 | 0 | 2 | 0 | F25 Conditional access, F14 Human-endpoint mapping (IdP groups), F21 Account creation & password sync | 33, 140 |
| `server/service/conditional_access_microsoft.go` | 4 | 4 | 0 | 0 | F25 Conditional access | 45, 126, 192, 241 |
| `server/service/conditional_access_microsoft_device_token.go` | 1 | 1 | 0 | 0 | F25 Conditional access | 54 |
| `server/service/conditional_access_microsoft_device_token_test.go` | 1 | 0 | 1 | 0 | F25 Conditional access | 195 |
| `server/service/custom_host_vitals_resolution_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 17 |
| `server/service/devices.go` | 2 | 2 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 314, 751 |
| `server/service/devices_endpoint_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 168 |
| `server/service/devices_test.go` | 11 | 0 | 11 | 0 | F29 Multi-tenancy | 33, 84, 203, 306, 561, 603, 615, 636, 664, 736, 768 |
| `server/service/endpoint_setup.go` | 1 | 1 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 173 |
| `server/service/frontend.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 131 |
| `server/service/frontend_test.go` | 3 | 0 | 3 | 0 | F29 Multi-tenancy | 188, 189, 190 |
| `server/service/global_policies.go` | 7 | 7 | 0 | 0 | F08 Device remediation | 56, 410, 415, 420, 425, 429, 463 |
| `server/service/global_policies_test.go` | 9 | 0 | 9 | 0 | F08 Device remediation | 416, 526, 853, 866, 879, 948, 966, 1022, 1086 |
| `server/service/handler.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 66 |
| `server/service/host_one_time_enroll_secrets_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 489 |
| `server/service/host_secret_variables_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 15 |
| `server/service/hosts.go` | 16 | 16 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 59, 474, 820, 1016, 1103, 1895, 2005, 2058, 2190, 2247, 2634, 2809, 2952, 3187, 5266, 5299 |
| `server/service/hosts_dep_verify.go` | 1 | 1 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 60 |
| `server/service/hosts_dep_verify_test.go` | 1 | 0 | 1 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 102 |
| `server/service/hosts_test.go` | 26 | 0 | 26 | 0 | F29 Multi-tenancy | 1155, 1156, 1159, 1217, 1325, 1441, 1466, 1536, 1602, 1618, 1831, 1851, 1866, 2221, 2302, 5486, 6580, 6632, 6668, 6707, 6743, 6779, 6904, 6952, 7476, 7943 |
| `server/service/integration_apple_vpp_config_test.go` | 1 | 0 | 1 | 0 | F33 Application deployment, F34 Self-service application installation | 2050 |
| `server/service/integration_ds_only_test.go` | 2 | 0 | 2 | 0 | F29 Multi-tenancy | 35, 36 |
| `server/service/integration_enterprise_hosts_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 205 |
| `server/service/integration_enterprise_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 124 |
| `server/service/integration_install_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 58 |
| `server/service/integration_logger_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 50 |
| `server/service/integration_mdm_autofill_profiles_test.go` | 1 | 0 | 1 | 0 | F37 AI Profile Builder, F26 Send lock and wipe commands, F25 Conditional access | 214 |
| `server/service/integration_mdm_test.go` | 1 | 0 | 1 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 363 |
| `server/service/integrationtest/android/zero_touch_test.go` | 1 | 0 | 1 | 0 | F18 Fully-managed Android | 27 |
| `server/service/invites.go` | 1 | 1 | 0 | 0 | F15 Automatic user creation (JIT, SCIM), F14 Human-endpoint mapping (IdP groups) | 146 |
| `server/service/invites_test.go` | 2 | 0 | 2 | 0 | F15 Automatic user creation (JIT, SCIM), F14 Human-endpoint mapping (IdP groups) | 58, 152 |
| `server/service/labels.go` | 6 | 6 | 0 | 0 | F03 Targeted device scoping, F02 Labels (advanced) | 409, 464, 514, 631, 959, 989 |
| `server/service/labels_test.go` | 2 | 0 | 2 | 0 | F03 Targeted device scoping, F02 Labels (advanced) | 307, 1135 |
| `server/service/mcp.go` | 1 | 1 | 0 | 0 | F30 AI governance | 202 |
| `server/service/mcp_test.go` | 1 | 0 | 1 | 0 | F30 AI governance | 28 |
| `server/service/mdm.go` | 18 | 18 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 611, 728, 791, 796, 1834, 2296, 2315, 2434, 2445, 2455, 2928, 3379, 3561, 3665, 3740, 3957, 4013, 4077 |
| `server/service/mdm_profiles.go` | 1 | 1 | 0 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 534 |
| `server/service/mdm_profiles_test.go` | 1 | 0 | 1 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 233 |
| `server/service/mdm_test.go` | 46 | 0 | 46 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 101, 220, 264, 313, 927, 1253, 1280, 1358, 1601, 1959, 1990, 2082, 2136, 2866, 2886, 2966, 3035, 3311, 3560, 3703, 3783, 4193, 4266, 4339, 4433, 4621, 4727, 4746, 4764, 4817, 4952, 4985, 5015, 5049, 5072, 5092, 5109, 5126, 5163, 5256, 5488, 5556, 6291, 6405, 6997, 7009 |
| `server/service/mdm_windows_eula.go` | 1 | 1 | 0 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 36 |
| `server/service/mdm_windows_eula_test.go` | 1 | 0 | 1 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 28 |
| `server/service/microsoft_graph_credentials_test.go` | 15 | 0 | 15 | 0 | F29 Multi-tenancy | 164, 185, 197, 208, 219, 245, 261, 272, 284, 295, 308, 320, 343, 358, 379 |
| `server/service/microsoft_mdm_test.go` | 3 | 0 | 3 | 0 | F25 Conditional access, F26 Send lock and wipe commands | 1541, 1606, 1693 |
| `server/service/microsoft_store_delivery_test.go` | 2 | 0 | 2 | 0 | F29 Multi-tenancy | 25, 93 |
| `server/service/orbit.go` | 3 | 3 | 0 | 0 | F29 Multi-tenancy | 481, 1000, 1444 |
| `server/service/orbit_eua_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 847 |
| `server/service/orbit_test.go` | 20 | 0 | 20 | 0 | F29 Multi-tenancy | 47, 112, 217, 307, 384, 430, 571, 666, 1085, 1639, 2156, 2173, 2180, 2187, 2216, 2226, 2234, 2371, 2931, 3159 |
| `server/service/osquery.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy | 3823 |
| `server/service/osquery_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 2414 |
| `server/service/osquery_utils/gen_queries_doc.go` | 1 | 0 | 1 | 0 | F07 Custom tables | 21 |
| `server/service/osquery_utils/queries.go` | 2 | 2 | 0 | 0 | F07 Custom tables | 4547, 4598 |
| `server/service/osquery_utils/queries_test.go` | 1 | 0 | 1 | 0 | F07 Custom tables | 730 |
| `server/service/policies.go` | 2 | 2 | 0 | 0 | F08 Device remediation | 211, 309 |
| `server/service/policy_automations.go` | 1 | 1 | 0 | 0 | F08 Device remediation | 31 |
| `server/service/profile_validation.go` | 1 | 1 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 263 |
| `server/service/queries.go` | 3 | 3 | 0 | 0 | F07 Custom tables | 300, 434, 728 |
| `server/service/queries_test.go` | 2 | 0 | 2 | 0 | F07 Custom tables | 84, 1314 |
| `server/service/script_variables.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy | 50 |
| `server/service/script_variables_test.go` | 30 | 0 | 30 | 0 | F29 Multi-tenancy | 59, 74, 85, 97, 131, 143, 154, 167, 181, 194, 205, 221, 240, 254, 277, 303, 315, 333, 343, 363, 377, 387, 397, 409, 419, 431, 444, 485, 686, 837 |
| `server/service/scripts.go` | 5 | 5 | 0 | 0 | F08 Device remediation | 116, 127, 415, 622, 786 |
| `server/service/scripts_test.go` | 12 | 0 | 12 | 0 | F08 Device remediation | 27, 408, 569, 775, 928, 1184, 1222, 1301, 1390, 1480, 1535, 1576 |
| `server/service/service_users.go` | 1 | 1 | 0 | 0 | F28 Two-factor authentication, F21 Account creation & password sync | 46 |
| `server/service/sessions.go` | 2 | 2 | 0 | 0 | F28 Two-factor authentication, F21 Account creation & password sync | 244, 852 |
| `server/service/sessions_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 345 |
| `server/service/setup_experience_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 19 |
| `server/service/software.go` | 5 | 5 | 0 | 0 | F33 Application deployment | 157, 179, 267, 306, 316 |
| `server/service/software_installers_test.go` | 6 | 0 | 6 | 0 | F33 Application deployment | 80, 258, 290, 653, 777, 856 |
| `server/service/software_title_icons_test.go` | 3 | 0 | 3 | 0 | F33 Application deployment | 31, 121, 345 |
| `server/service/software_titles.go` | 5 | 5 | 0 | 0 | F33 Application deployment | 78, 82, 109, 192, 352 |
| `server/service/software_titles_test.go` | 4 | 0 | 4 | 0 | F33 Application deployment | 204, 387, 567, 646 |
| `server/service/svctest/server.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy | 188 |
| `server/service/svctest/service.go` | 2 | 2 | 0 | 0 | F29 Multi-tenancy, F05 Role-based access control (RBAC) | 184, 254 |
| `server/service/team_policies.go` | 4 | 4 | 0 | 0 | F08 Device remediation | 81, 85, 714, 718 |
| `server/service/team_policies_test.go` | 9 | 0 | 9 | 0 | F08 Device remediation | 272, 295, 862, 962, 1086, 1160, 1556, 1623, 1670 |
| `server/service/teams_test.go` | 6 | 0 | 6 | 0 | F01 Fleets (Teams), F29 Multi-tenancy | 23, 257, 281, 349, 550, 627 |
| `server/service/testing_utils_test.go` | 3 | 3 | 0 | 0 | F29 Multi-tenancy | 301, 373, 703 |
| `server/service/users.go` | 3 | 3 | 0 | 0 | F28 Two-factor authentication, F21 Account creation & password sync | 145, 734, 782 |
| `server/service/users_test.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 608 |
| `server/service/vpp_test.go` | 1 | 0 | 1 | 0 | F33 Application deployment, F34 Self-service application installation | 40 |
| `server/service/windows_mdm_profiles.go` | 6 | 6 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 98, 109, 119, 347, 367, 493 |
| `server/service/windows_mdm_profiles_test.go` | 21 | 0 | 21 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 42, 167, 287, 540, 636, 760, 846, 932, 968, 998, 1031, 1049, 1067, 1085, 1119, 1142, 1159, 1219, 1242, 1260, 1345 |
| `server/service/windows_zero_touch.go` | 1 | 1 | 0 | 0 | F29 Multi-tenancy | 39 |
| `server/service/windows_zero_touch_test.go` | 6 | 0 | 6 | 0 | F29 Multi-tenancy | 67, 124, 234, 286, 306, 454 |
| `server/worker/apple_mdm.go` | 4 | 4 | 0 | 0 | F16 MDM migration, F17 Zero-touch setup, F22 Enforce disk encryption, F24 Enforce OS updates, F25 Conditional access, F26 Send lock and wipe commands, F27 Deploy certificates, F18 Fully-managed Android | 160, 185, 242, 304 |
| `server/worker/apple_mdm_test.go` | 4 | 0 | 4 | 0 | F26 Send lock and wipe commands, F25 Conditional access | 2040, 2084, 2275, 2481 |
| `server/worker/jira.go` | 3 | 3 | 0 | 0 | F29 Multi-tenancy | 47, 105, 313 |
| `server/worker/jira_test.go` | 5 | 0 | 5 | 0 | F29 Multi-tenancy | 155, 163, 176, 189, 204 |
| `server/worker/zendesk.go` | 3 | 3 | 0 | 0 | F29 Multi-tenancy | 47, 107, 317 |
| `server/worker/zendesk_test.go` | 5 | 0 | 5 | 0 | F29 Multi-tenancy | 236, 244, 256, 268, 281 |
| `tools/jira-integration/main.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 130 |
| `tools/zendesk-integration/main.go` | 1 | 0 | 1 | 0 | F29 Multi-tenancy | 130 |

## 4. M1 Acceptance Evidence

- `docs/GROUND_TRUTH.md` and `docs/FEATURE_DISCOVERY.md` exist in `Heretek-AI/noosphere`.
- Every `ee/` import site (113 imports across 62 files + 6 license notices + 1 `ee/[LICENSE]` ref) is listed in `docs/GROUND_TRUTH.md` section 2 and `docs/spikes/ee-taint.txt`.
- Every premium-gate site (2,329 hits across 420 files) is listed in section 3 above and `docs/spikes/premium-gates.txt`.
- `docs/spikes/fleetdm-com.txt` and `docs/spikes/fleetdm-com-classified.tsv` contain the exhaustive 6,460-line `fleetdm.com` inventory and category assignment.

## 5. M5 Wave A Status (2026-12-28)

- Wave A license-gate removal is complete on branch `m5/wave-a`.
- Entitlement: `server/licensing.LoadLicense` returns a non-expiring `TierPremium` entitlement (`Organization: "Noosphere"`, `AllowDisableTelemetry: true`). `LicenseInfo.IsExpired()` treats a zero expiration as non-expiring and `IsAllowDisableTelemetry()` always returns true.
- Acceptance grep over the whole tree (`LicenseRequiredError|isPremiumTier|IsPremium\(` in `server/`, `cmd/`, `pkg/`, `frontend/`) returns 0 hits; `frontend/src/` does not exist in this repository, so `frontend/` is the verified UI tree.
- All MIT-tree tier checks in F01-F32 are removed, including the boolean `isPremium` plumbing in `server/fleet` profile/agent/script/role validation, service Apple MDM scheduled-update and declaration paths, chart collection cron, and `nooctl` GitOps generation/apply.
- Remaining `ErrMissingLicense` returns are clean-room stubs for features whose upstream implementation lived outside the MIT tree (SCIM, certificate authorities, calendar, Android zero-touch, setup-experience orchestration, AI sessions, and similar), tracked for M7-M8 in section 2. M6 removed the VPP batch/catalog, software installer/self-service, in-house app delivery, AI Profile Builder/policy autofill, and update-registry stubs. They are not license-tier gates.
- Verification: `go test ./server/service/...` exit 0; `go test ./server/fleet/... ./server/mdm/apple/mobileconfig/... ./cmd/noosphere` exit 0; `go test ./cmd/nooctl/fleetctl` exit 0; frontend `yarn test --ci` 594/594 suites passed (6813 passed, 2 todo); `go build ./...` exit 0; M4 license-taint gate and its regression test exit 0.


## 6. M6 Wave B implementation status (2026-12-28)

- Runtime endpoint audit: `rg -n 'fleetdm\.com|fleetctl\.com' server orbit cmd pkg frontend` -> **0 matches** (all Fleet-hosted defaults removed; test/dev fixtures use reserved `.example` domains or the Noosphere site).
- F33/F34: `pkg/appcatalog` now bundles the generated catalog (`pkg/appcatalog/outputs`) for zero-config startup, with self-hosted `NOOSPHERE_MAINTAINED_APPS_BASE_URL` / fallback support and Homebrew, WinGet/Chocolatey, Linux (`.deb`/`.rpm`/Flatpak) ingesters plus `WriteCatalog`. Apple VPP metadata and token flows go directly to Apple; Android uses direct Google client credentials or an explicit self-hosted proxy endpoint. Self-service categories and installer/VPP install flows are implemented.
- F35/F36: `pkg/updates` and `nooctl updates` (`init`, `add`, `roots`, `timestamp`, `serve`) operate on self-hosted TUF repositories with channel/version control; update URLs and root keys come from `NOOSPHERE_UPDATE_URL` / `NOOSPHERE_UPDATE_ROOT_KEYS` (or `--update-url` / `--update-roots`), with no embedded Fleet root metadata.
- F37/F30: Policy SQL autofill and AI profile generation use stored `ai_provider` settings or `NOOSPHERE_AI_BASE_URL` / `NOOSPHERE_AI_API_KEY` / `NOOSPHERE_AI_MODEL` (`NOOSPHERE_AI_LOW_MODEL` / `_HIGH_MODEL` optional), via the OpenAI-compatible `/v1/chat/completions` client. Local gateways that need no API key are supported. `NOOSPHERE_POLICY_AUTOFILL_URL` is only an explicit compatibility/dev override.
- Supporting self-hosted settings: usage analytics requires explicit `NOOSPHERE_ANALYTICS_ENDPOINT`; APNs CSR signing requires `NOOSPHERE_APNS_CSR_SIGNING_URL`; fleetd downloads require `NOOSPHERE_DOWNLOAD_BASE_URL`; conditional-access bridges require explicit `proxy_uri`; MCP schema refresh requires `NOOSPHERE_MCP_SCHEMA_URL` (embedded snapshot otherwise); email asset URLs use `NOOSPHERE_EMAIL_ASSET_BASE_URL` (Noosphere site default).

## M7 Wave C progress (clean-room rebuild)

Branch `m7/wave-c` (stacked on `m6/wave-b` at `e0927a863a`) rebuilds the proprietary
endpoint-control and certificate paths from public specifications; provenance is in
`docs/CLEAN_ROOM_LOG.md`.

- F17 Zero-touch setup: setup-experience software endpoints and orchestration, DDM
  assets, default setup assistant, ABM token management/device release, bootstrap
  packages, and Android zero-touch configuration are implemented.
- F18 Fully-managed Android: zero-touch configuration (`server/mdm/android/service/zero_touch.go`)
  and `ClearPasscode` are implemented; broader AMAPI policy paths remain as previously.
- F22 Enforce disk encryption: BitLocker PIN flow, recovery/disk key rotation, managed
  account passwords and FileVault profile reconciliation override are implemented.
- F23 Recovery lock passcodes: get/rotate host recovery lock password implemented.
- F24 Enforce OS updates: service-side setup/VPP preflight and status paths are in place;
  team-level OS-update persistence and DDM/Windows OS-update profile generation remain gaps.
- F25 Conditional access: `BypassConditionalAccess` device endpoint implemented (enable
  check, failing critical CA policy block, bypass record, activity); broader IdP flows
  remain gaps.
- F26 Send lock and wipe commands: `ClearPasscode`, `CancelHostMDMCommand`, recovery/disk
  key rotation and ABM device release implemented.
- F27 Deploy certificates: clean-room DigiCert, EJBCA, EST, Google CAS and SCEP/NDES
  clients plus certificate authority CRUD, batch apply, validation and base
  `RequestCertificate` implemented; remaining CSR sources and test helpers are listed in
  `docs/CLEAN_ROOM_LOG.md`.
- Added unit coverage in `server/service/certificate_authorities_test.go` and
  `server/service/m7_wave_c_test.go`; integration tests requiring MySQL/Redis were not run.


## M8 Wave C Part 2 progress (clean-room rebuild)

- **F10 Maintenance windows:** patch deadline settings service endpoints, Google Calendar client (business-day scheduling, event CRUD, watch channels, mock provider), and calendar webhook channel validation/queue/recreation implemented.
- **F11/F12 CVSS and CISA KEVs:** `KnownExploit` license gate removed; CVSS/EPSS/CISA KEV metadata projected for all deployments and CVSS sort keys enabled; updated unlocked integration expectations.
- **F31 AI sessions:** host AI sessions list/get/events service methods implemented with authorization, validation, pagination and event ownership checks.
- **F14/F15/F20 IdP provisioning (SCIM 2.0 and Google Workspace):** clean-room SCIM server in `server/scim` (RFC 7643/7644 Users/Groups CRUD and PATCH, filters, pagination, discovery, global-admin authz, admin/API-only endpoint restrictions, Google Workspace mutual exclusion, Fleet-user linking/deprovisioning, last-request telemetry), `ScimDetails` via `ds.ScimLastRequest`, and Google Workspace Admin SDK directory client in `server/googleworkspace` (service-account domain-wide delegation, pagination, limits, outbound `fleethttp` OAuth/API client, `FLEET_TEST_GOOGLE_WORKSPACE_ENDPOINT` seam).
- **F17/F19/F21 SSO and enrollment flows:** SAML MDM SSO, account-driven user enrollment SSO/profile issuance, Windows zero-touch host-bound sign-in, Fleet Desktop device SSO (native one-time code exchange and session gate), DEP profile re-sync on SSO/server URL changes, and setup-experience EULA storage/auth fixes are implemented in `server/service/mdm_sso.go` and `server/service/mdm.go` (`TestSSO`, `TestDeviceSSO`, `TestMDMSSOSetupExperienceHostBinding`, `TestAppleMDMAccountDrivenUserEnrollment`, `TestBYODEnrollmentWithIdPEnabled`, `TestOTAEnrollSSOWithoutAppleDEPProfile`, `TestWindowsZeroTouchHold`, `TestFleetDesktopSSOGateEndToEnd`).
- **Cleanup slice:** personal Apple host lock/wipe refusals with existing public error messages, API endpoint catalog listing (`GET /api/v1/fleet/rest_api`), and available-team summaries for login/`/me`.
- **Platform SSO (PSSO):** OIDC ROPG IdP client, nonce store wiring, device key registration, JWKS/AASA, encrypted and plaintext password login, id_token issuance/claim forwarding, and unlock key request/ECDH exchange (`TestApplePlatformSSO`, `idp_client_test.go`).
- **Software title icons:** admin fetch with VPP fallback, multipart and GitOps hash+filename upload/no-op, activity emission, device-token fetch/redirect, and `SoftwareTitleIconStore` wiring (`TestSoftwareTitleIcons`, `TestSoftwareTitleCustomIconsPermissions`).
- **M8 closeout:** Munki visibility (host macadmins/aggregation) and AI governance/sessions (AI provider/autofill, embedded MCP, host AI sessions) verified against existing implementation and integration tests; fixed host AI session order-key allowlist parity (`agent`, `username`, `model`, `output_token_count`).
- **M7 MDM overrides:** reserved Apple DDM OS-update declarations (fixed and `latest` host-target variables), six-policy Windows OS Updates SyncML profile, and team disk-encryption override parity.
- Remaining follow-ups: full team PATCH/spec settings, SCEP proxy, CSR issuance, and full integration sweep.

- **M7 team PATCH (`m7/team-patch`):** full `ModifyTeam` payload handling (names, secrets/masking, host expiry, features, webhooks, integrations, disk encryption, Apple/Windows OS updates, recovery lock, setup experience, host name templates), plus team CRUD/member/agent-options/secret endpoint contract fixes. Remaining follow-up: `m7/team-specs` (`ApplyTeamSpecs`).

- **M7 team specs (`m7/team-specs`):** full `ApplyTeamSpecs` implementation (filename matching/rename/adoption, authorization and dry-run, duplicate-name rules, agent options, features, host expiry, secrets, software, webhooks/integrations, full MDM payload and side effects) plus setup-assistant EUA guard/DEP sync. Remaining follow-up: `m7/scep-proxy`, `m7/csr-issuance`, integration sweep.

- **M7 SCEP proxy (`m7/scep-proxy`):** implemented SCEP proxy routing/validation, Fleet challenge consumption and expiry handling, profile resend triggers, NDES/Smallstep/custom SCEP CA lookup and upstream proxying for Apple/Windows/Android identifiers. Remaining follow-up: CSR issuance and final sweep.

- **M7 CSR issuance (`m7/csr-issuance`):** completed `RequestCertificate` with strict DER CSR validation, IdP introspection allowlists and host end-user binding, Google CAS certificate verification/error mapping, EST/Hydrant canonical DER forwarding, and NDES/Okta SCEP enrollment client (`server/certs/scep/enrollment.go`). Remaining follow-up: final integration sweep (including pre-existing `TestMDMConfig/deadlineDaysFree` failure).

- **M7 integration sweep (`m7/integration-sweep`):** implemented the conditional-access SCEP depot/endpoint and fixed device-auth team reads/`BypassConditionalAccess` URL-auth gating, managed certificate serial normalization (DigiCert/EJBCA), CA duplicate-name error attribution, team-deletion certificate template removal, and MDM config unit mocks; verified with focused unit and MySQL/Redis integration suites.

- **M7 integration sweep unlocked alignment (`m7/integration-sweep`):** aligned legacy Free-tier integration expectations with M5 unlocked behavior across core and MDM suites, and fixed partial AppConfig PATCH required-field preservation, MCP Content-Type handling, device policy exposure, team-user target authorization, and software-batch polling/deletion checks. Verified with service unit suite, all four MySQL/Redis integration suites, `go build ./...`, `go vet`, and license-taint gates.
