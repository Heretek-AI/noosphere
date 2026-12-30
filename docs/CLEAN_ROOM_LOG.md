# Noosphere Clean-Room Log

This log records how clean-room replacements for the removed proprietary
implementations in M7 (Wave C Part 1: MDM and endpoint controls) were rebuilt.
Each entry names the public specification or vendor documentation used and the
MIT implementation and tests that cover it. Implementation was written from
public specifications and public API documentation only; no proprietary source
or implementation files were consulted.

Branch: `m7/wave-c` (stacked on `m6/wave-b` at `e0927a863a`).

## Sources and specifications

- RFC 7030, Enrollment over Secure Transport (EST): `/cacerts`, `/simplereenroll`,
  `application/pkcs10`, `application/pkcs7-mime`.
- RFC 8894, Simple Certificate Enrollment Protocol (SCEP); NDES challenge
  retrieval implementation notes and the MS SCEP / NDES admin endpoint
  behavior documented by Microsoft and community SCEP clients.
- DigiCert MPKI public API v2 profile lookup (`GET /mpki/api/v2/profile/{id}`)
  and v1 certificate enrollment (`POST /mpki/api/v1/certificate`), X-DC-API-Key
  authentication.
- EJBCA REST API public documentation (`/ejbca/ejbca-rest-api/v1/ca`,
  `/v2/certificate/profile/{name}`, `/v1/certificate/pkcs10enroll`), mutual TLS
  client authentication, PKCS#12 enrollment input.
- Google Cloud Certificate Authority Service public REST API
  (`google.golang.org/api/privateca/v1`): CA pool lookup, certificate creation,
  public key and subject/SAN configuration, service-account JSON credentials.
- Apple MDM protocol and Apple Business Manager / Device Enrollment Program
  public documentation: bootstrap packages, setup assistant, declarative device
  management (DDM) assets, self-service profiles, account-driven enrollment,
  VPP and custom apps, recovery lock and FileVault commands, clear passcode and
  device release.
- Microsoft Windows MDM (SyncML) public documentation, Microsoft Graph and
  Intune enrollment behavior, BitLocker recovery/disk-encryption escrow.
- Android Management API (AMAPI) public documentation, including zero-touch
  enrollment configuration and fully managed device policies.
- fleetd endpoints and setup-experience flow as documented in the public
  Noosphere/Fleet-compatible REST API specifications (request/response shapes
  inferred from the surviving MIT API contract and tests).

## M7 Wave C rebuild inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| BitLocker PIN availability/rotation | `server/service/bitlocker_pin.go` | Windows MDM/BitLocker key rotation docs | `server/service/bitlocker_pin_test.go` |
| Host recovery lock password, disk-encryption key, managed local account password | `server/service/hosts.go` | Apple MDM RecoveryLock/FileVault commands; Windows SetDeviceAccountPolicy / local account password | `server/service/hosts_test.go` (targeted cases) |
| Clear passcode and cancel MDM command | `server/service/mdm.go` | Apple MDM ClearPasscode; Android Management API clearPasscode | unit tests in `server/service` |
| Bootstrap package upload/download/delete | `server/service/apple_mdm.go`, `server/service/service.go`, `server/service/extensions/extensions.go` | Apple MDM bootstrap package payload/public enrollment docs | `server/service/apple_mdm_test.go` |
| Software installer upload ID validation | `server/service/software_installers.go` | REST API multipart contract | `server/service/software_installers_test.go` |
| Default Apple setup assistant profile | `server/service/apple_mdm.go` | Apple Setup Assistant profile schema | `TestGetDefaultMDMAppleSetupAssistantProfile` |
| Apple DDM assets (list/get/download/create/delete/batch set) | `server/service/apple_mdm.go` | Apple Declarative Device Management asset docs | targeted unit tests in `server/service` |
| Self-service Apple configuration profiles | `server/service/apple_mdm.go` | Apple MDM InstallProfile/RemoveProfile | targeted unit tests in `server/service` |
| FileVault profile reconciliation override | `server/service/extensions/extensions.go` | Apple FileVault/FDE profile and recovery key escrow docs | `TestMDMAppleReconcileFileVaultProfile` |
| Android zero-touch configuration | `server/mdm/android/service/zero_touch.go` | Android Management API zero-touch enrollment | `server/mdm/android/service/zero_touch_test.go` |
| Setup experience software selection | `server/service/setup_experience.go` | Setup Experience REST API contract | `TestSetupExperienceSoftwareService` |
| Setup experience orchestration, Orbit/device status | `server/service/setup_experience.go`, `server/service/orbit.go`, `server/service/devices.go` | fleetd setup-experience protocol and MDM enrollment flow | targeted unit tests in `server/service` |
| VPP / in-house / Microsoft Store preflight and setup licensing | `server/service/software_installers.go`, `server/service/extensions/extensions.go` | Apple VPP ManageAppLicense/AssociateAssetsV2, Microsoft Store install API | targeted unit tests in `server/service` |
| Apple Business Manager tokens | `server/service/apple_mdm.go` | Apple Business Manager/DEP API (AccountDetail, tokens, device release) | rewritten ABM tests in `server/service/apple_mdm_test.go` |
| Certificate service clients: DigiCert, EJBCA, EST, Google CAS, SCEP/NDES helpers | `server/certs/digicert`, `server/certs/ejbca`, `server/certs/est`, `server/certs/googlecas`, `server/certs/scep` | Public vendor API docs and RFC 7030/RFC 8894 | unit tests in `server/service/certificate_authorities_test.go` |
| Certificate authority CRUD, validation, batch apply, request certificate | `server/service/certificate_authorities.go` | Fleet-compatible certificate authorities REST API and vendor APIs above | `server/service/certificate_authorities_test.go` |
| Device policies and conditional-access bypass | `server/service/devices.go` | Device-authenticated endpoint contract; Okta/Microsoft conditional access bypass behavior | `TestListDevicePoliciesHiddenFilter`, `TestBypassConditionalAccess` in `m7_wave_c_test.go` |
| MDM migration webhook | `server/service/devices.go` | macOS/Windows MDM migration webhook contract; device eligibility and critical-query refetch window | `server/service/devices_migration_test.go` |
| Clean-room SCEP/EJBCA test servers and UPN helper | `server/certs/{sceptest,ejbcatest,certissue}`, `server/certs/ejbca` | RFC 8894 SCEP, RFC 5280 SAN/OtherName, Microsoft UPN OID `1.3.6.1.4.1.311.20.2.3`, EJBCA REST API | `server/mdm/scep/enrollment/enrollment_test.go`, `server/certs/ejbca/ejbca_test.go`, `server/certs/certissue/certissue_test.go` |
| Apple account provisioning credential check | `server/service/extensions/extensions.go` | OAuth 2.0 client credentials (RFC 6749) against the configured IdP token endpoint | `server/service/extensions/verify_test.go` |
| Patch deadline settings | `server/service/patch_deadline_settings.go` | Patch deadline scheduling API contract; week-order day normalization and HH:MM validation | `TestPatchDeadlineSettings` in `server/service/m8_visibility_test.go` |
| Host AI sessions list/get/events | `server/service/host_ai_sessions.go` | Host AI session API contract (fleetd AI session/event collection); host-scoped authorization | `TestHostAISessionsService` in `server/service/m8_visibility_test.go` |
| Vulnerability CVSS/EPSS/CISA KEV visibility | `server/service/vulnerabilities.go` | NVD CVSS and CISA KEV public feeds (already consumed by `server/vulnerabilities/nvd`); public vulnerability API contract | `TestListVulnerabilitiesUnlocked`; updated `integration_core_software_test.go` |

## Known gaps / follow-ups

The following M7 items still have stubbed or partial handlers in this branch and
are carried forward explicitly rather than hidden:

- Account-driven Apple enrollment SSO URL/profile, MDM SSO initiation, Platform
  SSO (PSSO) endpoints (`PSSONonce`, `PSSORegisterDevice`, `PSSOToken`,
  `PSSOJWKS`, `PSSOAASA`), device SSO initiate/exchange.
- Calendar webhook callback (`CalendarWebhook`).
- Team MDM configuration persistence for OS updates/settings in `ModifyTeam`,
  plus Apple DDM and Windows OS-update profile generation and DEP profile sync
  override (`MDMWindowsEnableOSUpdates`, `MDMWindowsDisableOSUpdates`,
  `MDMAppleEditedAppleOSUpdates`, `MDMAppleSyncDEPProfiles`).
- `RequestCertificate` currently issues via Google CAS and EST/Hydrant; DigiCert,
  EJBCA and SCEP enrollment through caller-supplied CSRs are not yet wired.
- Integration tests that depend on MySQL/Redis were not executed in this
  environment; the clean-room SCEP/EJBCA test helpers now back them.

## M8 identity slice (SCIM 2.0 and Google Workspace)

Branch: `m8/identity` (stacked on `m8/visibility`).

### Sources and specifications

- RFC 7643 (SCIM Core Schema) and RFC 7644 (SCIM Protocol): Users/Groups
  resources, common attributes, filters, PATCH add/replace/remove semantics,
  pagination, discovery endpoints, and SCIM error payloads.
- Public Fleet REST API documentation (`docs/rest-api`, SCIM section):
  resource IDs (`<number>` for Users, `group-<number>` for Groups), required
  attributes (`userName`, `name.givenName`, `name.familyName`), enterprise
  extension `department`, Entra email value-path filter syntax, group
  `excludedAttributes=members`, and `scim/details` response shape.
- Vendored `elimity-com/scim` library (`third_party/scim`, upstream commit
  `172bf2aee9c861ef5471ba1918044d8d5f44397e`) for HTTP dispatch, schema
  validation, PATCH parsing, and SCIM error marshaling.
- Google Admin SDK Directory API public docs (`users.list`, `groups.list`,
  `members.list`), service-account JWT + domain-wide delegation via
  `golang.org/x/oauth2/google`, and public `tools/gw-directory-fake` QA fixture
  documentation plus the 4.95.0 changelog for the outbound-client and
  `FLEET_TEST_GOOGLE_WORKSPACE_ENDPOINT` test seam.
- Public release notes/changelog entries for SCIM deprovisioning (Fleet-user
  link and skipped audit activity), unknown group-member skipping, admin-only
  access, SCIM last-request telemetry, and Google Workspace sync limits.

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| SCIM server, auth, discovery, telemetry | `server/scim/scim.go` | RFC 7643/7644; Fleet REST API SCIM docs; public release notes | `server/scim/scim_test.go` |
| SCIM Users CRUD/PATCH/filter and Fleet-user deprovisioning | `server/scim/users.go`, `server/scim/fleet_users.go` | RFC 7643/7644 User schema/operations; Fleet API contract; deprovisioning changelog | `TestSCIMUsersCRUDAndFilters`, `TestSCIMUserValidationAndDeprovisioning` |
| SCIM Groups CRUD/PATCH/filter/nested members | `server/scim/groups.go` | RFC 7643/7644 Group schema/operations; Fleet API contract | `TestSCIMGroupsCRUDAndPatch` |
| SCIM last-request details service | `server/service/scim.go` | Fleet REST API `GET /fleet/scim/details`; SCIM admin authz policy | `server/service/scim_test.go` |
| Google Workspace directory client | `server/googleworkspace/googleworkspace.go` | Google Admin SDK Directory API; oauth2 service-account JWT; public QA fixture/seam docs; 4.95.0 outbound-client changelog | `server/googleworkspace/googleworkspace_test.go` |

### Known gaps carried forward

- Remaining M8 identity items: SSO/PSSO/device SSO flows, Google Calendar
  client/webhook, software title icons, Munki audit, and AI governance/
  orchestration.
- MySQL/Redis integration suites (including `integration_mdm_sso_test.go`
  `TestSSOWithSCIM` and `server/datastore/mysql/scim_test.go`) were not run in
  this environment because MySQL/Redis are not available; unit/HTTP tests use
  mocks and `httptest` fake Admin SDK servers.
- Verification: `go build ./...`; `go test ./server/scim ./server/googleworkspace ./server/cron ./server/service -count=1` (8334 passed); `bash scripts/ci/license-taint-gate.sh`; `bash scripts/ci/test-license-taint-gate.sh`.

## M8 SSO slice (account-driven enrollment, MDM SSO, device SSO)

Branch: `m8/sso` (stacked on `m8/identity`).

### Sources and specifications

- OASIS SAML 2.0 Core, Bindings, and Web Browser SSO Profile: AuthnRequest
  generation, relay state, assertion signature/audience/InResponseTo validation,
  and single-use assertion handling through the existing `server/sso` package.
- Apple Platform Deployment and MDM protocol public documentation: automatic
  (DEP) enrollment, Account-Driven User Enrollment (ADUE), one-time enrollment
  challenges, AccountConfiguration, and SSO during Setup Assistant.
- Noosphere's public REST API contract and tests for `/mdm/sso`,
  `/mdm/sso/callback`, `/mdm/apple/account_driven_enroll`, and Fleet Desktop
  `/device/{token}/sso`; Windows zero-touch setup-experience contract for
  host-bound IdP sign-in.
- OAuth/SCIM and Secret/SCEP APIs already used by the existing server code for
  IdP account upsert, BYOD IdP sessions, and Device SSO session storage.

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| MDM SSO initiation/callback, IdP account upsert and host binding | `server/service/mdm_sso.go` | SAML 2.0 Web Browser SSO; Noosphere REST API contract; Windows zero-touch setup contract | `server/service/mdm_sso_test.go`; `integration_mdm_sso_test.go`; `integration_mdm_windows_zero_touch_test.go` |
| Account-driven enrollment SSO URL and profile issuance | `server/service/mdm_sso.go` | Apple Account-Driven User Enrollment / MDM protocol; Noosphere API contract | `integration_mdm_ios_ipados_test.go` (`TestAppleMDMAccountDrivenUserEnrollment`); `integration_mdm_apple_enrollment_test.go` |
| Device SSO, native callback code exchange, session gate | `server/service/mdm_sso.go` | Noosphere device-authenticated SSO contract; `shared_mdm` BYOD session helpers | `server/service/mdm_sso_test.go`; `integration_mdm_sso_test.go` (`TestDeviceSSO`); `integration_enterprise_desktop_test.go` |
| DEP profile re-sync on SSO/server URL config changes | `server/service/extensions/extensions.go` | Existing public macOS setup-assistant worker job contract | `TestModifyAppConfigPatches`; `TestModifyAppConfigFleetDesktopSSOActivities`; `integration_mdm_sso_test.go` |
| Setup-experience EULA upload/download fixes exposed by SSO flow | `server/service/mdm.go` | Existing setup-experience EULA contract (`eulas.token varchar(36)`; public tokenized download) | `TestMDMCreateEULATokenFitsColumn` (unit); `TestSSO` integration |

### Known gaps carried forward

- Platform SSO (PSSO), Google Calendar, software title icons, Munki audit,
  AI governance/orchestration, and remaining M7 follow-ups are still pending.
- Personal-host lock/wipe refusal is not enforced by the current service; the
  existing `TestAppleMDMActionsOnPersonalHost` integration test fails on that
  unrelated pre-existing gap.
- Verification: `go build ./...`; `go test ./server/service -count=1`
  (8259 passed); `go test ./server/scim ./server/googleworkspace ./server/cron
  -count=1`; SAML/MySQL/Redis integration tests listed in `docs/NOTES.md`;
  `bash scripts/ci/license-taint-gate.sh`;
  `bash scripts/ci/test-license-taint-gate.sh`.

## M8 cleanup slice (personal-host guards and remaining small service stubs)

Branch: `m8/cleanup` (stacked on `m8/sso`).

### Sources and specifications

- Noosphere public REST contract for host lock/wipe/passcode commands,
  `/api/v1/fleet/rest_api`, and login/`/me` available-team responses.
- Fleet product policy for personal (BYOD) Apple hosts: lock, wipe, and
  ClearPasscode are refused with the existing public error messages; Android
  BYOD hosts still allow work-profile lock/wipe.
- Existing `server/authz` rules for reading API endpoints (global admins and
  team admins only).

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Personal Apple host lock/wipe refusal | `server/service/scripts.go` | Noosphere host command contract; existing `fleet.CantLockPersonalHostsMessage` / `CantWipePersonalHostsMessage` | `integration_mdm_ios_ipados_test.go` (`TestAppleMDMActionsOnPersonalHost`); `TestLockUnlockWipeHostAuth` |
| API endpoint catalog listing | `server/service/api_endpoints.go` | Public `GET /api/v1/fleet/rest_api` contract; `server/authz` `api_endpoint` read rules | `TestListAPIEndpointsAuthz`; `integration_enterprise_auth_test.go` (`TestListAPIEndpoints`) |
| Available teams for user | `server/service/users.go` | Public login and `/me` `available_fleets` response contract | `TestListAvailableTeamsForUser`; `integration_enterprise_teams_test.go` (`TestAvailableTeams`) |

### Verification

- `go test ./server/service -run '^(TestLockUnlockWipeHostAuth|TestWipeHostFreeTierAndroid|TestHostMDMEndpointsMaskCrossFleetDenial|TestListAvailableTeamsForUser|TestListAPIEndpointsAuthz)$' -count=1`
- MySQL/Redis integration: `TestIntegrationsMDM/TestAppleMDMActionsOnPersonalHost`,
  `TestIntegrationsEnterprise/TestAvailableTeams`, `TestIntegrationsEnterprise/TestListAPIEndpoints`.

## M8 Platform SSO slice (Apple PSSO password sync and unlock key exchange)

Branch: `m8/psso` (stacked on `m8/cleanup`).

### Sources and specifications

- Apple Platform SSO / Extensible Single Sign-On public protocol documentation:
  device key registration, single-use nonces, Password and JWT-bearer login,
  embedded encrypted login assertions, JWE ECDH-ES/A256GCM responses with Apple
  party-info (`apu`/`apv`), id_token issuance, and offline user-unlock key request
  and ECDH key exchange.
- RFC 7515/7516/7517/7518 and RFC 7643-style OIDC claims for JOSE/JWT/JWK
  handling; OAuth 2.0 Resource Owner Password Grant (RFC 6749 §4.3) for the
  upstream IdP client.
- Noosphere's public PSSO endpoint contract in `server/service/apple_psso.go`
  and `pkg/mdm/mdmtest/psso.go`; asset bootstrap and profile variable delivery
  already implemented in core.

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| OIDC ROPG IdP client and claim forwarding | `server/mdm/psso/idp_client.go` | RFC 6749 §4.3; OIDC id_token claims | `server/mdm/psso/idp_client_test.go` |
| Nonce issuance, device key registration, JWKS/AASA publishing | `server/service/apple_psso_impl.go`, `server/service/service.go`, `server/service/extensions/extensions.go` | Apple PSSO registration and association document contract; `server/mdm/apple/psso/regtoken` | `server/service/integration_mdm_apple_psso_test.go` (`TestApplePlatformSSO`) |
| Password/encrypted login, id_token signing, key request/exchange | `server/service/apple_psso_impl.go` | Apple PSSO token protocol; `server/mdm/apple/psso/pssocrypto` JOSE primitives | `TestApplePlatformSSO` (login, encrypted login, key request/exchange, replay, invalid IdP/key assertions) |

### Verification

- `go build ./...`; `go vet ./server/service ./server/mdm/psso`;
  `go test ./server/service ./server/mdm/psso -count=1`.
- MySQL/Redis integration: `TestIntegrationsMDM/TestApplePlatformSSO` passed.

## M8 maintenance-window calendar slice (Google Calendar client and webhook)

Branch: `m8/calendar` (stacked on `m8/psso`).

### Sources and specifications

- Google Calendar API v3 public REST contract: event list/insert/get/update/delete,
  push notification channels (`Events.Watch`/`Channels.Stop`), and service
  account JWT domain-wide delegation.
- Noosphere public calendar maintenance-window contract: business-day 30-minute
  slots, event body regeneration, Google push callback validation, event queueing
  under the distributed lock, and channel lifecycle (`server/fleet/calendar.go`,
  `server/cron/calendar_cron.go`, integration tests).

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Google Calendar client and mock provider | `server/calendar/calendar.go` | Google Calendar API v3; service account delegation; existing mock helper contract | `server/calendar/calendar_test.go`; `server/cron/calendar_cron_test.go` |
| Calendar webhook processing, channel validation, lock/queue and replacement | `server/service/calendar.go`, `server/service/service.go`, `server/service/extensions/extensions.go` | Noosphere calendar push-callback contract | `TestIntegrationsEnterprise/TestCalendarEvents`, `TestCalendarEventsTransferringHosts`, `TestCalendarCallback`, `TestCalendarEventBodyUpdate` |

### Verification

- `go build ./...`; `go vet ./server/service ./server/calendar`;
  `go test ./server/service ./server/calendar ./server/cron -count=1`.
- MySQL/Redis integration: all four `TestCalendar*` enterprise tests passed.

## M8 software title icons slice

Branch: `m8/software-icons` (stacked on `m8/calendar`).

### Sources and specifications

- Noosphere public software title icon API contract: multipart upload or
  GitOps `hash_sha256`/`filename` reuse, authenticated fetch with VPP icon
  fallback, device-token fetch/redirect, activity emission, and no-op behavior
  for unchanged GitOps uploads.
- Existing software title icon store contract (`server/fleet/software_title_icons.go`)
  and public `ValidateIcon` limits (PNG, <=100 KiB, 120..1024 px square).

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Admin icon fetch/upload and activity records | `server/service/software_title_icons.go` | Noosphere software title icon API; existing activity types | `TestIntegrationsEnterprise/TestSoftwareTitleIcons`; `TestIntegrationsMDM/TestSoftwareTitleCustomIconsPermissions`; `software_title_icons_test.go` |
| Device icon fetch/redirect path | `server/service/devices.go` | Existing device software title icon endpoint contract | `TestGetSoftwareTitleIcon` helper path |
| Icon store wiring | `server/service/service.go`, `server/service/extensions/extensions.go` | Existing `SoftwareTitleIconStore` service dependency | integration icon suites |

### Verification

- `go build ./...`; `go vet ./server/service ./server/service/extensions`;
  `go test ./server/service -count=1`.
- MySQL/Redis integration: `TestSoftwareTitleIcons` and
  `TestSoftwareTitleCustomIconsPermissions` passed.

## M8 audit closeout (Munki visibility and AI governance/sessions verification)

Branch: `m8/audit-closeout` (stacked on `m8/software-icons`).

### Verification scope and sources

- Public Munki compatibility/visibility contract: `munki_info` osquery ingestion,
  host `macadmins` Munki version/issues, aggregated Munki versions/issues, and
  `GenerateAggregatedMunkiAndMDM` cron. Re-verified against the existing clean-room
  implementation and integration tests rather than rebuilding it.
- Public AI governance/sessions contract: AI provider settings/BYOK, AI Profile
  Builder/autofill, embedded MCP availability/authz/origin checks, and host AI
  session list/get/event endpoints. Re-verified with unit and MySQL/Redis integration tests.

### Defect found and fixed during audit

- Host AI session listing rejected valid datastore-supported order keys
  (`agent`, `username`, `model`, `output_token_count`) with 422 in the service
  layer, contradicting the integration contract. Updated service validation to
  accept the same allowlist as `server/datastore/mysql/host_ai_sessions.go`.

### Verification

- Unit: Munki/MCP/AI-focused `go test ./server/service -run '...'` -> 75 passed.
- Integration (MySQL/Redis):
  - `TestIntegrations/TestGetMacadminsData`, `TestAIProviderSettings`, `TestAIProviderGeneration`.
  - `TestIntegrationsEnterprise/TestEmbeddedMCP`, `TestHostAISessions`.

## M7 MDM override slice (Apple DDM and Windows OS-update profiles, team disk encryption)

Branch: `m7/mdm-overrides` (stacked on `m8/audit-closeout`).

### Sources and specifications

- Apple Declarative Device Management public declaration schema:
  `com.apple.configuration.softwareupdate.enforcement.specific` with
  `TargetOSVersion` and `TargetLocalDateTime`, and Fleet's host-target OS
  variables for the `latest` sentinel.
- Microsoft Update CSP public documentation (`./Device/Vendor/MSFT/Policy/Config/Update`)
  for deadline, grace-period, and no-auto-reboot policies.
- Noosphere public disk-encryption conflict, BitLocker PIN, FileVault profile
  reconciliation, and activity contracts.

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Apple-reserved OS-update DDM declaration upsert/delete | `server/service/extensions/mdm_os_updates.go`, `server/service/extensions/extensions.go` | Apple DDM software-update declaration schema; Fleet target variables | `mdm_os_updates_test.go`; `TestIntegrationsEnterprise/TestMDMAppleOSUpdates` |
| Windows OS Updates SyncML profile upsert/delete | `server/service/extensions/mdm_os_updates.go`, `server/service/extensions/extensions.go` | Microsoft Update CSP | `mdm_os_updates_test.go`; `TestIntegrationsEnterprise/TestMDMWindowsUpdates` |
| Team disk-encryption override parity | `server/service/extensions/extensions.go` | Noosphere disk-encryption settings, BitLocker PIN and FileVault contracts | `TestIntegrationsMDM/TestDiskEncryptionSettingsConflict` (follow-up verification) |

### Verification

- `go test ./server/service/extensions -count=1`.
- MySQL/Redis integration: `TestIntegrationsEnterprise/TestMDMAppleOSUpdates`
  and `TestIntegrationsEnterprise/TestMDMWindowsUpdates` passed.

## M7 team PATCH slice (full ModifyTeam payload handling)

Branch: `m7/team-patch` (stacked on `m7/mdm-overrides`).

### Sources and specifications

- Noosphere public team API contracts: `PATCH`/`POST`/`DELETE /fleets`, enroll secrets, agent options, team users, and `GET /fleets` masking behavior.
- Noosphere public MDM team contracts: disk-encryption flat/per-platform settings and BitLocker PIN validation, Apple/Windows OS update enforcement, recovery-lock password toggles, setup-experience validation, and host name templates.
- Noosphere public webhook/integration contracts: failing-policies/host-status/host-activities webhooks, Jira/Zendesk matching and exclusivity, Google Calendar, and conditional access.

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Shared team config validation/merge and MDM effects | `server/service/team_config.go` | Noosphere team payload, disk-encryption, OS-update, webhook and integration contracts | `TestTeamEndpoints`, `TestTeamPatchPerPlatformDiskEncryption`, `TestAppleOSUpdatesTeamConfig`, `TestWindowsUpdatesTeamConfig`, `TestExternalIntegrationsTeamConfig`, `TestNoTeamWebhookConfig` |
| Team CRUD, secrets, agent options, membership and masking | `server/service/teams.go` | Noosphere team API and authz contracts | `TestTeamAuth`, `TestTeamEndpoints`, `TestModifyTeamEnrollSecrets`, `TestTeamSecretsAreObfuscated`, `TestAvailableTeams` |
| Historical-data PATCH merge and activities | `server/service/team_config.go`, `server/service/teams.go` | Noosphere historical-data activity contract | `TestModifyTeamHistoricalData`, `TestModifyTeamEnableSoftwareInventory` |
| Setup-experience validation and host name templates | `server/service/team_config.go` | Noosphere host name template and setup-experience contracts | `TestTeamHostNameTemplate` (PATCH portion), `TestManualAgentInstallChecksUploadedBootstrapPackage` |

### Verification

- `go test ./server/service -run 'TestTeam|TestApplyTeamSpecs' -count=1`.
- MySQL/Redis integration: `TestIntegrationsEnterprise/TestTeamEndpoints`, `TestModifyTeamEnrollSecrets`, `TestModifyTeamHistoricalData`, `TestModifyTeamEnableSoftwareInventory`, `TestTeamSecretsAreObfuscated`, `TestExternalIntegrationsTeamConfig`, `TestNoTeamWebhookConfig`, `TestTeamConfigIgnoresStoredDetailQueryOverrides`, `TestWindowsUpdatesTeamConfig`, `TestAppleOSUpdatesTeamConfig`, `TestAvailableTeams`, `TestConditionalAccessPolicies`, `TestConditionalAccessBypass`, `TestIntegrationsMDM/TestTeamPatchPerPlatformDiskEncryption`, `TestIntegrationsMDM/TestManualAgentInstallChecksUploadedBootstrapPackage`.

## M7 team specs slice (full ApplyTeamSpecs)

Branch: `m7/team-specs` (stacked on `m7/team-patch`).

### Sources and specifications

- Noosphere public `/spec/fleets` contract: filename-first fleet matching, rename/adoption rules, duplicate name-key errors, authorization fallback for preview/create, dry-run behavior, and applied-spec activities.
- Noosphere public team settings model: agent options, features and historical data, enroll secrets, host expiry, software config, webhooks, integrations, and MDM settings (disk encryption, OS updates, recovery lock, setup experience, host name templates).

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Full `ApplyTeamSpecs` flow and authorization | `server/service/teams.go`, `server/service/team_config.go` | Noosphere `/spec/fleets` matching, rename, duplicate and dry-run contracts | `TestTeamSpecs`, `TestTeamSpecsPermissions`, `TestTeamSpecsPermissionsFilenameMovedInBatch`, `TestFleetNameRules` |
| Team-spec MDM payload and side effects | `server/service/team_config.go` | Noosphere disk-encryption, OS-update, recovery-lock, setup-experience and host-name-template contracts | `TestMDMDiskEncryptionSettingBackwardsCompat`, `TestTeamPatchPerPlatformDiskEncryption`, `TestTeamsMDMAppleDiskEncryption`, `TestSpecTeamsOSUpdatesDeployToHosts`, `TestTeamsMDMRecoveryLockPassword`, `TestTeamHostNameTemplate` |
| Setup assistant and EUA interaction | `server/service/apple_mdm.go`, `server/service/team_config.go` | Noosphere setup-experience end-user authentication and DEP profile contracts | `TestCustomConfigurationWebURL`, `TestHostNameTemplateSecretScope` |
| Software and webhook/integration spec merge | `server/service/team_config.go`, `server/service/teams.go` | Noosphere team software, webhook and integration contracts | `TestApplyTeamsSoftwareConfig`, `TestTeamSpecCreateFailingPoliciesWebhook` |
| Spec presence flags for omitted setup keys | `server/fleet/teams.go`, `server/service/teams.go` | Noosphere partial-spec merge contract | `TestTeamSpecs`, `TestCustomConfigurationWebURL` |

### Verification

- `go test ./server/service -run 'TestTeam|TestApplyTeamSpecs' -count=1`.
- `go build ./...`.
- MySQL/Redis integration: `TestIntegrationsEnterprise/TestTeamSpecs`, `TestTeamSpecsMacOSDiskEncryptionWithoutAppleMDM`, `TestTeamSpecsPermissions`, `TestTeamSpecsPermissionsFilenameMovedInBatch`, `TestTeamHostNameTemplate`, `TestFleetNameRules`, `TestApplyTeamsSoftwareConfig`, `TestTeamConfigHistoricalDataGitOps`, `TestTeamSpecCreateFailingPoliciesWebhook`, `TestTeamSpecsBodySizeLimit`; `TestIntegrationsMDM/TestMDMEnabledAndConfigured`, `TestCustomConfigurationWebURL`, `TestHostNameTemplateSecretScope`, `TestRemovedMDMConfigKeys`, `TestRemovedAppleSettingsKeys`, `TestConfigAndFleetSettingsLeaveOutFormerlySavedKeys`, `TestRemovedSetupExperienceNames`, `TestMDMDiskEncryptionSettingBackwardsCompat`, `TestDiskEncryptionSharedSetting`, `TestBitLockerPINRequiresWindowsDiskEncryption`, `TestBitLockerPINAliasConflict`, `TestTeamsMDMAppleDiskEncryption`, `TestSpecTeamsOSUpdatesDeployToHosts`, `TestTeamsMDMRecoveryLockPassword`, disk profile conflict tests.

## M7 SCEP proxy slice

Branch: `m7/scep-proxy` (stacked on `m7/team-specs`).

### Sources and specifications

- Public SCEP protocol (RFC 8894) operations `GetCACaps`, `GetCACert`, `PKIOperation`, `GetNextCACert`.
- Noosphere public contracts for SCEP proxy identifiers (Apple, Windows, Android), profile status gating, NDES/Smallstep/custom SCEP challenge handling, and upstream error sanitization documented in `server/mdm/scep/SCEP.md` and exercised by integration tests.

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| SCEP proxy operations and identifier/profile/challenge validation | `server/certs/scep/scep.go` | RFC 8894; Noosphere SCEP proxy and challenge contracts | `TestSCEPProxy`, `TestSCEPProxyWithMicrosoftSuffix`, `TestSmallstepSCEPProxy`, `TestSmallstepSCEPProxyWithMicrosoftSuffix` |
| Custom SCEP and challenge expiry/requeue flows | `server/certs/scep/scep.go` | Noosphere one-time challenge and certificate profile retry contracts | `TestCustomSCEPIntegration`, `TestSCEPChallengeExpirationRetriesSmallStep`, `TestSCEPChallengeExpirationRetriesNDES`, `TestCertificateTemplateResend` |
| Windows SCEP proxy path | `server/certs/scep/scep.go` | RFC 8894; Noosphere Windows profile contracts | `TestWindowsDeviceSCEPProfile`, `TestWindowsUserSCEPProfile`, `TestWindowsHardcodedSCEPProfile` |

### Verification

- `go build ./server/certs/scep ./server/service`.
- MySQL/Redis integration tests listed above passed.

## M7 CSR issuance slice

Branch: `m7/csr-issuance` (stacked on `m7/scep-proxy`).

### Sources and specifications

- Public REST API contract for `POST /api/v1/fleet/certificate_authorities/:id/request_certificate`: supported CA types (Hydrant, custom EST, NDES/Okta, Google CAS), CSR `challengePassword`, Google CAS UPN-only SAN shape, PEM/PKCS7 response formats, host end-user binding, and IdP introspection allowlists.
- RFC 2986 PKCS#10 CSR structure and DER encoding rules; RFC 5280 `GeneralName`/SAN forms; RFC 7662 OAuth 2.0 token introspection; RFC 8894 SCEP and the existing `server/mdm/scep/enrollment` client flow.
- Public release notes/changelog and issue #52993 QA requirements for NDES request certificate (400 SCEP fail-info rejection, 503 with `Retry-After: 30`, ISR DER CSR forwarding, script challenge variable), identity controls (`403 Invalid IDP token`, `400 IdP verification is required`), and CSR strict-DER change (`changes/certificate-request-csr-attributes`).
- Google Cloud Certificate Authority Service REST API (`privateca/v1`), including `CustomSans` UPN encoding, `Certificates.create`, token endpoint pinning, and transient/error classification.

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Strict CSR parsing and Google CAS CSR shape | `server/service/certificate_request_csr.go`, `server/service/certificate_request.go` | RFC 2986; `changes/certificate-request-csr-attributes`; public REST API CSR requirements | `TestParseRequestCertificateCSR`, `TestParseRequestCertificateCSRStrictDER`, `TestUPNMatches`, `TestValidateGoogleCASCSR` |
| Request certificate identity safeguards | `server/service/certificate_request.go` | Public REST API identity controls; RFC 7662 introspection; host end-user binding contract | `TestRequestCertificateIdentity`, `TestRequestCertificateAllowAnyIdP` |
| Google CAS issuance and certificate validation | `server/certs/googlecas/googlecas.go`, `server/service/certificate_request.go` | Google CAS REST API; public Google CAS request-certificate contract | `TestRequestCertificateGoogleCAS` |
| EST/Hydrant CSR forwarding and error mapping | `server/certs/est/est.go`, `server/certs/certissue/certissue.go`, `server/service/certificate_request.go` | Public request-certificate QA contract for Hydrant/custom EST | `TestRequestCertificateEST` |
| NDES/Okta SCEP enrollment client and wiring | `server/certs/scep/enrollment.go`, `server/service/service.go`, `server/service/extensions/extensions.go` | RFC 8894; public issue #52993 NDES contract | `TestEnrollmentClient*`, `TestRequestCertificateNDES` (unit and integration) |

### Verification

- `go test ./server/certs/... ./server/service -run 'TestRequestCertificate|TestParseRequestCertificate|TestUPNMatches|TestValidateGoogleCASCSR|TestEnrollmentClient' -count=1` passed (59 tests).
- MySQL/Redis integration `TestIntegrationsMDM/TestRequestCertificateNDES` passed; existing CA integration tests passed (17 tests).

## M7 integration sweep slice

Branch: `m7/integration-sweep` (stacked on `m7/csr-issuance`).

### Sources and specifications

- Public Noosphere conditional-access contract: `GET /api/v1/fleet/conditional_access/idp/{signing_cert,apple/profile,windows/profiles}`, the Okta certificate CN/OU (`fleet-<profile_uuid>`) and URI SAN (`urn:device:fleet:uuid:<host_uuid>` / `urn:device:apple:uuid:<host_uuid>`), host-bound one-time SCEP challenges, and the `conditional_access_scep_serials`, `conditional_access_scep_certificates`, and `mdm_config_assets` schema.
- Public datastore/service contracts exercised by the existing test suite: team deletion, managed certificate profile serial normalization (40-character lowercase zero-padded hex), certificate-authority duplicate-name validation, device-token versus device-URL authentication semantics, and certificate-template cleanup.
- RFC 8894 SCEP and the public REST API `request_certificate` contract (NDES enrollment client).

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Conditional-access SCEP depot and SCEP endpoint | `server/certs/condaccess/depot/depot.go`, `server/certs/condaccess/condaccess.go` | Conditional-access SCEP challenge, CA asset, and certificate schema contracts; Okta certificate CN/OU/URI SAN rules | `TestWindowsConditionalAccessRenderedProfiles`, `TestConditionalAccessAppleProfileOneTimeChallenge` |
| Device-authenticated team reads and token-only bypass gating | `server/service/teams.go`, `server/service/devices.go` | Device-token/device-URL authentication contracts; token-only device routes | `TestDeviceHostConditionalAccessFeatures`, `TestDeviceAuthenticationMethods`, `TestBypassConditionalAccess` |
| Managed certificate serial normalization and CA duplicate attribution | `server/certs/certissue/certissue.go`, `server/certs/ejbca/ejbca.go`, `server/certs/digicert/digicert.go`, `server/service/certificate_authorities.go` | Managed certificate serial storage format; batch CA duplicate-name contract | `TestSerialNumber`, `TestEJBCAIntegration`, `TestDigiCertIntegration`, `TestBatchApplyCertificateAuthorities` |
| Team deletion certificate-template cleanup | `server/datastore/mysql/teams.go` | Team deletion and host certificate-template removal contracts | `TestDeleteTeamCertificateTemplates` |
| Integration regression fixes | `server/service/appconfig_test.go` | MDM OS-update declaration reconciliation contract | `TestMDMConfig`, certificate/SCEP/CA integration suites |

### Verification

- `go test ./server/certs/... ./server/service/extensions ./server/service/svctest ./server/mdm/scep/enrollment -count=1` passed (31 tests).
- `go test ./server/service -count=1` passed (8321 tests).
- MySQL/Redis integration certificate/SCEP/CA suite passed (177 tests); enterprise certificate/team-specs group passed (11 tests); device/conditional-access group passed (17 tests); conditional-access/EJBCA/NDES group passed (9 tests).
- `go build ./...`; `go vet ./server/certs/... ./server/service ./server/datastore/mysql`; `bash scripts/ci/license-taint-gate.sh`; `bash scripts/ci/test-license-taint-gate.sh`.

## M7 integration sweep — unlocked integration alignment

Branch: `m7/integration-sweep` (stacked on `m7/csr-issuance`).

### Sources and specifications

- `docs/NOTES.md` M5/M8 and repository history establishing that Noosphere intentionally removes license tier gates and runs features unlocked.
- Public REST API and domain contracts exercised by the existing integration/unit suites (`server/service/integration_core_*_test.go`, `integration_desktop_test.go`, `integration_mdm_autofill_profiles_test.go`), including fleet/team roles, policy/query label scopes, MDM setup experience and DDM declarations, App Store/Microsoft Store software flows, device authentication endpoints, and software batch status polling.
- Test fixture SHA-256 computed locally from the existing `"fake slack installer"` test bytes; no proprietary tree or implementation was inspected.

### Inventory

| Area | Files | Public spec basis | Tests |
| --- | --- | --- | --- |
| Unlocked core integration expectations | `server/service/integration_core_{software,hosts,hosts_reports,users,policies,labels,queries,misc,appconfig,microsoft_store,microsoft_store_gitops}_test.go`, `integration_desktop_test.go` | M5 unlocked feature contract; public API schemas and status/error semantics | `TestIntegrations` full suite |
| Unlocked MDM autofill fleet validation | `server/service/integration_mdm_autofill_profiles_test.go` | Public autofill configuration-profile API contract | `TestIntegrationsMDM/TestAutofillConfigProfiles` |
| Service fixes surfaced by sweep | `server/service/appconfig.go`, `server/service/mcp.go`, `server/service/devices.go`, `server/service/teams.go`, `server/service/software_installers.go`, `server/service/software_installers_batch.go` | Public AppConfig PATCH merge rules, MCP JSON content-type handling, device-token/device-URL endpoint contracts, team-user authorization invariants, software batch polling authorization and result semantics | `TestAppConfig`, `TestEmbeddedMCPAvailableWithoutPremium`, `TestDeviceAuthenticatedEndpoints`, `TestHostDeviceMappingIDP`, `TestGetBatchSetSoftwareInstallersResultAuth`, enterprise software batch suites |
| Unit test harness compatibility | `server/service/testing_utils_test.go`, `server/service/m6_wave_b_test.go` | Existing mock datastore behavior for new dependency lookups; real SHA-256 check for maintained-app fixture | `TestVPPAuth`, `TestBatchAssociateVPPAppsUsesDirectAppleMetadata`, `TestAddFleetMaintainedAppDownloadsAndRegisters` |

### Verification

- `go test ./server/service -count=1` passed (74.7s).
- `go build ./...`; `go vet ./server/service ./server/certs/... ./server/datastore/mysql`; `bash scripts/ci/license-taint-gate.sh`; `bash scripts/ci/test-license-taint-gate.sh` all passed.
- MySQL/Redis integration suites passed: `TestIntegrations` (76.4s), `TestIntegrationsMDM` (248.5s), `TestIntegrationsEnterprise` (282.8s), `TestIntegrationsInstall` (2.1s).
