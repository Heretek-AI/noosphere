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
