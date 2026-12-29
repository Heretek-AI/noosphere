package winget

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Heretek-AI/noosphere/pkg/appcatalog"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIngestAppsSingleJSONAndChocolatey(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "slack.json", `{
		"PackageIdentifier": "Microsoft.Slack",
		"PackageVersion": "4.40.126",
		"PackageName": "Slack",
		"PackageLocale": "en-US",
		"Publisher": "Slack Technologies",
		"InstallerType": "msi",
		"InstallerUrl": "https://example.com/Slack.msi",
		"InstallerSha256": "abc123",
		"Scope": "machine",
		"AppsAndFeaturesEntries": [
			{"UpgradeCode": "{11111111-2222-3333-4444-555555555555}", "ProductCode": "{AAAA}", "DisplayName": "Slack"}
		]
	}`)
	writeFile(t, dir, "tool.json", `{
		"id": "choco-tool",
		"title": "Choco Tool",
		"version": "2.0.0",
		"url64bit": "https://example.com/tool64.exe",
		"checksum64": "hash64",
		"url": "https://example.com/tool32.exe",
		"checksum": "hash32"
	}`)
	writeFile(t, dir, "disabled.json", `{
		"PackageIdentifier": "Disabled.App",
		"PackageVersion": "1.0.0",
		"PackageName": "Disabled App",
		"InstallerUrl": "https://example.com/disabled.exe",
		"Disabled": true
	}`)

	apps, err := IngestApps(context.Background(), discardLogger(), dir, "")
	if err != nil {
		t.Fatalf("IngestApps: %v", err)
	}
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2", len(apps))
	}
	bySlug := make(map[string]*appcatalog.FMAManifestApp)
	for _, app := range apps {
		bySlug[app.Slug] = app
	}
	if _, ok := bySlug["disabled.app/windows"]; ok {
		t.Error("disabled package should be skipped")
	}

	slack := bySlug["microsoft.slack/windows"]
	if slack == nil {
		t.Fatalf("missing microsoft.slack/windows in %v", bySlug)
	}
	if slack.Name != "Slack" || slack.Version != "4.40.126" {
		t.Errorf("slack = %q %q", slack.Name, slack.Version)
	}
	if slack.InstallerURL != "https://example.com/Slack.msi" || slack.SHA256 != "abc123" {
		t.Errorf("slack installer = %q %q", slack.InstallerURL, slack.SHA256)
	}
	if slack.UpgradeCode != "{11111111-2222-3333-4444-555555555555}" {
		t.Errorf("slack upgrade code = %q", slack.UpgradeCode)
	}
	if slack.UniqueIdentifier != slack.UpgradeCode {
		t.Errorf("slack unique identifier = %q, want upgrade code", slack.UniqueIdentifier)
	}
	if slack.InstallScriptRef != "install" || slack.UninstallScriptRef != "uninstall" {
		t.Errorf("refs = %q %q", slack.InstallScriptRef, slack.UninstallScriptRef)
	}
	if !strings.Contains(slack.InstallScript, "$env:INSTALLER_PATH") || !strings.Contains(slack.InstallScript, "msiexec") {
		t.Errorf("msi install script missing expected content:\n%s", slack.InstallScript)
	}
	if !strings.Contains(slack.UninstallScript, "winget") ||
		!strings.Contains(slack.UninstallScript, "Uninstall") ||
		!strings.Contains(slack.UninstallScript, "{11111111-2222-3333-4444-555555555555}") {
		t.Errorf("uninstall script missing registry/winget/upgrade code content:\n%s", slack.UninstallScript)
	}
	if !strings.Contains(slack.Queries.Exists, "upgrade_code = '{11111111-2222-3333-4444-555555555555}'") {
		t.Errorf("slack exists query = %q", slack.Queries.Exists)
	}
	if !strings.Contains(slack.Queries.Patched, "version != '4.40.126'") {
		t.Errorf("slack patched query = %q", slack.Queries.Patched)
	}
	if slack.SlugAppName() != "microsoft.slack" || slack.Platform() != "windows" {
		t.Errorf("slug helpers = %q %q", slack.SlugAppName(), slack.Platform())
	}

	choco := bySlug["choco-tool/windows"]
	if choco == nil {
		t.Fatalf("missing choco-tool/windows in %v", bySlug)
	}
	if choco.Name != "Choco Tool" || choco.Version != "2.0.0" {
		t.Errorf("choco = %q %q", choco.Name, choco.Version)
	}
	if choco.InstallerURL != "https://example.com/tool64.exe" || choco.SHA256 != "hash64" {
		t.Errorf("choco installer = %q %q, want x64 preferred", choco.InstallerURL, choco.SHA256)
	}
	if !strings.Contains(choco.InstallScript, "Start-Process") {
		t.Errorf("exe install script should use Start-Process:\n%s", choco.InstallScript)
	}
	if !strings.Contains(choco.Queries.Exists, "name = 'Choco Tool'") {
		t.Errorf("choco exists query = %q", choco.Queries.Exists)
	}
	if choco.UniqueIdentifier != "choco-tool" {
		t.Errorf("choco unique identifier = %q, want package id fallback", choco.UniqueIdentifier)
	}
}

func TestIngestAppsMultiFileYAMLAndJSONArray(t *testing.T) {
	dir := t.TempDir()
	multi := filepath.Join(dir, "manifests", "Microsoft", "PowerToys")
	writeFile(t, multi, "Microsoft.PowerToys.version.yaml", `PackageIdentifier: Microsoft.PowerToys
PackageVersion: 0.81.1
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.4.0
`)
	writeFile(t, multi, "Microsoft.PowerToys.installer.yaml", `PackageIdentifier: Microsoft.PowerToys
PackageVersion: 0.81.1
InstallerLocale: en-US
InstallerType: exe
Scope: machine
Installers:
  - Architecture: arm64
    InstallerUrl: https://example.com/PowerToys-arm64.exe
    InstallerSha256: armhash
  - Architecture: x64
    InstallerUrl: https://example.com/PowerToys-x64.exe
    InstallerSha256: x64hash
    InstallerType: inno
  - Architecture: x86
    InstallerUrl: https://example.com/PowerToys-x86.exe
    InstallerSha256: x86hash
ManifestType: installer
ManifestVersion: 1.4.0
`)
	writeFile(t, multi, "Microsoft.PowerToys.locale.en-US.yaml", `PackageIdentifier: Microsoft.PowerToys
PackageVersion: 0.81.1
PackageLocale: en-US
Publisher: Microsoft Corp.
PackageName: PowerToys
ShortDescription: Windows utilities
ManifestType: defaultLocale
ManifestVersion: 1.4.0
`)
	writeFile(t, dir, "apps.yaml", `- PackageIdentifier: Example.ArrayApp
  PackageVersion: 1.0.0
  PackageName: Array App
  InstallerUrl: https://example.com/array.exe
  InstallerSha256: arrayhash
  Installers:
    - Architecture: arm64
      InstallerUrl: https://example.com/array-arm64.exe
      InstallerSha256: armhash
    - Architecture: x64
      InstallerUrl: https://example.com/array-x64.exe
      InstallerSha256: x64hash
`)

	apps, err := IngestApps(context.Background(), discardLogger(), dir, "")
	if err != nil {
		t.Fatalf("IngestApps: %v", err)
	}
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2", len(apps))
	}
	if apps[0].Slug >= apps[1].Slug {
		t.Errorf("apps not sorted: %q then %q", apps[0].Slug, apps[1].Slug)
	}
	bySlug := make(map[string]*appcatalog.FMAManifestApp)
	for _, app := range apps {
		bySlug[app.Slug] = app
	}

	pt := bySlug["microsoft.powertoys/windows"]
	if pt == nil {
		t.Fatalf("missing microsoft.powertoys/windows in %v", bySlug)
	}
	if pt.Name != "PowerToys" || pt.Version != "0.81.1" {
		t.Errorf("pt = %q %q", pt.Name, pt.Version)
	}
	if pt.InstallerURL != "https://example.com/PowerToys-x64.exe" || pt.SHA256 != "x64hash" {
		t.Errorf("pt installer = %q %q, want x64", pt.InstallerURL, pt.SHA256)
	}
	if !strings.Contains(pt.InstallScript, "Start-Process") || !strings.Contains(pt.InstallScript, "/VERYSILENT") {
		t.Errorf("pt exe/inno script = \n%s", pt.InstallScript)
	}
	if pt.UniqueIdentifier != "Microsoft.PowerToys" {
		t.Errorf("pt unique identifier = %q", pt.UniqueIdentifier)
	}

	arr := bySlug["example.arrayapp/windows"]
	if arr == nil {
		t.Fatalf("missing example.arrayapp/windows in %v", bySlug)
	}
	if arr.InstallerURL != "https://example.com/array-x64.exe" || arr.SHA256 != "x64hash" {
		t.Errorf("array installer = %q %q, want x64", arr.InstallerURL, arr.SHA256)
	}
	if arr.Name != "Array App" {
		t.Errorf("array name = %q", arr.Name)
	}
}

func TestIngestAppsSlugFilterErrorsAndEscaping(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "good.json", `{
		"PackageIdentifier": "Contoso.App",
		"PackageVersion": "1.2.3",
		"PackageName": "O'Reilly App",
		"InstallerUrl": "https://example.com/app.exe",
		"InstallerSha256": "hash"
	}`)
	writeFile(t, dir, "missing-url.yaml", `PackageIdentifier: Missing.Url
PackageVersion: 1.0.0
PackageName: Missing URL
`)
	writeFile(t, dir, "broken.json", `{invalid`)
	writeFile(t, dir, "missing-version.json", `{
		"PackageIdentifier": "Missing.Version",
		"PackageName": "Missing Version",
		"InstallerUrl": "https://example.com/mv.exe"
	}`)

	for _, slug := range []string{"contoso.app", "contoso.app/windows"} {
		apps, err := IngestApps(context.Background(), discardLogger(), dir, slug)
		if err != nil {
			t.Fatalf("slug %q: %v", slug, err)
		}
		if len(apps) != 1 || apps[0].Slug != "contoso.app/windows" {
			t.Fatalf("slug %q: got %+v", slug, apps)
		}
		if want := "SELECT 1 FROM programs WHERE name = 'O''Reilly App';"; apps[0].Queries.Exists != want {
			t.Errorf("exists query = %q, want %q", apps[0].Queries.Exists, want)
		}
		if want := "SELECT 1 FROM programs WHERE name = 'O''Reilly App' AND version != '1.2.3';"; apps[0].Queries.Patched != want {
			t.Errorf("patched query = %q, want %q", apps[0].Queries.Patched, want)
		}
	}

	empty, err := IngestApps(context.Background(), discardLogger(), dir, "not.present")
	if err != nil {
		t.Fatalf("unmatched slug: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("unmatched slug returned %#v", empty)
	}

	if _, err := IngestApps(context.Background(), discardLogger(), dir, "missing.url"); err == nil {
		t.Fatal("expected error for missing InstallerUrl")
	} else if !strings.Contains(err.Error(), "missing-url.yaml") {
		t.Errorf("error should mention missing-url.yaml: %v", err)
	}
	if _, err := IngestApps(context.Background(), discardLogger(), dir, "missing.version"); err == nil {
		t.Fatal("expected error for missing PackageVersion")
	} else if !strings.Contains(err.Error(), "Missing.Version") {
		t.Errorf("error should mention package: %v", err)
	}
	if _, err := IngestApps(context.Background(), discardLogger(), dir, "broken"); err == nil {
		t.Fatal("expected error for malformed explicit target")
	} else if !strings.Contains(err.Error(), "broken.json") {
		t.Errorf("error should mention broken.json: %v", err)
	}
}

func TestSlugToken(t *testing.T) {
	cases := map[string]string{
		"Microsoft.Slack":     "microsoft.slack",
		"Foo/Bar Baz":         "foo-bar-baz",
		"Foo\\Bar":            "foo-bar",
		"Vendor.Package-Name": "vendor.package-name",
		"  Trim  Me  ":        "trim-me",
	}
	for input, want := range cases {
		if got := slugToken(input); got != want {
			t.Errorf("slugToken(%q) = %q, want %q", input, got, want)
		}
	}
}
