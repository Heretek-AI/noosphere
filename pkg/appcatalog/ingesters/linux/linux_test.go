package linux

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Heretek-AI/noosphere/pkg/appcatalog"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func fakeCommands(t *testing.T, runFn func(context.Context, string, ...string) ([]byte, error)) {
	t.Helper()
	oldRun := runCommand
	runCommand = runFn
	t.Cleanup(func() {
		runCommand = oldRun
	})
}

func TestParseDebFields(t *testing.T) {
	control := `Package: curl
Version: 7.88.1-10
Architecture: amd64
Homepage: https://curl.se/
Description: command line tool for transferring data
 with URL syntax
 .
 second paragraph
`
	fields := parseDebFields([]byte(control))
	for key, want := range map[string]string{
		"package":      "curl",
		"version":      "7.88.1-10",
		"architecture": "amd64",
		"homepage":     "https://curl.se/",
	} {
		if fields[key] != want {
			t.Errorf("field %q = %q, want %q", key, fields[key], want)
		}
	}
	if !strings.Contains(fields["description"], "command line tool") || !strings.Contains(fields["description"], "second paragraph") {
		t.Errorf("description = %q", fields["description"])
	}
}

func TestIngestDebWithFakeCommands(t *testing.T) {
	dir := t.TempDir()
	debPath := writeFile(t, dir, "curl.deb", []byte("fake deb"))

	fakeCommands(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "dpkg-deb" {
			t.Fatalf("unexpected command %q", name)
		}
		if len(args) != 2 || args[0] != "--field" || args[1] != debPath {
			t.Fatalf("unexpected args %#v", args)
		}
		return []byte("Package: curl\nVersion: 7.88.1-10\nArchitecture: amd64\nHomepage: https://curl.se/\nDescription: command line tool\n"), nil
	})

	apps, err := IngestApps(context.Background(), discardLogger(), dir, "")
	if err != nil {
		t.Fatalf("IngestApps: %v", err)
	}
	if len(apps) != 1 {
		t.Fatalf("got %d apps, want 1", len(apps))
	}
	app := apps[0]
	if app.Slug != "curl/linux" || app.Platform() != "linux" {
		t.Errorf("slug = %q platform = %q", app.Slug, app.Platform())
	}
	if app.Name != "curl" || app.Version != "7.88.1-10" || app.UniqueIdentifier != "curl" {
		t.Errorf("identity = %q %q %q", app.Name, app.Version, app.UniqueIdentifier)
	}
	if app.InstallerURL != "https://curl.se/" {
		t.Errorf("installer url = %q", app.InstallerURL)
	}
	if app.InstallScriptRef != "install" || app.UninstallScriptRef != "uninstall" {
		t.Errorf("refs = %q %q", app.InstallScriptRef, app.UninstallScriptRef)
	}
	if !strings.Contains(app.InstallScript, `dpkg -i "$INSTALLER_PATH"`) ||
		!strings.Contains(app.InstallScript, `apt-get install -y "$INSTALLER_PATH"`) {
		t.Errorf("deb install script = \n%s", app.InstallScript)
	}
	if !strings.Contains(app.UninstallScript, "curl") || !strings.Contains(app.UninstallScript, "dpkg -r") {
		t.Errorf("deb uninstall script = \n%s", app.UninstallScript)
	}
	if !strings.Contains(app.Queries.Exists, "deb_packages") ||
		!strings.Contains(app.Queries.Exists, "name = 'curl'") ||
		!strings.Contains(app.Queries.Exists, "install ok installed") {
		t.Errorf("deb exists query = %q", app.Queries.Exists)
	}
	if !strings.Contains(app.Queries.Patched, "deb_packages") ||
		!strings.Contains(app.Queries.Patched, "version != '7.88.1-10'") {
		t.Errorf("deb patched query = %q", app.Queries.Patched)
	}

	// arm64 maps to the orbit linux-arm64 platform suffix.
	fakeCommands(t, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("Package: arm-thing\nVersion: 1.0\nArchitecture: arm64\n"), nil
	})
	armApps, err := IngestApps(context.Background(), discardLogger(), dir, "arm-thing")
	if err != nil {
		t.Fatalf("arm64 IngestApps: %v", err)
	}
	if len(armApps) != 1 || armApps[0].Slug != "arm-thing/linux-arm64" || armApps[0].Platform() != "linux-arm64" {
		t.Fatalf("arm64 apps = %+v", armApps)
	}
}

func TestIngestDebMissingTool(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "foo.deb", []byte("fake"))
	fakeCommands(t, func(_ context.Context, name string, _ ...string) ([]byte, error) {
		return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
	})
	_, err := IngestApps(context.Background(), discardLogger(), dir, "")
	if err == nil {
		t.Fatal("expected error when dpkg-deb is missing")
	}
	if !strings.Contains(err.Error(), "dpkg-deb") {
		t.Errorf("error should name dpkg-deb: %v", err)
	}
}

func TestIngestRPMWithFakeCommands(t *testing.T) {
	dir := t.TempDir()
	rpmPath := writeFile(t, dir, "my-tool.rpm", []byte("fake rpm"))

	fakeCommands(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "rpm" {
			t.Fatalf("unexpected command %q", name)
		}
		if len(args) != 4 || args[0] != "-qp" || args[1] != "--qf" || !strings.Contains(args[2], "%{NAME}") || args[3] != rpmPath {
			t.Fatalf("unexpected rpm args %#v", args)
		}
		return []byte("my-tool\n2.1.0-1\nx86_64\nA useful tool\nhttps://example.com/tool\n"), nil
	})

	apps, err := IngestApps(context.Background(), discardLogger(), dir, "")
	if err != nil {
		t.Fatalf("IngestApps: %v", err)
	}
	if len(apps) != 1 {
		t.Fatalf("got %d apps, want 1", len(apps))
	}
	app := apps[0]
	if app.Slug != "my-tool/linux" || app.Name != "my-tool" || app.Version != "2.1.0-1" {
		t.Errorf("rpm app = %q %q %q", app.Slug, app.Name, app.Version)
	}
	if app.InstallerURL != "https://example.com/tool" {
		t.Errorf("rpm installer url = %q", app.InstallerURL)
	}
	if !strings.Contains(app.InstallScript, `rpm -Uvh "$INSTALLER_PATH"`) {
		t.Errorf("rpm install script = \n%s", app.InstallScript)
	}
	if !strings.Contains(app.UninstallScript, "rpm -e") || !strings.Contains(app.UninstallScript, "my-tool") {
		t.Errorf("rpm uninstall script = \n%s", app.UninstallScript)
	}
	if !strings.Contains(app.Queries.Exists, "rpm_packages") || !strings.Contains(app.Queries.Exists, "name = 'my-tool'") {
		t.Errorf("rpm exists query = %q", app.Queries.Exists)
	}
	if !strings.Contains(app.Queries.Patched, "version != '2.1.0-1'") {
		t.Errorf("rpm patched query = %q", app.Queries.Patched)
	}

	// aarch64 maps to linux-arm64.
	fakeCommands(t, func(context.Context, string, ...string) ([]byte, error) {
		return []byte("arm-tool\n1.0-2\naarch64\nArm tool\n"), nil
	})
	armApps, err := IngestApps(context.Background(), discardLogger(), dir, "arm-tool")
	if err != nil {
		t.Fatalf("arm64 rpm IngestApps: %v", err)
	}
	if len(armApps) != 1 || armApps[0].Slug != "arm-tool/linux-arm64" {
		t.Fatalf("arm64 rpm apps = %+v", armApps)
	}

	fakeCommands(t, func(_ context.Context, name string, _ ...string) ([]byte, error) {
		return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
	})
	if _, err := IngestApps(context.Background(), discardLogger(), dir, ""); err == nil || !strings.Contains(err.Error(), "rpm") {
		t.Fatalf("missing rpm error = %v", err)
	}
}

func TestIngestFlatpakRefAndJSONMetadata(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "refs/org.gnome.Calculator.flatpakref", []byte(`[Flatpak Ref]
Title=Calculator
Name=org.gnome.Calculator
Url=https://dl.flathub.org/repo/
RuntimeRepo=https://dl.flathub.org/repo/flathub.flatpakrepo
Branch=stable
IsRuntime=false
`))
	writeFile(t, dir, "refs/org.example.Runtime.flatpakref", []byte(`[Flatpak Ref]
Title=Runtime
Name=org.example.Runtime
Url=https://dl.flathub.org/repo/
IsRuntime=true
`))
	writeFile(t, dir, "metadata.json", []byte(`[
		{"id":"org.example.App","name":"Example App","version":"1.2.3","url":"https://example.com/example.flatpak","arch":"arm64","sha256":"abc123"},
		{"id":"org.example.Runtime","name":"Runtime","version":"1","url":"https://example.com/runtime.flatpak","is_runtime":true},
		{"id":"org.example.NoUrl","name":"No URL","version":"1.0"}
	]`))
	writeFile(t, dir, "bundle.flatpak", []byte(`{"id":"org.example.Bundle","name":"Bundle","version":"3.4.5","url":"https://example.com/bundle.flatpak"}`))
	writeFile(t, dir, "deb-meta.json", []byte(`{"id":"json-deb","name":"JSON Deb","version":"4.0.0","url":"https://example.com/json-deb.deb","format":"deb","arch":"amd64"}`))

	apps, err := IngestApps(context.Background(), discardLogger(), dir, "")
	if err != nil {
		t.Fatalf("IngestApps: %v", err)
	}
	bySlug := make(map[string]*appcatalog.FMAManifestApp)
	for _, app := range apps {
		bySlug[app.Slug] = app
	}
	if len(bySlug) != 4 {
		t.Fatalf("got %d apps (%v), want 4", len(bySlug), bySlug)
	}
	if _, ok := bySlug["org.example.runtime/linux"]; ok {
		t.Error("runtime entries should be skipped")
	}
	if _, ok := bySlug["org.example.nourl/linux"]; ok {
		t.Error("entry without URL should be skipped")
	}

	calc := bySlug["org.gnome.calculator/linux"]
	if calc == nil {
		t.Fatalf("missing calc app in %v", bySlug)
	}
	if calc.Name != "Calculator" || calc.Version != "stable" || calc.InstallerURL != "https://dl.flathub.org/repo/" {
		t.Errorf("calc = %q %q %q", calc.Name, calc.Version, calc.InstallerURL)
	}
	if !strings.Contains(calc.InstallScript, `flatpak install --from "$INSTALLER_PATH"`) {
		t.Errorf("flatpak install script = \n%s", calc.InstallScript)
	}
	if !strings.Contains(calc.UninstallScript, `flatpak uninstall -y "$PACKAGE_NAME"`) {
		t.Errorf("flatpak uninstall script = \n%s", calc.UninstallScript)
	}

	example := bySlug["org.example.app/linux-arm64"]
	if example == nil {
		t.Fatalf("missing org.example.app/linux-arm64 in %v", bySlug)
	}
	if example.Name != "Example App" || example.Version != "1.2.3" || example.SHA256 != "abc123" {
		t.Errorf("example = %q %q %q", example.Name, example.Version, example.SHA256)
	}
	if example.InstallerURL != "https://example.com/example.flatpak" {
		t.Errorf("example url = %q", example.InstallerURL)
	}

	bundle := bySlug["org.example.bundle/linux"]
	if bundle == nil || bundle.Version != "3.4.5" {
		t.Fatalf("bundle = %+v", bundle)
	}

	jsonDeb := bySlug["json-deb/linux"]
	if jsonDeb == nil {
		t.Fatalf("missing json-deb in %v", bySlug)
	}
	if !strings.Contains(jsonDeb.InstallScript, `dpkg -i "$INSTALLER_PATH"`) {
		t.Errorf("json deb install script = \n%s", jsonDeb.InstallScript)
	}
	if !strings.Contains(jsonDeb.Queries.Exists, "deb_packages") {
		t.Errorf("json deb exists query = %q", jsonDeb.Queries.Exists)
	}
}

func TestIngestJSONMetadataErrorsAndSlugFilter(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "valid.json", []byte(`{"id":"org.example.Valid","name":"Valid","version":"1.0","url":"https://example.com/valid.flatpak"}`))
	writeFile(t, dir, "broken.json", []byte(`{not json`))
	writeFile(t, dir, "badmeta.json", []byte(`{"id":"org.example.Bad","name":"Bad","version":"1.0"}`))

	apps, err := IngestApps(context.Background(), discardLogger(), dir, "org.example.valid")
	if err != nil {
		t.Fatalf("valid slug: %v", err)
	}
	if len(apps) != 1 || apps[0].Slug != "org.example.valid/linux" {
		t.Fatalf("valid slug apps = %+v", apps)
	}

	empty, err := IngestApps(context.Background(), discardLogger(), dir, "org.example.missing")
	if err != nil {
		t.Fatalf("missing slug: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("missing slug result = %#v", empty)
	}

	if _, err := IngestApps(context.Background(), discardLogger(), dir, "broken"); err == nil || !strings.Contains(err.Error(), "broken.json") {
		t.Fatalf("broken explicit target error = %v", err)
	}
	if _, err := IngestApps(context.Background(), discardLogger(), dir, "org.example.bad"); err == nil || !strings.Contains(err.Error(), "direct download url") {
		t.Fatalf("badmeta explicit target error = %v", err)
	}
}

func TestPlatformSuffixAndEscaping(t *testing.T) {
	cases := map[string]string{
		"amd64":   "linux",
		"x86_64":  "linux",
		"arm64":   "linux-arm64",
		"aarch64": "linux-arm64",
		"":        "linux",
		"riscv64": "linux",
	}
	for arch, want := range cases {
		if got := platformSuffix(arch); got != want {
			t.Errorf("platformSuffix(%q) = %q, want %q", arch, got, want)
		}
	}
	if got := sqlQuote("foo'bar"); got != "'foo''bar'" {
		t.Errorf("sqlQuote = %q", got)
	}
	if got := shellQuote("foo'bar"); got != `'foo'\''bar'` {
		t.Errorf("shellQuote = %q", got)
	}
}
