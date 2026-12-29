package homebrew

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

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find repository root (go.mod)")
		}
		dir = parent
	}
}

func TestIngestAppsFixtures(t *testing.T) {
	fixtureDir := filepath.Join(repoRoot(t), "server", "mdm", "maintainedapps", "testdata")
	apps, err := IngestApps(context.Background(), discardLogger(), fixtureDir, "")
	if err != nil {
		t.Fatalf("IngestApps: %v", err)
	}
	if len(apps) != 20 {
		t.Fatalf("got %d apps, want 20", len(apps))
	}
	for i := 1; i < len(apps); i++ {
		if apps[i-1].Slug > apps[i].Slug {
			t.Fatalf("apps are not sorted by slug: %q before %q", apps[i-1].Slug, apps[i].Slug)
		}
	}

	bySlug := make(map[string]*appcatalog.FMAManifestApp, len(apps))
	for _, app := range apps {
		bySlug[app.Slug] = app
	}

	slack := bySlug["slack/darwin"]
	if slack == nil {
		t.Fatal("missing slack/darwin manifest")
	}
	if slack.Name != "Slack" || slack.Version != "4.40.126" {
		t.Errorf("slack identity = %q/%q", slack.Name, slack.Version)
	}
	if slack.InstallerURL != "https://downloads.slack-edge.com/desktop-releases/mac/arm64/4.40.126/Slack-4.40.126-macOS.dmg" {
		t.Errorf("unexpected slack installer URL %q", slack.InstallerURL)
	}
	if slack.SHA256 != "87dcde01a382e7d4a23f72f0fdd64315b52390dd2d5800df2a645d4316b3bc52" {
		t.Errorf("unexpected slack sha256 %q", slack.SHA256)
	}
	if slack.UniqueIdentifier != "com.tinyspeck.slackmacgap" {
		t.Errorf("slack unique identifier = %q", slack.UniqueIdentifier)
	}
	if slack.InstallScriptRef != "install" || slack.UninstallScriptRef != "uninstall" {
		t.Errorf("unexpected refs %q/%q", slack.InstallScriptRef, slack.UninstallScriptRef)
	}
	if slack.Frozen {
		t.Error("slack should not be frozen")
	}
	if slack.SlugAppName() != "slack" || slack.Platform() != "darwin" {
		t.Errorf("unexpected slug helpers: %q/%q", slack.SlugAppName(), slack.Platform())
	}
	for _, script := range []string{slack.InstallScript, slack.UninstallScript} {
		if !strings.Contains(script, "$INSTALLER_PATH") && !strings.Contains(script, "/Applications") {
			t.Errorf("script missing expected paths: %q", script)
		}
	}
	if !strings.Contains(slack.InstallScript, "$INSTALLER_PATH") ||
		!strings.Contains(slack.InstallScript, "/Applications") ||
		!strings.Contains(slack.InstallScript, "com.tinyspeck.slackmacgap") ||
		!strings.Contains(slack.InstallScript, "Slack.app") ||
		!strings.Contains(slack.InstallScript, "hdiutil attach") ||
		!strings.Contains(slack.InstallScript, "Slack.app") {
		t.Errorf("slack install script missing expected content:\n%s", slack.InstallScript)
	}
	if !strings.Contains(slack.UninstallScript, "com.tinyspeck.slackmacgap") ||
		!strings.Contains(slack.UninstallScript, "Slack.app") ||
		!strings.Contains(slack.UninstallScript, "/Applications") {
		t.Errorf("slack uninstall script missing expected content:\n%s", slack.UninstallScript)
	}
	if want := "SELECT 1 FROM apps WHERE bundle_identifier = 'com.tinyspeck.slackmacgap';"; slack.Queries.Exists != want {
		t.Errorf("slack exists query = %q, want %q", slack.Queries.Exists, want)
	}
	if want := "SELECT 1 FROM apps WHERE bundle_identifier = 'com.tinyspeck.slackmacgap' AND bundle_short_version != '4.40.126';"; slack.Queries.Patched != want {
		t.Errorf("slack patched query = %q, want %q", slack.Queries.Patched, want)
	}

	onePassword := bySlug["1password/darwin"]
	if onePassword == nil {
		t.Fatal("missing 1password/darwin manifest")
	}
	if !strings.Contains(onePassword.InstallScript, "ditto -x -k") {
		t.Errorf("1password zip script should use ditto:\n%s", onePassword.InstallScript)
	}

	boxDrive := bySlug["box-drive/darwin"]
	if boxDrive == nil {
		t.Fatal("missing box-drive/darwin manifest")
	}
	if !strings.Contains(boxDrive.InstallScript, "installer -pkg") {
		t.Errorf("box-drive pkg script should use installer -pkg:\n%s", boxDrive.InstallScript)
	}
	if boxDrive.UniqueIdentifier != "com.box.Box-Local-Com-Server" {
		t.Errorf("box-drive unique identifier = %q", boxDrive.UniqueIdentifier)
	}

	chrome := bySlug["google-chrome/darwin"]
	if chrome == nil {
		t.Fatal("missing google-chrome/darwin manifest")
	}
	if chrome.UniqueIdentifier != "google-chrome" {
		t.Errorf("google-chrome fallback unique identifier = %q, want token", chrome.UniqueIdentifier)
	}
	if !strings.Contains(chrome.Queries.Exists, "name = 'Google Chrome'") {
		t.Errorf("google-chrome exists query should fall back to name: %q", chrome.Queries.Exists)
	}
	if chrome.SHA256 != "no_check" {
		t.Errorf("google-chrome sha256 = %q", chrome.SHA256)
	}
}

func TestIngestAppsSlugFilter(t *testing.T) {
	fixtureDir := filepath.Join(repoRoot(t), "server", "mdm", "maintainedapps", "testdata")
	for _, slug := range []string{"slack", "slack/darwin"} {
		apps, err := IngestApps(context.Background(), discardLogger(), fixtureDir, slug)
		if err != nil {
			t.Fatalf("slug %q: %v", slug, err)
		}
		if len(apps) != 1 || apps[0].Slug != "slack/darwin" {
			t.Fatalf("slug %q: got %+v, want only slack/darwin", slug, apps)
		}
	}

	apps, err := IngestApps(context.Background(), discardLogger(), fixtureDir, "does-not-exist")
	if err != nil {
		t.Fatalf("missing slug: %v", err)
	}
	if apps == nil {
		t.Error("expected non-nil empty slice for unmatched slug")
	}
	if len(apps) != 0 {
		t.Fatalf("missing slug returned %d apps", len(apps))
	}

	if _, err := IngestApps(context.Background(), discardLogger(), fixtureDir, "expected_apps"); err == nil {
		t.Fatal("expected error when explicit slug targets malformed expected_apps.json")
	} else if !strings.Contains(err.Error(), "expected_apps.json") {
		t.Errorf("error should mention path, got %v", err)
	}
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

func TestIngestAppsMalformedDisabledAndVariations(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nested/slack.json", `{
		"token": "slack",
		"name": ["Slack"],
		"url": "https://example.com/Slack-1.2.3.dmg",
		"version": "1.2.3",
		"sha256": "abc",
		"artifacts": [{"uninstall":[{"quit":"com.tinyspeck.slackmacgap"}]},{"app":["Slack.app"]}]
	}`)
	writeFile(t, dir, "broken.json", `{not json`)
	writeFile(t, dir, "disabled.json", `{
		"token": "disabled",
		"name": ["Disabled"],
		"url": "https://example.com/Disabled.dmg",
		"version": "1.0",
		"disabled": true
	}`)
	writeFile(t, dir, "missing-version.json", `{
		"token": "missing-version",
		"name": ["Missing Version"],
		"url": "https://example.com/Missing.dmg"
	}`)
	writeFile(t, dir, "variation-only.json", `{
		"token": "variation-only",
		"name": ["Variation Only"],
		"url": "not a url",
		"version": "1.0.0",
		"sha256": "top",
		"variations": {
			"z": {"url": "https://example.com/arm64.zip", "sha256": "zsha", "version": "1.0.0"},
			"a": {"url": "https://example.com/universal.dmg", "sha256": "asha", "version": "1.1.0"}
		}
	}`)
	writeFile(t, dir, "top-level-wins.json", `{
		"token": "top-level-wins",
		"url": "https://example.com/top.dmg",
		"version": "2.0.0",
		"sha256": "topsha",
		"variations": {"a": {"url": "https://example.com/other.zip", "sha256": "othersha", "version": "9.9.9"}}
	}`)
	writeFile(t, dir, "unnamed.json", `{
		"token": "unnamed",
		"url": "https://example.com/unnamed.dmg",
		"version": "3.0.0"
	}`)

	apps, err := IngestApps(context.Background(), discardLogger(), dir, "")
	if err != nil {
		t.Fatalf("IngestApps full scan: %v", err)
	}
	got := make(map[string]*appcatalog.FMAManifestApp)
	for _, app := range apps {
		got[app.Slug] = app
	}
	if len(got) != 4 {
		t.Fatalf("got %d apps %v, want 4", len(got), got)
	}
	if _, ok := got["disabled/darwin"]; ok {
		t.Error("disabled cask should be skipped")
	}
	if _, ok := got["missing-version/darwin"]; ok {
		t.Error("cask missing version should be skipped")
	}

	variant := got["variation-only/darwin"]
	if variant == nil {
		t.Fatal("missing variation-only app")
	}
	if variant.InstallerURL != "https://example.com/universal.dmg" ||
		variant.SHA256 != "asha" ||
		variant.Version != "1.1.0" {
		t.Errorf("variation selection = %q %q %q, want sorted first valid variation a", variant.InstallerURL, variant.SHA256, variant.Version)
	}
	if !strings.Contains(variant.InstallScript, "hdiutil attach") {
		t.Errorf("dmg variation should use dmg install flow:\n%s", variant.InstallScript)
	}

	topWins := got["top-level-wins/darwin"]
	if topWins == nil {
		t.Fatal("missing top-level-wins app")
	}
	if topWins.InstallerURL != "https://example.com/top.dmg" || topWins.SHA256 != "topsha" || topWins.Version != "2.0.0" {
		t.Errorf("top level should win: %q %q %q", topWins.InstallerURL, topWins.SHA256, topWins.Version)
	}

	unnamed := got["unnamed/darwin"]
	if unnamed == nil {
		t.Fatal("missing unnamed app")
	}
	if unnamed.Name != "unnamed" {
		t.Errorf("name should fall back to token, got %q", unnamed.Name)
	}
	if unnamed.UniqueIdentifier != "unnamed" {
		t.Errorf("unique identifier should fall back to token, got %q", unnamed.UniqueIdentifier)
	}
	if !strings.Contains(unnamed.Queries.Exists, "name = 'unnamed'") {
		t.Errorf("query should fall back to name: %q", unnamed.Queries.Exists)
	}

	// Explicitly targeting the malformed JSON file returns a contextual error.
	if _, err := IngestApps(context.Background(), discardLogger(), dir, "broken"); err == nil {
		t.Fatal("expected error for malformed explicit target")
	} else if !strings.Contains(err.Error(), "broken.json") {
		t.Errorf("error should mention broken.json: %v", err)
	}

	// Explicitly targeting a cask missing required fields also errors.
	if _, err := IngestApps(context.Background(), discardLogger(), dir, "missing-version"); err == nil {
		t.Fatal("expected error for missing-version explicit target")
	} else if !strings.Contains(err.Error(), "missing-version.json") {
		t.Errorf("error should mention missing-version.json: %v", err)
	}

	// Disabled target is skipped consistently (empty result, no error).
	disabledApps, err := IngestApps(context.Background(), discardLogger(), dir, "disabled")
	if err != nil {
		t.Fatalf("disabled explicit target: %v", err)
	}
	if len(disabledApps) != 0 {
		t.Fatalf("disabled explicit target returned %d apps", len(disabledApps))
	}
}

func TestParseDeblikeHelpersNotApplicable(t *testing.T) {
	// Guard against accidental export drift in the package's internal helpers.
	if got := fileToken("/tmp/foo/slack.json"); got != "slack" {
		t.Errorf("fileToken = %q", got)
	}
	if !slugMatches("slack", "slack") || !slugMatches("slack/darwin", "slack") {
		t.Error("slugMatches should accept token and token/darwin")
	}
	if slugMatches("slack/windows", "slack") {
		t.Error("slugMatches should reject other platforms")
	}
	if got := appBundleName("Slack", ""); got != "Slack.app" {
		t.Errorf("appBundleName = %q", got)
	}
	if got := appBundleName("Slack", "Slack.app"); got != "Slack.app" {
		t.Errorf("appBundleName artifact = %q", got)
	}
}
