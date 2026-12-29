package appcatalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteCatalog(t *testing.T) {
	outDir := t.TempDir()
	apps := []*FMAManifestApp{
		{
			Version:            "1.2.3",
			InstallerURL:       "https://example.com/slack-1.2.3.dmg",
			SHA256:             "sha1",
			InstallScriptRef:   "install",
			UninstallScriptRef: "uninstall",
			InstallScript:      "#!/bin/sh\necho install1\n",
			UninstallScript:    "#!/bin/sh\necho uninstall1\n",
			Queries: FMAQueries{
				Exists:  "SELECT 1 FROM apps WHERE bundle_identifier = 'com.tinyspeck.slackmacgap';",
				Patched: "SELECT 1 FROM apps WHERE bundle_identifier = 'com.tinyspeck.slackmacgap' AND bundle_short_version != '1.2.3';",
			},
			DefaultCategories: []string{"Productivity"},
			Slug:              "slack/darwin",
			Name:              "Slack",
			UniqueIdentifier:  "com.tinyspeck.slackmacgap",
		},
		{
			Version:            "2.0.0",
			InstallerURL:       "https://example.com/slack-2.0.0.dmg",
			SHA256:             "sha2",
			InstallScriptRef:   "install",
			UninstallScriptRef: "uninstall",
			InstallScript:      "#!/bin/sh\necho install2\n",
			UninstallScript:    "#!/bin/sh\necho uninstall2\n",
			Queries: FMAQueries{
				Exists:  "SELECT 1 FROM apps WHERE bundle_identifier = 'com.tinyspeck.slackmacgap';",
				Patched: "SELECT 1 FROM apps WHERE bundle_identifier = 'com.tinyspeck.slackmacgap' AND bundle_short_version != '2.0.0';",
			},
			Slug:             "slack/darwin",
			Name:             "Slack",
			UniqueIdentifier: "com.tinyspeck.slackmacgap",
		},
		{
			Version:            "128.0",
			InstallerURL:       "https://example.com/chrome.dmg",
			SHA256:             "sha3",
			InstallScript:      "#!/bin/sh\necho chrome install\n",
			UninstallScriptRef: "uninstall",
			UninstallScript:    "#!/bin/sh\necho chrome uninstall\n",
			Queries: FMAQueries{
				Exists: "SELECT 1 FROM apps WHERE bundle_identifier = 'com.google.Chrome';",
			},
			Slug:             "google-chrome/darwin",
			Name:             "Google Chrome",
			UniqueIdentifier: "com.google.Chrome",
		},
	}

	if err := WriteCatalog(outDir, apps); err != nil {
		t.Fatalf("WriteCatalog: %v", err)
	}

	slackBytes, err := os.ReadFile(filepath.Join(outDir, "slack", "darwin.json"))
	if err != nil {
		t.Fatalf("reading slack manifest: %v", err)
	}
	var slackFile FMAManifestFile
	if err := json.Unmarshal(slackBytes, &slackFile); err != nil {
		t.Fatalf("unmarshaling slack manifest: %v", err)
	}
	if len(slackFile.Versions) != 2 {
		t.Fatalf("slack versions = %d, want 2", len(slackFile.Versions))
	}
	if slackFile.Versions[0].Version != "1.2.3" || slackFile.Versions[1].Version != "2.0.0" {
		t.Errorf("slack versions order = %q, %q", slackFile.Versions[0].Version, slackFile.Versions[1].Version)
	}
	if slackFile.Refs["install"] != "#!/bin/sh\necho install2\n" {
		t.Errorf("slack install ref = %q", slackFile.Refs["install"])
	}
	if slackFile.Refs["uninstall"] != "#!/bin/sh\necho uninstall2\n" {
		t.Errorf("slack uninstall ref = %q", slackFile.Refs["uninstall"])
	}
	if slackFile.Versions[0].Slug != "" || slackFile.Versions[0].Name != "" || slackFile.Versions[0].UniqueIdentifier != "" {
		t.Errorf("identity fields should not leak into per-app versions: %+v", slackFile.Versions[0])
	}
	if strings.Contains(string(slackBytes), `"unique_identifier"`) || strings.Contains(string(slackBytes), `"slug"`) {
		t.Errorf("per-app manifest should not contain identity fields:\n%s", slackBytes)
	}
	if len(slackFile.Versions[0].DefaultCategories) != 1 || slackFile.Versions[0].DefaultCategories[0] != "Productivity" {
		t.Errorf("slack categories = %v", slackFile.Versions[0].DefaultCategories)
	}

	chromeBytes, err := os.ReadFile(filepath.Join(outDir, "google-chrome", "darwin.json"))
	if err != nil {
		t.Fatalf("reading chrome manifest: %v", err)
	}
	var chromeFile FMAManifestFile
	if err := json.Unmarshal(chromeBytes, &chromeFile); err != nil {
		t.Fatalf("unmarshaling chrome manifest: %v", err)
	}
	if len(chromeFile.Versions) != 1 {
		t.Fatalf("chrome versions = %d", len(chromeFile.Versions))
	}
	if chromeFile.Versions[0].InstallScriptRef != "install" {
		t.Errorf("default install ref = %q", chromeFile.Versions[0].InstallScriptRef)
	}
	if chromeFile.Refs["install"] != "#!/bin/sh\necho chrome install\n" ||
		chromeFile.Refs["uninstall"] != "#!/bin/sh\necho chrome uninstall\n" {
		t.Errorf("chrome refs = %#v", chromeFile.Refs)
	}

	listBytes, err := os.ReadFile(filepath.Join(outDir, "apps.json"))
	if err != nil {
		t.Fatalf("reading apps.json: %v", err)
	}
	var listFile FMAListFile
	if err := json.Unmarshal(listBytes, &listFile); err != nil {
		t.Fatalf("unmarshaling apps.json: %v", err)
	}
	if listFile.Version != 2 {
		t.Errorf("apps.json version = %d, want 2", listFile.Version)
	}
	if len(listFile.Apps) != 2 {
		t.Fatalf("apps.json apps = %d, want 2", len(listFile.Apps))
	}
	if listFile.Apps[0].Slug != "google-chrome/darwin" || listFile.Apps[1].Slug != "slack/darwin" {
		t.Errorf("apps.json order = %q, %q", listFile.Apps[0].Slug, listFile.Apps[1].Slug)
	}
	slackEntry := listFile.Apps[1]
	if slackEntry.Name != "Slack" || slackEntry.Platform != "darwin" || slackEntry.UniqueIdentifier != "com.tinyspeck.slackmacgap" {
		t.Errorf("slack list entry = %+v", slackEntry)
	}
	if !strings.Contains(string(listBytes), `"description": ""`) {
		t.Errorf("apps.json should include description field matching FMAListFileApp shape:\n%s", listBytes)
	}
}

func TestWriteCatalogErrors(t *testing.T) {
	if err := WriteCatalog("", []*FMAManifestApp{{Slug: "a/darwin"}}); err == nil {
		t.Error("expected error for empty output dir")
	}
	if err := WriteCatalog(t.TempDir(), []*FMAManifestApp{nil}); err == nil {
		t.Error("expected error for nil app")
	}
	if err := WriteCatalog(t.TempDir(), []*FMAManifestApp{{Slug: "no-platform", Name: "X"}}); err == nil {
		t.Error("expected error for slug without platform")
	}
	if err := WriteCatalog(t.TempDir(), []*FMAManifestApp{{Slug: "../escape/darwin", Name: "X"}}); err == nil {
		t.Error("expected error for unsafe slug")
	}
	outDir := t.TempDir()
	if err := WriteCatalog(outDir, []*FMAManifestApp{{Slug: "empty/darwin", Name: "Empty"}}); err != nil {
		t.Fatalf("empty app write: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "empty", "darwin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"refs": {}`) {
		t.Errorf("empty refs should encode as object:\n%s", raw)
	}
}
