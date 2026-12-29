// Package appcatalog defines the manifest types and shared helpers for the
// Fleet-maintained app catalog.
package appcatalog

import (
	"context"
	"embed"
	"io/fs"
	"log/slog"
	"path"
	"strings"
)

// OutputPath is the repository-relative directory where generated catalog
// manifests and the app list (apps.json) are written.
const OutputPath = "pkg/appcatalog/outputs"

//go:embed outputs
var bundledOutputs embed.FS

// BundledOutput returns a manifest or the apps list bundled with the server so
// a fresh installation has a catalog without contacting an external host. The
// path is relative to OutputPath, for example "apps.json" or
// "slack/darwin.json".
func BundledOutput(rel string) ([]byte, error) {
	clean := path.Clean("/" + rel)
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || !fs.ValidPath(clean) {
		return nil, fs.ErrNotExist
	}
	return bundledOutputs.ReadFile(path.Join("outputs", clean))
}

// Ingester generates manifests for the app inputs in inputDir. When slug is
// non-empty, only inputs matching that slug are ingested.
type Ingester func(ctx context.Context, logger *slog.Logger, inputDir string, slug string) ([]*FMAManifestApp, error)

// FMAQueries holds the osquery queries published with an app version.
type FMAQueries struct {
	Exists  string `json:"exists,omitempty"`
	Patched string `json:"patched,omitempty"`
	Open    string `json:"open,omitempty"`
}

// FMAManifestApp describes a single published version of a maintained app.
type FMAManifestApp struct {
	Version            string     `json:"version"`
	InstallerURL       string     `json:"installer_url"`
	SHA256             string     `json:"sha256"`
	InstallScriptRef   string     `json:"install_script_ref"`
	UninstallScriptRef string     `json:"uninstall_script_ref"`
	InstallScript      string     `json:"-"`
	UninstallScript    string     `json:"-"`
	Queries            FMAQueries `json:"queries"`
	DefaultCategories  []string   `json:"default_categories,omitempty"`
	UpgradeCode        string     `json:"upgrade_code,omitempty"`
	PatchQuery         string     `json:"patch_query,omitempty"`
	AppOpenQuery       string     `json:"app_open_query,omitempty"`
	Slug               string     `json:"slug,omitempty"`
	Name               string     `json:"name,omitempty"`
	UniqueIdentifier   string     `json:"unique_identifier,omitempty"`
	Frozen             bool       `json:"frozen,omitempty"`
}

// Platform returns the platform suffix of the app's slug (for example
// "darwin" or "windows"), or "" when the slug has no platform suffix.
func (a *FMAManifestApp) Platform() string {
	if a == nil {
		return ""
	}
	idx := strings.LastIndexByte(a.Slug, '/')
	if idx < 0 {
		return ""
	}
	return a.Slug[idx+1:]
}

// SlugAppName returns the app token from the slug, which is the slug segment
// before "/<platform>".
func (a *FMAManifestApp) SlugAppName() string {
	if a == nil {
		return ""
	}
	token, _, ok := strings.Cut(a.Slug, "/")
	if !ok {
		return a.Slug
	}
	return token
}

// IsEmpty reports whether the app has no manifest content to publish. Identity
// fields such as Slug are ignored so callers can log them for skipped apps.
func (a *FMAManifestApp) IsEmpty() bool {
	if a == nil {
		return true
	}
	return a.Version == "" &&
		a.InstallerURL == "" &&
		a.SHA256 == "" &&
		a.InstallScriptRef == "" &&
		a.UninstallScriptRef == "" &&
		a.InstallScript == "" &&
		a.UninstallScript == "" &&
		a.Queries.Exists == "" &&
		a.Queries.Patched == "" &&
		a.Queries.Open == "" &&
		len(a.DefaultCategories) == 0 &&
		a.UpgradeCode == "" &&
		a.PatchQuery == "" &&
		a.AppOpenQuery == ""
}

// FMAManifestFile is the published manifest for one app, containing its
// versions and the scripts referenced by them.
type FMAManifestFile struct {
	Versions []*FMAManifestApp `json:"versions"`
	Refs     map[string]string `json:"refs"`
}

// FMAListFile is the catalog-wide apps.json file.
type FMAListFile struct {
	Version uint             `json:"version"`
	Apps    []FMAListFileApp `json:"apps"`
}

// FMAListFileApp is one entry in apps.json.
type FMAListFileApp struct {
	Name             string `json:"name"`
	Slug             string `json:"slug"`
	Platform         string `json:"platform"`
	UniqueIdentifier string `json:"unique_identifier"`
	Description      string `json:"description"`
}
