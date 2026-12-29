// Package homebrew ingests Homebrew cask metadata into Fleet-maintained app
// manifests.
package homebrew

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Heretek-AI/noosphere/pkg/appcatalog"
)

const platformDarwin = "darwin"

// stringSlice accepts either a JSON string or an array of strings. Homebrew
// normally emits arrays for fields like "name", but accepting a scalar keeps
// hand-written fixture files simple.
type stringSlice []string

func (s *stringSlice) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*s = nil
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var single string
		if err := json.Unmarshal(data, &single); err != nil {
			return err
		}
		if strings.TrimSpace(single) == "" {
			*s = nil
		} else {
			*s = []string{single}
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("expected string or string array: %w", err)
	}
	*s = list
	return nil
}

type caskVariation struct {
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Version string `json:"version"`
}

type cask struct {
	Token      string                       `json:"token"`
	FullToken  string                       `json:"full_token"`
	Name       stringSlice                  `json:"name"`
	Desc       string                       `json:"desc"`
	URL        string                       `json:"url"`
	Version    string                       `json:"version"`
	SHA256     string                       `json:"sha256"`
	Artifacts  []map[string]json.RawMessage `json:"artifacts"`
	Variations map[string]caskVariation     `json:"variations"`
	Disabled   bool                         `json:"disabled"`
}

// IngestApps returns the app manifests generated from the Homebrew cask inputs
// in inputDir. When slug is non-empty, only the cask whose generated slug
// (<token>/darwin) or token matches slug is returned.
func IngestApps(ctx context.Context, logger *slog.Logger, inputDir string, slug string) ([]*appcatalog.FMAManifestApp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = slog.Default()
	}

	var files []string
	err := filepath.WalkDir(inputDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.EqualFold(filepath.Ext(p), ".json") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("homebrew: scanning %s: %w", inputDir, err)
	}
	sort.Strings(files)

	requestedSlug := strings.TrimSpace(slug)
	apps := make([]*appcatalog.FMAManifestApp, 0)
	for _, filePath := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		raw, err := os.ReadFile(filePath)
		if err != nil {
			if slugTargetsFile(requestedSlug, filePath) {
				return nil, fmt.Errorf("homebrew: reading %s: %w", filePath, err)
			}
			logger.WarnContext(ctx, "skipping unreadable Homebrew cask", "path", filePath, "err", err)
			continue
		}

		var c cask
		if err := json.Unmarshal(raw, &c); err != nil {
			if slugTargetsFile(requestedSlug, filePath) {
				return nil, fmt.Errorf("homebrew: parsing %s: %w", filePath, err)
			}
			logger.WarnContext(ctx, "skipping malformed Homebrew cask", "path", filePath, "err", err)
			continue
		}

		token := strings.TrimSpace(c.Token)
		matchToken := token
		if matchToken == "" {
			matchToken = fileToken(filePath)
		}
		if requestedSlug != "" && !slugMatches(requestedSlug, matchToken) {
			continue
		}

		if c.Disabled {
			logger.InfoContext(ctx, "skipping disabled Homebrew cask", "path", filePath, "token", token)
			continue
		}

		appName, bundleID, hasPkg := parseArtifacts(c.Artifacts)
		if token == "" {
			if requestedSlug != "" {
				return nil, fmt.Errorf("homebrew: %s: missing required field token", filePath)
			}
			logger.WarnContext(ctx, "skipping Homebrew cask missing token", "path", filePath)
			continue
		}

		name := token
		for _, n := range c.Name {
			if trimmed := strings.TrimSpace(n); trimmed != "" {
				name = trimmed
				break
			}
		}

		version := strings.TrimSpace(c.Version)
		installerURL := strings.TrimSpace(c.URL)
		sha256 := strings.TrimSpace(c.SHA256)

		if !validInstallerURL(installerURL) {
			// Some casks (and newer Homebrew API output) only carry a usable
			// URL in variations, or have a top-level URL that is a template.
			// Choose deterministically by sorted variation key so repeated runs
			// generate identical manifests.
			if v, ok := firstValidVariation(c.Variations); ok {
				if strings.TrimSpace(v.URL) != "" {
					installerURL = strings.TrimSpace(v.URL)
				}
				if strings.TrimSpace(v.SHA256) != "" {
					sha256 = strings.TrimSpace(v.SHA256)
				}
				if strings.TrimSpace(v.Version) != "" {
					version = strings.TrimSpace(v.Version)
				}
			}
		}

		if version == "" || !validInstallerURL(installerURL) {
			if requestedSlug != "" {
				return nil, fmt.Errorf("homebrew: %s: cask %q is missing a valid version or installer url", filePath, token)
			}
			logger.WarnContext(ctx, "skipping Homebrew cask with missing version or installer url", "path", filePath, "token", token)
			continue
		}

		appBundle := appBundleName(name, appName)
		format := installerFormat(installerURL, hasPkg)

		uniqueIdentifier := bundleID
		if uniqueIdentifier == "" {
			uniqueIdentifier = token
		}

		app := &appcatalog.FMAManifestApp{
			Version:            version,
			InstallerURL:       installerURL,
			SHA256:             sha256,
			InstallScriptRef:   "install",
			UninstallScriptRef: "uninstall",
			InstallScript:      installScript(name, appBundle, bundleID, format),
			UninstallScript:    uninstallScript(name, appBundle, bundleID),
			Queries:            queries(name, bundleID, version),
			Slug:               token + "/" + platformDarwin,
			Name:               name,
			UniqueIdentifier:   uniqueIdentifier,
			Frozen:             false,
		}
		apps = append(apps, app)
	}

	sort.Slice(apps, func(i, j int) bool {
		if apps[i].Slug != apps[j].Slug {
			return apps[i].Slug < apps[j].Slug
		}
		if apps[i].Version != apps[j].Version {
			return apps[i].Version < apps[j].Version
		}
		return apps[i].InstallerURL < apps[j].InstallerURL
	})

	return apps, nil
}

// parseArtifacts extracts the first usable bundle identifier and app bundle
// name from the cask's artifacts section. It also reports whether a pkg
// artifact is present, which determines the installer script format.
func parseArtifacts(artifacts []map[string]json.RawMessage) (appName string, bundleID string, hasPkg bool) {
	for _, artifact := range artifacts {
		if artifact == nil {
			continue
		}
		if raw, ok := artifact["uninstall"]; ok {
			for _, entry := range decodeObjectOrList(raw) {
				if quitRaw, ok := entry["quit"]; ok {
					if bundleID == "" {
						for _, id := range decodeStringOrList(quitRaw) {
							if trimmed := strings.TrimSpace(id); trimmed != "" {
								bundleID = trimmed
								break
							}
						}
					}
				}
				if bundleID == "" {
					if id := lookupString(entry, "bundle_identifier", "bundle_id"); id != "" {
						bundleID = id
					}
				}
			}
		}
		if raw, ok := artifact["app"]; ok {
			for _, item := range decodeRawList(raw) {
				var name string
				if err := json.Unmarshal(item, &name); err == nil {
					if trimmed := strings.TrimSpace(name); trimmed != "" && appName == "" {
						appName = trimmed
					}
					continue
				}
				var obj map[string]json.RawMessage
				if err := json.Unmarshal(item, &obj); err == nil {
					if appName == "" {
						appName = lookupString(obj, "name", "app", "target")
					}
					if bundleID == "" {
						bundleID = lookupString(obj, "bundle_identifier", "bundle_id")
					}
				}
			}
		}
		if raw, ok := artifact["pkg"]; ok && len(decodeRawList(raw)) > 0 {
			hasPkg = true
		}
	}
	return appName, bundleID, hasPkg
}

func lookupString(obj map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		for _, value := range decodeStringOrList(raw) {
			if trimmed := strings.TrimSpace(value); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func decodeObjectOrList(raw json.RawMessage) []map[string]json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var single map[string]json.RawMessage
		if json.Unmarshal(raw, &single) == nil {
			return []map[string]json.RawMessage{single}
		}
		return nil
	}
	var list []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	return list
}

func decodeRawList(raw json.RawMessage) []json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) == nil {
			return list
		}
		return nil
	}
	return []json.RawMessage{raw}
}

func decodeStringOrList(raw json.RawMessage) []string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var single string
		if json.Unmarshal(raw, &single) == nil {
			return []string{single}
		}
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	return nil
}

func firstValidVariation(variations map[string]caskVariation) (caskVariation, bool) {
	if len(variations) == 0 {
		return caskVariation{}, false
	}
	keys := make([]string, 0, len(variations))
	for key := range variations {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		v := variations[key]
		if validInstallerURL(v.URL) {
			return v, true
		}
	}
	return caskVariation{}, false
}

func validInstallerURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

func appBundleName(name, artifactName string) string {
	if trimmed := safeBundleName(artifactName); trimmed != "" {
		if strings.HasSuffix(strings.ToLower(trimmed), ".app") {
			return trimmed
		}
		return trimmed + ".app"
	}
	name = safeBundleName(name)
	if name == "" {
		name = "Application"
	}
	if strings.HasSuffix(strings.ToLower(name), ".app") {
		return name
	}
	return name + ".app"
}

// safeBundleName keeps a cask-provided app bundle name confined to a single
// path component so scripts never rm or copy outside /Applications.
func safeBundleName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = strings.ReplaceAll(value, "\\", "/")
	base := path.Base(value)
	base = strings.Map(func(r rune) rune {
		if r < 0x20 {
			return -1
		}
		return r
	}, base)
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == "/" || base == ".." {
		return ""
	}
	return base
}

func installerFormat(installerURL string, hasPkg bool) string {
	if hasPkg {
		return "pkg"
	}
	rawPath := installerURL
	if u, err := url.Parse(installerURL); err == nil && u.Path != "" {
		rawPath = u.Path
	}
	lower := strings.ToLower(rawPath)
	switch path.Ext(lower) {
	case ".dmg":
		return "dmg"
	case ".pkg":
		return "pkg"
	case ".zip":
		return "zip"
	}
	switch {
	case strings.Contains(lower, ".pkg"):
		return "pkg"
	case strings.Contains(lower, ".zip"):
		return "zip"
	default:
		// Most casks without an extension in the URL distribute a DMG; the
		// generated script also handles a mounted volume containing any .app.
		return "dmg"
	}
}

func fileToken(filePath string) string {
	base := filepath.Base(filePath)
	return strings.TrimSuffix(base, filepath.Ext(base))
}

func slugMatches(requested, token string) bool {
	requested = strings.TrimSpace(requested)
	token = strings.TrimSpace(token)
	if requested == "" {
		return true
	}
	if token == "" {
		return false
	}
	if requested == token || requested == token+"/"+platformDarwin {
		return true
	}
	return strings.EqualFold(requested, token) || strings.EqualFold(requested, token+"/"+platformDarwin)
}

func slugTargetsFile(requested, filePath string) bool {
	if strings.TrimSpace(requested) == "" {
		return false
	}
	return slugMatches(requested, fileToken(filePath))
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func installScript(name, appBundle, bundleID, format string) string {
	quotedApp := shellQuote(appBundle)
	quotedBundle := shellQuote(bundleID)
	switch format {
	case "pkg":
		return "#!/bin/sh\n" +
			"# Deterministic install script generated from Homebrew cask metadata.\n" +
			"# The pkg installer places the app bundle in /Applications/.\n" +
			"set -eu\n" +
			"APPDIR=\"/Applications/\"\n" +
			"APP_NAME=" + quotedApp + "\n" +
			"BUNDLE_ID=" + quotedBundle + "\n" +
			"installer -pkg \"$INSTALLER_PATH\" -target /\n"
	case "zip":
		return "#!/bin/sh\n" +
			"# Deterministic install script generated from Homebrew cask metadata.\n" +
			"# Fleet provides the downloaded installer in $INSTALLER_PATH; the app bundle is copied into /Applications/.\n" +
			"set -eu\n" +
			"APPDIR=\"/Applications/\"\n" +
			"APP_NAME=" + quotedApp + "\n" +
			"BUNDLE_ID=" + quotedBundle + "\n" +
			"STAGE=$(mktemp -d \"${TMPDIR:-/tmp}/fma-zip.XXXXXX\")\n" +
			"cleanup() { rm -rf \"$STAGE\"; }\n" +
			"trap cleanup EXIT HUP INT TERM\n" +
			"ditto -x -k \"$INSTALLER_PATH\" \"$STAGE\"\n" +
			"SOURCE_APP=\"$STAGE/$APP_NAME\"\n" +
			"if [ ! -d \"$SOURCE_APP\" ]; then\n" +
			"  for candidate in \"$STAGE\"/*.app; do\n" +
			"    if [ -d \"$candidate\" ]; then SOURCE_APP=\"$candidate\"; break; fi\n" +
			"  done\n" +
			"fi\n" +
			"if [ ! -d \"$SOURCE_APP\" ]; then\n" +
			"  echo \"No .app bundle found in archive for $APP_NAME\" >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"rm -rf \"$APPDIR$APP_NAME\"\n" +
			"cp -R \"$SOURCE_APP\" \"$APPDIR$APP_NAME\"\n"
	default: // dmg
		return "#!/bin/sh\n" +
			"# Deterministic install script generated from Homebrew cask metadata.\n" +
			"# Fleet provides the downloaded installer in $INSTALLER_PATH; the app bundle is copied into /Applications/.\n" +
			"set -eu\n" +
			"APPDIR=\"/Applications/\"\n" +
			"APP_NAME=" + quotedApp + "\n" +
			"BUNDLE_ID=" + quotedBundle + "\n" +
			"MOUNT_POINT=$(mktemp -d \"${TMPDIR:-/tmp}/fma-dmg.XXXXXX\")\n" +
			"cleanup() {\n" +
			"  hdiutil detach \"$MOUNT_POINT\" >/dev/null 2>&1 || true\n" +
			"  rmdir \"$MOUNT_POINT\" >/dev/null 2>&1 || true\n" +
			"}\n" +
			"trap cleanup EXIT HUP INT TERM\n" +
			"hdiutil attach -nobrowse -readonly -mountpoint \"$MOUNT_POINT\" \"$INSTALLER_PATH\" >/dev/null\n" +
			"SOURCE_APP=\"$MOUNT_POINT/$APP_NAME\"\n" +
			"if [ ! -d \"$SOURCE_APP\" ]; then\n" +
			"  for candidate in \"$MOUNT_POINT\"/*.app; do\n" +
			"    if [ -d \"$candidate\" ]; then SOURCE_APP=\"$candidate\"; break; fi\n" +
			"  done\n" +
			"fi\n" +
			"if [ ! -d \"$SOURCE_APP\" ]; then\n" +
			"  echo \"No .app bundle found in mounted disk image for $APP_NAME\" >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"rm -rf \"$APPDIR$APP_NAME\"\n" +
			"cp -R \"$SOURCE_APP\" \"$APPDIR$APP_NAME\"\n"
	}
}

func uninstallScript(name, appBundle, bundleID string) string {
	quotedApp := shellQuote(appBundle)
	quotedBundle := shellQuote(bundleID)
	return "#!/bin/sh\n" +
		"# Deterministic uninstall script generated from Homebrew cask metadata.\n" +
		"# Quit the app by bundle id when possible, then remove the bundle from /Applications/.\n" +
		"set -eu\n" +
		"APPDIR=\"/Applications/\"\n" +
		"APP_NAME=" + quotedApp + "\n" +
		"BUNDLE_ID=" + quotedBundle + "\n" +
		"if [ -n \"$BUNDLE_ID\" ] && command -v osascript >/dev/null 2>&1; then\n" +
		"  osascript - \"$BUNDLE_ID\" >/dev/null 2>&1 <<'APPLESCRIPT' || true\n" +
		"on run argv\n" +
		"  tell application id (item 1 of argv) to quit\n" +
		"end run\n" +
		"APPLESCRIPT\n" +
		"fi\n" +
		"if [ -n \"$APP_NAME\" ]; then\n" +
		"  rm -rf \"$APPDIR$APP_NAME\"\n" +
		"fi\n"
}

func sqlQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func queries(name, bundleID, version string) appcatalog.FMAQueries {
	predicate := "bundle_identifier = " + sqlQuote(bundleID)
	if strings.TrimSpace(bundleID) == "" {
		// Without a bundle id, fall back to matching the apps table by name.
		predicate = "name = " + sqlQuote(name)
	}
	return appcatalog.FMAQueries{
		Exists:  fmt.Sprintf("SELECT 1 FROM apps WHERE %s;", predicate),
		Patched: fmt.Sprintf("SELECT 1 FROM apps WHERE %s AND bundle_short_version != %s;", predicate, sqlQuote(version)),
	}
}
