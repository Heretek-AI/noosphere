// Package linux ingests Linux package metadata into Fleet-maintained app
// manifests.
package linux

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/Heretek-AI/noosphere/pkg/appcatalog"
)

const commandTimeout = 30 * time.Second

// runCommand is a package-level seam so tests can exercise package parsing
// without requiring dpkg-deb or rpm to be installed. It defaults to
// exec.CommandContext (with the timeout context created by runWithTimeout).
var runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.Output()
}

type packageInfo struct {
	format       string // "deb", "rpm", or "flatpak"
	id           string
	name         string
	version      string
	arch         string
	homepage     string
	description  string
	installerURL string
	sha256       string
}

// IngestApps returns the app manifests generated from the Linux package inputs
// in inputDir. It scans for .deb, .rpm, .flatpak, .flatpakref, and JSON
// metadata files. When slug is non-empty, only the app whose generated slug or
// slug token matches slug is returned.
func IngestApps(ctx context.Context, logger *slog.Logger, inputDir string, slug string) ([]*appcatalog.FMAManifestApp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = slog.Default()
	}

	requestedSlug := strings.TrimSpace(slug)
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
		switch strings.ToLower(filepath.Ext(p)) {
		case ".deb", ".rpm", ".flatpak", ".flatpakref", ".json":
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("linux: scanning %s: %w", inputDir, err)
	}
	sort.Strings(files)

	apps := make([]*appcatalog.FMAManifestApp, 0)
	for _, filePath := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var fileApps []*appcatalog.FMAManifestApp
		switch strings.ToLower(filepath.Ext(filePath)) {
		case ".deb":
			fileApps, err = ingestDeb(ctx, logger, filePath, requestedSlug)
		case ".rpm":
			fileApps, err = ingestRPM(ctx, logger, filePath, requestedSlug)
		case ".flatpakref":
			fileApps, err = ingestFlatpakRef(ctx, logger, filePath, requestedSlug)
		case ".flatpak", ".json":
			fileApps, err = ingestJSONMetadata(ctx, logger, filePath, requestedSlug)
		}
		if err != nil {
			return nil, err
		}
		apps = append(apps, fileApps...)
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

func runWithTimeout(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmdCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	return runCommand(cmdCtx, name, args...)
}

func isCommandNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	var execErr *exec.Error
	if errors.As(err, &execErr) {
		return errors.Is(execErr.Err, exec.ErrNotFound)
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "executable file not found") ||
		strings.Contains(lower, "not found in $path") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "not found")
}

func ingestDeb(ctx context.Context, logger *slog.Logger, filePath, requestedSlug string) ([]*appcatalog.FMAManifestApp, error) {
	out, err := runWithTimeout(ctx, "dpkg-deb", "--field", filePath)
	if err != nil {
		if isCommandNotFound(err) {
			return nil, fmt.Errorf("linux: dpkg-deb is not available: %w", err)
		}
		if slugTargetsFile(requestedSlug, filePath) {
			return nil, fmt.Errorf("linux: dpkg-deb failed for %s: %w", filePath, err)
		}
		logger.WarnContext(ctx, "skipping unreadable .deb package", "path", filePath, "err", err)
		return nil, nil
	}
	fields := parseDebFields(out)
	installerURL := firstNonEmpty(fields["installer-url"], fields["installerurl"], fields["installer_url"])
	homepage := strings.TrimSpace(fields["homepage"])
	if installerURL == "" && isValidHTTPURL(homepage) {
		installerURL = homepage
	}
	info := packageInfo{
		format:       "deb",
		id:           strings.TrimSpace(fields["package"]),
		name:         strings.TrimSpace(fields["package"]),
		version:      strings.TrimSpace(fields["version"]),
		arch:         strings.TrimSpace(fields["architecture"]),
		homepage:     homepage,
		description:  strings.TrimSpace(fields["description"]),
		installerURL: installerURL,
	}
	return finalizeSingle(ctx, logger, filePath, requestedSlug, info)
}

func ingestRPM(ctx context.Context, logger *slog.Logger, filePath, requestedSlug string) ([]*appcatalog.FMAManifestApp, error) {
	const queryFormat = "%{NAME}\\n%{VERSION}-%{RELEASE}\\n%{ARCH}\\n%{SUMMARY}\\n"
	out, err := runWithTimeout(ctx, "rpm", "-qp", "--qf", queryFormat, filePath)
	if err != nil {
		if isCommandNotFound(err) {
			return nil, fmt.Errorf("linux: rpm is not available: %w", err)
		}
		if slugTargetsFile(requestedSlug, filePath) {
			return nil, fmt.Errorf("linux: rpm failed for %s: %w", filePath, err)
		}
		logger.WarnContext(ctx, "skipping unreadable .rpm package", "path", filePath, "err", err)
		return nil, nil
	}
	lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < 3 || strings.TrimSpace(lines[0]) == "" || strings.TrimSpace(lines[1]) == "" {
		err := fmt.Errorf("unexpected rpm query output: %q", strings.TrimSpace(string(out)))
		if slugTargetsFile(requestedSlug, filePath) {
			return nil, fmt.Errorf("linux: %s: %w", filePath, err)
		}
		logger.WarnContext(ctx, "skipping .rpm with unexpected query output", "path", filePath, "err", err)
		return nil, nil
	}
	name := strings.TrimSpace(lines[0])
	version := strings.TrimSpace(lines[1])
	arch := strings.TrimSpace(lines[2])
	summary := ""
	if len(lines) >= 4 {
		summary = strings.TrimSpace(lines[3])
	}
	info := packageInfo{
		format:      "rpm",
		id:          name,
		name:        name,
		version:     version,
		arch:        arch,
		description: summary,
	}
	if len(lines) >= 5 {
		if homepage := strings.TrimSpace(lines[4]); isValidHTTPURL(homepage) {
			info.homepage = homepage
			info.installerURL = homepage
		}
	}
	return finalizeSingle(ctx, logger, filePath, requestedSlug, info)
}

func ingestFlatpakRef(ctx context.Context, logger *slog.Logger, filePath, requestedSlug string) ([]*appcatalog.FMAManifestApp, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		if slugTargetsFile(requestedSlug, filePath) {
			return nil, fmt.Errorf("linux: reading %s: %w", filePath, err)
		}
		logger.WarnContext(ctx, "skipping unreadable .flatpakref", "path", filePath, "err", err)
		return nil, nil
	}
	fields, err := parseFlatpakRef(data)
	if err != nil {
		if slugTargetsFile(requestedSlug, filePath) {
			return nil, fmt.Errorf("linux: parsing %s: %w", filePath, err)
		}
		logger.WarnContext(ctx, "skipping malformed .flatpakref", "path", filePath, "err", err)
		return nil, nil
	}
	if isTruthy(fields["isruntime"]) {
		logger.InfoContext(ctx, "skipping Flatpak runtime", "path", filePath, "name", fields["name"])
		return nil, nil
	}
	id := strings.TrimSpace(fields["name"])
	name := firstNonEmpty(fields["title"], id)
	installerURL := strings.TrimSpace(fields["url"])
	if id == "" || !isValidHTTPURL(installerURL) {
		if explicitMatch(requestedSlug, id, "", filePath) {
			return nil, fmt.Errorf("linux: %s: flatpak ref is missing a valid Name or Url", filePath)
		}
		logger.WarnContext(ctx, "skipping Flatpak ref with missing Name or Url", "path", filePath)
		return nil, nil
	}
	if requestedSlug != "" && !slugMatchesApp(requestedSlug, slugToken(id)+"/"+platformSuffix(""), slugToken(id)) {
		return nil, nil
	}
	// Flatpak refs have no package version; the branch is the closest stable
	// identifier available in the reference file.
	version := firstNonEmpty(fields["version"], fields["branch"], "latest")
	info := packageInfo{
		format:       "flatpak",
		id:           id,
		name:         name,
		version:      version,
		installerURL: installerURL,
		homepage:     strings.TrimSpace(fields["runtimerepo"]),
		description:  strings.TrimSpace(fields["title"]),
	}
	app := buildApp(info)
	return []*appcatalog.FMAManifestApp{app}, nil
}

func ingestJSONMetadata(ctx context.Context, logger *slog.Logger, filePath, requestedSlug string) ([]*appcatalog.FMAManifestApp, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		if slugTargetsFile(requestedSlug, filePath) {
			return nil, fmt.Errorf("linux: reading %s: %w", filePath, err)
		}
		logger.WarnContext(ctx, "skipping unreadable metadata file", "path", filePath, "err", err)
		return nil, nil
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		if slugTargetsFile(requestedSlug, filePath) {
			return nil, fmt.Errorf("linux: parsing %s: %w", filePath, err)
		}
		logger.WarnContext(ctx, "skipping non-JSON Flatpak or metadata file", "path", filePath, "err", err)
		return nil, nil
	}

	var docs []map[string]any
	for _, doc := range flattenJSON(root) {
		m := asMap(doc)
		if m == nil {
			if slugTargetsFile(requestedSlug, filePath) {
				return nil, fmt.Errorf("linux: %s: metadata entry is not an object", filePath)
			}
			logger.WarnContext(ctx, "skipping non-object metadata entry", "path", filePath)
			continue
		}
		docs = append(docs, m)
	}
	if len(docs) == 0 {
		return nil, nil
	}

	ext := strings.ToLower(filepath.Ext(filePath))
	apps := make([]*appcatalog.FMAManifestApp, 0)
	for _, doc := range docs {
		m := normalizeMap(doc)
		info := parseJSONMetadata(m, ext)
		if isTruthyValue(getVal(m, "runtime", "is_runtime", "isruntime")) || isRuntimeType(stringField(m, "type", "kind", "component_type")) {
			logger.InfoContext(ctx, "skipping Flatpak runtime metadata", "path", filePath, "id", info.id)
			continue
		}
		token := slugToken(info.id)
		appSlug := token + "/" + platformSuffix(info.arch)
		if requestedSlug != "" && info.id != "" && !slugMatchesApp(requestedSlug, appSlug, token) {
			continue
		}
		matched := explicitMatch(requestedSlug, info.id, info.arch, filePath)
		if info.id == "" || info.version == "" {
			if matched {
				return nil, fmt.Errorf("linux: %s: metadata is missing required id or version", filePath)
			}
			logger.WarnContext(ctx, "skipping metadata missing id or version", "path", filePath, "id", info.id)
			continue
		}
		if !isValidHTTPURL(info.installerURL) {
			if matched {
				return nil, fmt.Errorf("linux: %s: metadata for %q is missing a direct download url", filePath, info.id)
			}
			logger.WarnContext(ctx, "skipping metadata without a direct download url", "path", filePath, "id", info.id)
			continue
		}
		if requestedSlug != "" && !slugMatchesApp(requestedSlug, appSlug, token) {
			continue
		}
		apps = append(apps, buildApp(info))
	}
	return apps, nil
}

func finalizeSingle(ctx context.Context, logger *slog.Logger, filePath, requestedSlug string, info packageInfo) ([]*appcatalog.FMAManifestApp, error) {
	matched := explicitMatch(requestedSlug, info.id, info.arch, filePath)
	if info.id == "" || info.version == "" {
		if matched {
			return nil, fmt.Errorf("linux: %s: package is missing required name or version", filePath)
		}
		logger.WarnContext(ctx, "skipping Linux package missing name or version", "path", filePath)
		return nil, nil
	}
	appSlug := slugToken(info.id) + "/" + platformSuffix(info.arch)
	if requestedSlug != "" && !slugMatchesApp(requestedSlug, appSlug, slugToken(info.id)) {
		return nil, nil
	}
	return []*appcatalog.FMAManifestApp{buildApp(info)}, nil
}

func buildApp(info packageInfo) *appcatalog.FMAManifestApp {
	name := info.name
	if strings.TrimSpace(name) == "" {
		name = info.id
	}
	token := slugToken(info.id)
	slug := token + "/" + platformSuffix(info.arch)
	return &appcatalog.FMAManifestApp{
		Version:            info.version,
		InstallerURL:       info.installerURL,
		SHA256:             info.sha256,
		InstallScriptRef:   "install",
		UninstallScriptRef: "uninstall",
		InstallScript:      buildInstallScript(info),
		UninstallScript:    buildUninstallScript(info),
		Queries:            buildQueries(info),
		Slug:               slug,
		Name:               name,
		UniqueIdentifier:   info.id,
		Frozen:             false,
	}
}

func parseDebFields(data []byte) map[string]string {
	fields := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	currentKey := ""
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if currentKey == "" {
				continue
			}
			continuation := strings.TrimSpace(line)
			if continuation == "." {
				continuation = ""
			}
			if fields[currentKey] == "" {
				fields[currentKey] = continuation
			} else {
				fields[currentKey] += "\n" + continuation
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		currentKey = strings.ToLower(strings.TrimSpace(key))
		fields[currentKey] = strings.TrimSpace(value)
	}
	return fields
}

func parseFlatpakRef(data []byte) (map[string]string, error) {
	fields := make(map[string]string)
	inSection := false
	foundSection := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.TrimSpace(line[1 : len(line)-1])
			inSection = strings.EqualFold(section, "Flatpak Ref")
			if inSection {
				foundSection = true
			}
			continue
		}
		if !inSection {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		fields[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !foundSection {
		return nil, fmt.Errorf("missing [Flatpak Ref] section")
	}
	return fields, nil
}

func parseJSONMetadata(m map[string]any, ext string) packageInfo {
	formats := strings.ToLower(firstNonEmpty(stringField(m, "format"), stringField(m, "type"), stringField(m, "kind")))
	format := "flatpak"
	switch formats {
	case "deb", "debian":
		format = "deb"
	case "rpm":
		format = "rpm"
	case "flatpak":
		format = "flatpak"
	default:
		if ext == ".flatpak" {
			format = "flatpak"
		}
	}
	id := firstNonEmpty(stringField(m, "id", "app_id", "appid", "package", "package_name", "packageName"))
	return packageInfo{
		format:       format,
		id:           id,
		name:         firstNonEmpty(stringField(m, "name", "title", "display_name", "displayName"), id),
		version:      firstNonEmpty(stringField(m, "version"), stringField(m, "branch")),
		arch:         stringField(m, "architecture", "arch"),
		homepage:     stringField(m, "homepage"),
		description:  firstNonEmpty(stringField(m, "description"), stringField(m, "summary")),
		installerURL: firstNonEmpty(stringField(m, "url"), stringField(m, "download_url"), stringField(m, "downloadUrl"), stringField(m, "installer_url"), stringField(m, "installerUrl"), stringField(m, "download")),
		sha256:       firstNonEmpty(stringField(m, "sha256"), stringField(m, "checksum")),
	}
}

func platformSuffix(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "arm64", "aarch64", "arm64e":
		return "linux-arm64"
	default:
		return "linux"
	}
}

func slugToken(value string) string {
	value = strings.TrimSpace(value)
	var b strings.Builder
	pendingDash := false
	for _, r := range value {
		if r == '/' || r == '\\' || unicode.IsSpace(r) {
			if b.Len() > 0 {
				pendingDash = true
			}
			continue
		}
		if pendingDash {
			b.WriteByte('-')
			pendingDash = false
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func slugMatchesApp(requested, appSlug, token string) bool {
	requested = strings.ToLower(strings.TrimSpace(requested))
	if requested == "" {
		return true
	}
	appSlug = strings.ToLower(strings.TrimSpace(appSlug))
	token = strings.ToLower(strings.TrimSpace(token))
	if appSlug != "" && requested == appSlug {
		return true
	}
	return token != "" && requested == token
}

func slugMatchesToken(requested, token string) bool {
	requested = strings.ToLower(strings.TrimSpace(requested))
	token = strings.ToLower(strings.TrimSpace(token))
	if requested == "" {
		return true
	}
	if token == "" {
		return false
	}
	return requested == token || strings.HasPrefix(requested, token+"/")
}

func explicitMatch(requested, id, arch, filePath string) bool {
	if strings.TrimSpace(requested) == "" {
		return false
	}
	if id != "" {
		token := slugToken(id)
		if slugMatchesApp(requested, token+"/"+platformSuffix(arch), token) {
			return true
		}
	}
	return slugTargetsFile(requested, filePath)
}

func slugTargetsFile(requested, filePath string) bool {
	requested = strings.ToLower(strings.TrimSpace(requested))
	if requested == "" {
		return false
	}
	base := filepath.Base(filePath)
	for _, ext := range []string{".json", ".flatpak", ".flatpakref", ".deb", ".rpm"} {
		if strings.HasSuffix(strings.ToLower(base), ext) {
			base = base[:len(base)-len(ext)]
			break
		}
	}
	token := slugToken(base)
	if token == "" {
		return false
	}
	requestedToken := requested
	if idx := strings.LastIndex(requestedToken, "/"); idx > 0 {
		suffix := requestedToken[idx+1:]
		if suffix == "linux" || suffix == "linux-arm64" {
			requestedToken = requestedToken[:idx]
		}
	}
	return requested == token || requestedToken == token || slugMatchesToken(requested, token)
}

func isTruthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "y", "on":
		return true
	default:
		return false
	}
}

func isTruthyValue(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return isTruthy(v)
	case json.Number:
		return isTruthy(v.String())
	case int:
		return v != 0
	case float64:
		return v != 0
	default:
		return false
	}
}

func isRuntimeType(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "runtime", "flatpak-runtime", "flatpak runtime":
		return true
	default:
		return false
	}
}

func isValidHTTPURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func sqlQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func buildInstallScript(info packageInfo) string {
	switch info.format {
	case "flatpak":
		return "#!/bin/sh\n" +
			"# Deterministic install script generated from Flatpak metadata.\n" +
			"# Fleet provides the downloaded bundle or ref in $INSTALLER_PATH.\n" +
			"set -eu\n" +
			"if ! command -v flatpak >/dev/null 2>&1; then\n" +
			"  echo \"flatpak is not available\" >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"flatpak install --from \"$INSTALLER_PATH\"\n"
	case "rpm":
		return "#!/bin/sh\n" +
			"# Deterministic install script generated for an RPM package.\n" +
			"# Fleet provides the downloaded package in $INSTALLER_PATH.\n" +
			"set -eu\n" +
			"if [ ! -f \"$INSTALLER_PATH\" ]; then\n" +
			"  echo \"Installer not found: $INSTALLER_PATH\" >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"if command -v dnf >/dev/null 2>&1; then\n" +
			"  dnf install -y \"$INSTALLER_PATH\"\n" +
			"elif command -v yum >/dev/null 2>&1; then\n" +
			"  yum install -y \"$INSTALLER_PATH\"\n" +
			"elif command -v rpm >/dev/null 2>&1; then\n" +
			"  rpm -Uvh \"$INSTALLER_PATH\"\n" +
			"else\n" +
			"  echo \"dnf, yum, and rpm are not available\" >&2\n" +
			"  exit 1\n" +
			"fi\n"
	default:
		return "#!/bin/sh\n" +
			"# Deterministic install script generated for a Debian package.\n" +
			"# Fleet provides the downloaded package in $INSTALLER_PATH.\n" +
			"set -eu\n" +
			"if [ ! -f \"$INSTALLER_PATH\" ]; then\n" +
			"  echo \"Installer not found: $INSTALLER_PATH\" >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"if command -v apt-get >/dev/null 2>&1; then\n" +
			"  apt-get install -y \"$INSTALLER_PATH\" || dpkg -i \"$INSTALLER_PATH\"\n" +
			"elif command -v dpkg >/dev/null 2>&1; then\n" +
			"  dpkg -i \"$INSTALLER_PATH\"\n" +
			"else\n" +
			"  echo \"apt-get and dpkg are not available\" >&2\n" +
			"  exit 1\n" +
			"fi\n"
	}
}

func buildUninstallScript(info packageInfo) string {
	packageName := shellQuote(info.id)
	switch info.format {
	case "flatpak":
		return "#!/bin/sh\n" +
			"# Deterministic uninstall script generated from Flatpak metadata.\n" +
			"set -eu\n" +
			"PACKAGE_NAME=" + packageName + "\n" +
			"if ! command -v flatpak >/dev/null 2>&1; then\n" +
			"  echo \"flatpak is not available\" >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"flatpak uninstall -y \"$PACKAGE_NAME\"\n"
	case "rpm":
		return "#!/bin/sh\n" +
			"# Deterministic uninstall script generated for an RPM package.\n" +
			"set -eu\n" +
			"PACKAGE_NAME=" + packageName + "\n" +
			"if command -v dnf >/dev/null 2>&1; then\n" +
			"  dnf remove -y \"$PACKAGE_NAME\"\n" +
			"elif command -v yum >/dev/null 2>&1; then\n" +
			"  yum remove -y \"$PACKAGE_NAME\"\n" +
			"elif command -v rpm >/dev/null 2>&1; then\n" +
			"  rpm -e \"$PACKAGE_NAME\"\n" +
			"else\n" +
			"  echo \"dnf, yum, and rpm are not available\" >&2\n" +
			"  exit 1\n" +
			"fi\n"
	default:
		return "#!/bin/sh\n" +
			"# Deterministic uninstall script generated for a Debian package.\n" +
			"set -eu\n" +
			"PACKAGE_NAME=" + packageName + "\n" +
			"if command -v apt-get >/dev/null 2>&1; then\n" +
			"  apt-get remove -y \"$PACKAGE_NAME\"\n" +
			"elif command -v dpkg >/dev/null 2>&1; then\n" +
			"  dpkg -r \"$PACKAGE_NAME\"\n" +
			"else\n" +
			"  echo \"apt-get and dpkg are not available\" >&2\n" +
			"  exit 1\n" +
			"fi\n"
	}
}

func buildQueries(info packageInfo) appcatalog.FMAQueries {
	name := info.id
	version := info.version
	switch info.format {
	case "rpm":
		return appcatalog.FMAQueries{
			Exists:  fmt.Sprintf("SELECT 1 FROM rpm_packages WHERE name = %s;", sqlQuote(name)),
			Patched: fmt.Sprintf("SELECT 1 FROM rpm_packages WHERE name = %s AND version != %s;", sqlQuote(name), sqlQuote(version)),
		}
	case "flatpak":
		return appcatalog.FMAQueries{
			Exists:  fmt.Sprintf("SELECT 1 FROM programs WHERE name = %s;", sqlQuote(name)),
			Patched: fmt.Sprintf("SELECT 1 FROM programs WHERE name = %s AND version != %s;", sqlQuote(name), sqlQuote(version)),
		}
	default:
		return appcatalog.FMAQueries{
			Exists:  fmt.Sprintf("SELECT 1 FROM deb_packages WHERE name = %s AND status = 'install ok installed';", sqlQuote(name)),
			Patched: fmt.Sprintf("SELECT 1 FROM deb_packages WHERE name = %s AND version != %s;", sqlQuote(name), sqlQuote(version)),
		}
	}
}

// --- small generic JSON/YAML-like value helpers (shared only within this package) ---

func normalizeMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for key, value := range m {
		out[normalizeKey(key)] = value
	}
	return out
}

func normalizeKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	var b strings.Builder
	for _, r := range key {
		switch r {
		case '_', '-', ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func getVal(m map[string]any, keys ...string) any {
	if m == nil {
		return nil
	}
	normalized := normalizeMap(m)
	for _, key := range keys {
		if value, ok := normalized[normalizeKey(key)]; ok && value != nil {
			return value
		}
	}
	return nil
}

func stringField(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := getVal(m, key); value != nil {
			if s := asString(value); s != "" {
				return s
			}
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func asString(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return strings.TrimSpace(v.String())
	case float64:
		return strings.TrimSpace(fmt.Sprint(v))
	case int:
		return strings.TrimSpace(fmt.Sprint(v))
	default:
		return ""
	}
}

func asMap(value any) map[string]any {
	switch m := value.(type) {
	case map[string]any:
		return m
	case map[any]any:
		out := make(map[string]any, len(m))
		for key, val := range m {
			if keyString, ok := key.(string); ok {
				out[keyString] = val
			}
		}
		return out
	default:
		return nil
	}
}

func flattenJSON(value any) []any {
	if list, ok := value.([]any); ok {
		var out []any
		for _, item := range list {
			out = append(out, flattenJSON(item)...)
		}
		return out
	}
	return []any{value}
}
