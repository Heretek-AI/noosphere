// Package winget ingests WinGet manifest metadata into Fleet-maintained app
// manifests.
package winget

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Heretek-AI/noosphere/pkg/appcatalog"
	"gopkg.in/yaml.v3"
)

const platformWindows = "windows"

type afeEntry struct {
	upgradeCode string
	productCode string
	displayName string
}

type installerCandidate struct {
	architecture  string
	url           string
	sha256        string
	installerType string
	scope         string
	afe           []afeEntry
}

type manifestRecord struct {
	path          string
	dir           string
	disabled      bool
	id            string
	version       string
	packageName   string
	locale        string
	defaultLocale string
	installerType string
	scope         string
	sha256        string
	installers    []installerCandidate
	afe           []afeEntry
}

type idBucketKey struct {
	dir string
	id  string
}

type manifestGroup struct {
	identifier string
	version    string
	records    []manifestRecord
}

// IngestApps returns the app manifests generated from the WinGet inputs in
// inputDir. It understands both single-file manifests/JSON arrays and WinGet's
// multi-file manifests (version, installer, and locale files sharing a folder).
// When slug is non-empty, only the package whose generated slug
// (<packageidentifier>/windows) or identifier token matches slug is returned.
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
		switch strings.ToLower(filepath.Ext(p)) {
		case ".json", ".yaml", ".yml":
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("winget: scanning %s: %w", inputDir, err)
	}
	sort.Strings(files)

	requestedSlug := strings.TrimSpace(slug)
	var records []manifestRecord
	for _, filePath := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		data, err := os.ReadFile(filePath)
		if err != nil {
			if slugTargetsFile(requestedSlug, filePath) {
				return nil, fmt.Errorf("winget: reading %s: %w", filePath, err)
			}
			logger.WarnContext(ctx, "skipping unreadable WinGet manifest file", "path", filePath, "err", err)
			continue
		}

		docs, err := decodeManifestFile(filePath, data)
		if err != nil {
			if slugTargetsFile(requestedSlug, filePath) {
				return nil, fmt.Errorf("winget: parsing %s: %w", filePath, err)
			}
			logger.WarnContext(ctx, "skipping malformed WinGet manifest file", "path", filePath, "err", err)
			continue
		}

		for _, doc := range docs {
			if asMap(doc) == nil {
				if slugTargetsFile(requestedSlug, filePath) {
					return nil, fmt.Errorf("winget: %s: manifest document is not an object", filePath)
				}
				logger.WarnContext(ctx, "skipping non-object WinGet manifest document", "path", filePath)
				continue
			}
			rec := parseRecord(doc, filePath)
			if rec.id == "" {
				if slugTargetsFile(requestedSlug, filePath) {
					return nil, fmt.Errorf("winget: %s: manifest is missing PackageIdentifier", filePath)
				}
				// Non-manifest YAML/JSON files can legitimately exist next to
				// manifests; ignore them unless they look like a manifest part.
				if rec.version != "" || rec.packageName != "" || len(rec.installers) > 0 {
					logger.WarnContext(ctx, "skipping WinGet manifest missing PackageIdentifier", "path", filePath)
				}
				continue
			}
			records = append(records, rec)
		}
	}

	groups := buildGroups(records)
	apps := make([]*appcatalog.FMAManifestApp, 0)
	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		token := slugToken(group.identifier)
		if requestedSlug != "" && !slugMatches(requestedSlug, token) {
			continue
		}

		disabled := false
		for _, rec := range group.records {
			if rec.disabled {
				disabled = true
				break
			}
		}
		if disabled {
			logger.InfoContext(ctx, "skipping disabled WinGet package", "identifier", group.identifier)
			continue
		}

		version := group.version
		if version == "" {
			if requestedSlug != "" {
				return nil, fmt.Errorf("winget: %s: package %q is missing PackageVersion", group.records[0].path, group.identifier)
			}
			logger.WarnContext(ctx, "skipping WinGet package missing PackageVersion", "identifier", group.identifier)
			continue
		}

		candidates := collectCandidates(group)
		selected, ok := selectCandidate(candidates)
		if !ok {
			if requestedSlug != "" {
				return nil, fmt.Errorf("winget: %s: package %q is missing a valid InstallerUrl", group.records[0].path, group.identifier)
			}
			logger.WarnContext(ctx, "skipping WinGet package missing InstallerUrl", "identifier", group.identifier)
			continue
		}

		name := selectPackageName(group.records)
		upgradeCode, afeDisplayName := selectAppsAndFeatures(group.records, selected)
		if name == "" {
			name = afeDisplayName
		}
		if name == "" {
			name = group.identifier
		}

		uniqueIdentifier := upgradeCode
		if uniqueIdentifier == "" {
			uniqueIdentifier = group.identifier
		}

		installerType := selected.installerType
		if installerType == "" {
			for _, rec := range group.records {
				if rec.installerType != "" {
					installerType = rec.installerType
					break
				}
			}
		}
		kind := effectiveInstallerKind(installerType, selected.url)
		installerTypeLabel := strings.ToLower(strings.TrimSpace(installerType))

		app := &appcatalog.FMAManifestApp{
			Version:            version,
			InstallerURL:       selected.url,
			SHA256:             selected.sha256,
			InstallScriptRef:   "install",
			UninstallScriptRef: "uninstall",
			InstallScript:      buildInstallScript(group.identifier, installerTypeLabel, kind),
			UninstallScript:    buildUninstallScript(group.identifier, name, upgradeCode),
			Queries:            queries(name, upgradeCode, version),
			UpgradeCode:        upgradeCode,
			Slug:               token + "/" + platformWindows,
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

func decodeManifestFile(filePath string, data []byte) ([]any, error) {
	var docs []any
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".json":
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		for {
			var doc any
			err := dec.Decode(&doc)
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if doc == nil {
				continue
			}
			docs = append(docs, doc)
		}
	case ".yaml", ".yml":
		dec := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var doc any
			err := dec.Decode(&doc)
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if doc == nil {
				continue
			}
			docs = append(docs, doc)
		}
	default:
		return nil, fmt.Errorf("unsupported manifest extension %q", filepath.Ext(filePath))
	}
	return flattenDocuments(docs), nil
}

func flattenDocuments(docs []any) []any {
	out := make([]any, 0, len(docs))
	for _, doc := range docs {
		if list, ok := doc.([]any); ok {
			out = append(out, flattenDocuments(list)...)
			continue
		}
		out = append(out, doc)
	}
	return out
}

func parseRecord(doc any, filePath string) manifestRecord {
	m := asMap(doc)
	rec := manifestRecord{
		path:          filePath,
		dir:           filepath.Dir(filePath),
		disabled:      asBool(getVal(m, "Disabled")),
		id:            firstNonEmpty(stringField(m, "PackageIdentifier", "id", "packageId")),
		version:       stringField(m, "PackageVersion", "version"),
		packageName:   stringField(m, "PackageName", "name", "title", "DisplayName"),
		locale:        stringField(m, "PackageLocale", "locale"),
		defaultLocale: stringField(m, "DefaultLocale"),
		installerType: stringField(m, "InstallerType", "installerType"),
		scope:         stringField(m, "Scope"),
		sha256:        stringField(m, "InstallerSha256", "sha256"),
	}
	if rec.dir == "" {
		rec.dir = "."
	}

	rec.afe = parseAFE(getVal(m, "AppsAndFeaturesEntries"))

	topInstallerSHA := stringField(m, "InstallerSha256", "sha256")
	topInstallerType := rec.installerType
	topScope := rec.scope
	topArch := stringField(m, "Architecture")

	// WinGet single-file/installer-manifest shape: InstallerUrl at top level.
	if topURL := stringField(m, "InstallerUrl"); topURL != "" {
		rec.installers = append(rec.installers, installerCandidate{
			architecture:  topArch,
			url:           topURL,
			sha256:        topInstallerSHA,
			installerType: topInstallerType,
			scope:         topScope,
			afe:           rec.afe,
		})
	}
	for _, topURL := range stringSliceField(m, "InstallerUrls") {
		rec.installers = append(rec.installers, installerCandidate{
			architecture:  topArch,
			url:           topURL,
			sha256:        topInstallerSHA,
			installerType: topInstallerType,
			scope:         topScope,
			afe:           rec.afe,
		})
	}

	// WinGet multi-installer shape: Installers array.
	for _, rawInstaller := range asMapSlice(getVal(m, "Installers")) {
		im := normalizeMap(rawInstaller)
		cand := installerCandidate{
			architecture:  stringField(im, "Architecture"),
			url:           stringField(im, "InstallerUrl", "url", "url64bit"),
			sha256:        stringField(im, "InstallerSha256", "sha256", "checksum"),
			installerType: stringField(im, "InstallerType", "installerType"),
			scope:         stringField(im, "Scope"),
			afe:           parseAFE(getVal(im, "AppsAndFeaturesEntries")),
		}
		if cand.url == "" && cand.sha256 == "" && cand.architecture == "" && len(cand.afe) == 0 {
			continue
		}
		rec.installers = append(rec.installers, cand)
	}

	// Chocolatey-style simpler metadata: url64bit/url and checksum64/checksum.
	if url64 := stringField(m, "url64bit", "url64"); url64 != "" {
		rec.installers = append(rec.installers, installerCandidate{
			architecture:  "x64",
			url:           url64,
			sha256:        stringField(m, "checksum64", "InstallerSha256", "checksum", "sha256"),
			installerType: topInstallerType,
			scope:         topScope,
			afe:           rec.afe,
		})
	}
	if url32 := stringField(m, "url32bit", "url32"); url32 != "" {
		rec.installers = append(rec.installers, installerCandidate{
			architecture:  "x86",
			url:           url32,
			sha256:        stringField(m, "checksum32", "checksum", "InstallerSha256", "sha256"),
			installerType: topInstallerType,
			scope:         topScope,
			afe:           rec.afe,
		})
	} else if chocoURL := stringField(m, "url"); chocoURL != "" {
		rec.installers = append(rec.installers, installerCandidate{
			architecture:  "",
			url:           chocoURL,
			sha256:        stringField(m, "checksum", "InstallerSha256", "sha256"),
			installerType: topInstallerType,
			scope:         topScope,
			afe:           rec.afe,
		})
	}

	// Installer entries may omit fields repeated at the manifest top level.
	for i := range rec.installers {
		cand := &rec.installers[i]
		if cand.sha256 == "" {
			cand.sha256 = topInstallerSHA
		}
		if cand.installerType == "" {
			cand.installerType = topInstallerType
		}
		if cand.scope == "" {
			cand.scope = topScope
		}
	}

	return rec
}

func buildGroups(records []manifestRecord) []manifestGroup {
	buckets := make(map[idBucketKey][]manifestRecord)
	for _, rec := range records {
		key := idBucketKey{dir: rec.dir, id: strings.ToLower(rec.id)}
		buckets[key] = append(buckets[key], rec)
	}

	keys := make([]idBucketKey, 0, len(buckets))
	for key := range buckets {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].dir != keys[j].dir {
			return keys[i].dir < keys[j].dir
		}
		return keys[i].id < keys[j].id
	})

	var groups []manifestGroup
	for _, key := range keys {
		recs := buckets[key]
		versions := make(map[string]struct{})
		for _, rec := range recs {
			if rec.version != "" {
				versions[rec.version] = struct{}{}
			}
		}

		identifier := ""
		for _, rec := range recs {
			if rec.id != "" {
				identifier = rec.id
				break
			}
		}

		if len(versions) <= 1 {
			version := ""
			for v := range versions {
				version = v
			}
			groups = append(groups, manifestGroup{identifier: identifier, version: version, records: recs})
			continue
		}

		// Multiple versions in one folder (for example a JSON array of
		// releases): split them so each version gets its own manifest while
		// preserving deterministic encounter order.
		byVersion := make(map[string][]manifestRecord)
		var order []string
		for _, rec := range recs {
			if _, seen := byVersion[rec.version]; !seen {
				order = append(order, rec.version)
			}
			byVersion[rec.version] = append(byVersion[rec.version], rec)
		}
		for _, version := range order {
			groups = append(groups, manifestGroup{identifier: identifier, version: version, records: byVersion[version]})
		}
	}
	return groups
}

func collectCandidates(group manifestGroup) []installerCandidate {
	var candidates []installerCandidate
	for _, rec := range group.records {
		candidates = append(candidates, rec.installers...)
	}
	return candidates
}

func selectCandidate(candidates []installerCandidate) (installerCandidate, bool) {
	type rankedCandidate struct {
		candidate installerCandidate
		archRank  int
		scopeRank int
		shaRank   int
		order     int
	}
	var ranked []rankedCandidate
	for i, cand := range candidates {
		cand.url = strings.TrimSpace(cand.url)
		if !validHTTPURL(cand.url) {
			continue
		}
		ranked = append(ranked, rankedCandidate{
			candidate: cand,
			archRank:  architectureRank(cand.architecture),
			scopeRank: scopeRank(cand.scope),
			shaRank:   boolRank(strings.TrimSpace(cand.sha256) != ""),
			order:     i,
		})
	}
	if len(ranked) == 0 {
		return installerCandidate{}, false
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].archRank != ranked[j].archRank {
			return ranked[i].archRank < ranked[j].archRank
		}
		if ranked[i].scopeRank != ranked[j].scopeRank {
			return ranked[i].scopeRank < ranked[j].scopeRank
		}
		if ranked[i].shaRank != ranked[j].shaRank {
			return ranked[i].shaRank < ranked[j].shaRank
		}
		return ranked[i].order < ranked[j].order
	})
	return ranked[0].candidate, true
}

func architectureRank(architecture string) int {
	switch strings.ToLower(strings.TrimSpace(architecture)) {
	case "x64", "amd64", "x86_64", "x86-64":
		return 0
	case "x86", "i386", "i686":
		return 1
	case "", "neutral", "any":
		return 2
	case "arm64", "aarch64":
		return 3
	case "arm":
		return 4
	default:
		return 5
	}
}

func scopeRank(scope string) int {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "machine":
		return 0
	case "", "neutral", "any":
		return 1
	case "user":
		return 2
	default:
		return 3
	}
}

func boolRank(b bool) int {
	if b {
		return 0
	}
	return 1
}

func selectPackageName(records []manifestRecord) string {
	defaultLocale := ""
	for _, rec := range records {
		if rec.defaultLocale != "" {
			defaultLocale = rec.defaultLocale
			break
		}
	}
	if defaultLocale == "" {
		defaultLocale = "en-US"
	}
	for _, rec := range records {
		if rec.packageName != "" && strings.EqualFold(rec.locale, defaultLocale) {
			return rec.packageName
		}
	}
	for _, rec := range records {
		if rec.packageName != "" {
			return rec.packageName
		}
	}
	return ""
}

func selectAppsAndFeatures(records []manifestRecord, selected installerCandidate) (upgradeCode, displayName string) {
	var entries []afeEntry
	entries = append(entries, selected.afe...)
	for _, rec := range records {
		entries = append(entries, rec.afe...)
	}
	for _, rec := range records {
		for _, cand := range rec.installers {
			entries = append(entries, cand.afe...)
		}
	}
	for _, entry := range entries {
		if upgradeCode == "" && entry.upgradeCode != "" {
			upgradeCode = entry.upgradeCode
		}
		if displayName == "" && entry.displayName != "" {
			displayName = entry.displayName
		}
	}
	return upgradeCode, displayName
}

func parseAFE(value any) []afeEntry {
	var entries []afeEntry
	for _, raw := range asMapSlice(value) {
		m := normalizeMap(raw)
		entry := afeEntry{
			upgradeCode: stringField(m, "UpgradeCode"),
			productCode: stringField(m, "ProductCode"),
			displayName: stringField(m, "DisplayName"),
		}
		if entry.upgradeCode == "" && entry.productCode == "" && entry.displayName == "" {
			continue
		}
		entries = append(entries, entry)
	}
	return entries
}

func effectiveInstallerKind(installerType, installerURL string) string {
	t := strings.ToLower(strings.TrimSpace(installerType))
	switch t {
	case "msi", "wix":
		return "msi"
	case "msix", "appx", "msixbundle":
		return "msix"
	case "exe", "inno", "nullsoft", "nsis", "burn", "installshield":
		return "exe"
	case "zip":
		return "zip"
	}
	rawPath := installerURL
	if u, err := url.Parse(installerURL); err == nil && u.Path != "" {
		rawPath = u.Path
	}
	switch strings.ToLower(path.Ext(rawPath)) {
	case ".msi":
		return "msi"
	case ".msix", ".appx", ".msixbundle":
		return "msix"
	default:
		return "exe"
	}
}

func validHTTPURL(raw string) bool {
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

func slugToken(identifier string) string {
	identifier = strings.TrimSpace(identifier)
	var b strings.Builder
	pendingDash := false
	for _, r := range identifier {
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

func slugMatches(requested, token string) bool {
	requested = strings.ToLower(strings.TrimSpace(requested))
	token = strings.ToLower(strings.TrimSpace(token))
	if requested == "" {
		return true
	}
	if token == "" {
		return false
	}
	return requested == token || requested == token+"/"+platformWindows
}

func candidateFileTokens(filePath string) []string {
	base := filepath.Base(filePath)
	lower := strings.ToLower(base)
	for _, ext := range []string{".json", ".yaml", ".yml"} {
		lower = strings.TrimSuffix(lower, ext)
	}
	tokens := []string{lower}
	for _, marker := range []string{".installer", ".locale", ".version", ".defaultlocale"} {
		if idx := strings.Index(lower, marker); idx > 0 {
			tokens = append(tokens, lower[:idx])
		}
	}
	if strings.HasSuffix(lower, ".installer") || strings.HasSuffix(lower, ".version") || strings.HasSuffix(lower, ".locale") {
		for _, suffix := range []string{".installer", ".version", ".locale"} {
			if strings.HasSuffix(lower, suffix) {
				tokens = append(tokens, strings.TrimSuffix(lower, suffix))
			}
		}
	}
	return tokens
}

func slugTargetsFile(requested, filePath string) bool {
	requested = strings.ToLower(strings.TrimSpace(requested))
	if requested == "" {
		return false
	}
	requestedToken := requested
	if strings.HasSuffix(requestedToken, "/"+platformWindows) {
		requestedToken = strings.TrimSuffix(requestedToken, "/"+platformWindows)
	}
	for _, rawToken := range candidateFileTokens(filePath) {
		token := slugToken(rawToken)
		if requested == token || requested == token+"/"+platformWindows || requestedToken == token {
			return true
		}
	}
	return false
}

func sqlQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func queries(name, upgradeCode, version string) appcatalog.FMAQueries {
	predicate := "name = " + sqlQuote(name)
	if strings.TrimSpace(upgradeCode) != "" {
		predicate = "upgrade_code = " + sqlQuote(upgradeCode)
	}
	return appcatalog.FMAQueries{
		Exists:  fmt.Sprintf("SELECT 1 FROM programs WHERE %s;", predicate),
		Patched: fmt.Sprintf("SELECT 1 FROM programs WHERE %s AND version != %s;", predicate, sqlQuote(version)),
	}
}

func sanitizeScriptValue(value string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20:
			return -1
		default:
			return r
		}
	}, value)
}

func psQuote(value string) string {
	return "'" + strings.ReplaceAll(sanitizeScriptValue(value), "'", "''") + "'"
}

func buildInstallScript(packageID, installerType, kind string) string {
	header := "#!/usr/bin/env pwsh\n" +
		"# Deterministic install script generated from WinGet manifest metadata.\n" +
		"# Fleet provides the downloaded installer in $env:INSTALLER_PATH.\n" +
		"$ErrorActionPreference = 'Stop'\n" +
		"$packageId = " + psQuote(packageID) + "\n" +
		"$installerPath = $env:INSTALLER_PATH\n" +
		"if ([string]::IsNullOrWhiteSpace($installerPath) -or -not (Test-Path -LiteralPath $installerPath)) {\n" +
		"  throw \"Installer not found: $installerPath\"\n" +
		"}\n"

	switch kind {
	case "msi":
		return header +
			"$arguments = @('/i', ('\"{0}\"' -f $installerPath), '/qn', '/norestart')\n" +
			"$process = Start-Process -FilePath 'msiexec.exe' -ArgumentList $arguments -Wait -PassThru\n" +
			"if ($process.ExitCode -notin @(0, 3010, 1641)) {\n" +
			"  throw \"msiexec failed with exit code $($process.ExitCode)\"\n" +
			"}\n"
	case "msix":
		return header +
			"Add-AppxPackage -Path $installerPath -ErrorAction Stop\n"
	case "zip":
		// Zip metadata is uncommon; expand it and fail with a clear message if
		// there is no obvious installer to launch.
		return header +
			"$stage = Join-Path ([IO.Path]::GetTempPath()) ('fma-' + [Guid]::NewGuid().ToString('N'))\n" +
			"New-Item -ItemType Directory -Path $stage -Force | Out-Null\n" +
			"try {\n" +
			"  Expand-Archive -LiteralPath $installerPath -DestinationPath $stage -Force\n" +
			"  $candidate = Get-ChildItem -Path $stage -Recurse -File | Where-Object { $_.Extension -in @('.msi', '.exe') } | Select-Object -First 1\n" +
			"  if ($null -eq $candidate) { throw 'No .msi or .exe installer found in archive' }\n" +
			"  $process = Start-Process -FilePath $candidate.FullName -ArgumentList @('/S', '/qn', '/norestart') -Wait -PassThru\n" +
			"  if ($process.ExitCode -notin @(0, 3010, 1641)) { throw \"Installer failed with exit code $($process.ExitCode)\" }\n" +
			"} finally {\n" +
			"  Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue\n" +
			"}\n"
	default:
		arguments := "@('/S')"
		switch installerType {
		case "inno":
			arguments = "@('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')"
		case "burn":
			arguments = "@('/quiet', '/norestart')"
		}
		return header +
			"$arguments = " + arguments + "\n" +
			"$process = Start-Process -FilePath $installerPath -ArgumentList $arguments -Wait -PassThru\n" +
			"if ($process.ExitCode -notin @(0, 3010, 1641)) {\n" +
			"  throw \"Installer failed with exit code $($process.ExitCode)\"\n" +
			"}\n"
	}
}

func buildUninstallScript(packageID, displayName, upgradeCode string) string {
	return "#!/usr/bin/env pwsh\n" +
		"# Deterministic uninstall script generated from WinGet manifest metadata.\n" +
		"# Look for the registered product in the uninstall registry keys, then fall\n" +
		"# back to the package's MSI upgrade code and finally winget.\n" +
		"$ErrorActionPreference = 'Stop'\n" +
		"$packageId = " + psQuote(packageID) + "\n" +
		"$displayName = " + psQuote(displayName) + "\n" +
		"$upgradeCode = " + psQuote(upgradeCode) + "\n" +
		"$uninstalled = $false\n" +
		"$uninstallRoots = @(\n" +
		"  'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',\n" +
		"  'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',\n" +
		"  'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',\n" +
		"  'HKCU:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'\n" +
		")\n" +
		"foreach ($root in $uninstallRoots) {\n" +
		"  $entries = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue\n" +
		"  foreach ($entry in @($entries)) {\n" +
		"    if ($null -eq $entry) { continue }\n" +
		"    $nameMatches = ($entry.PSObject.Properties.Name -contains 'DisplayName') -and ($entry.DisplayName -eq $displayName)\n" +
		"    $codeMatches = ($upgradeCode -ne '') -and ($entry.PSObject.Properties.Name -contains 'UpgradeCode') -and ($entry.UpgradeCode -eq $upgradeCode)\n" +
		"    if (-not ($nameMatches -or $codeMatches)) { continue }\n" +
		"    $uninstallString = $null\n" +
		"    if (($entry.PSObject.Properties.Name -contains 'QuietUninstallString') -and ($entry.QuietUninstallString)) {\n" +
		"      $uninstallString = $entry.QuietUninstallString\n" +
		"    } elseif (($entry.PSObject.Properties.Name -contains 'UninstallString') -and ($entry.UninstallString)) {\n" +
		"      $uninstallString = $entry.UninstallString\n" +
		"    }\n" +
		"    if (-not $uninstallString) { continue }\n" +
		"    if ($uninstallString -match '^\\s*\"([^\"]+)\"\\s*(.*)$') {\n" +
		"      $exe = $Matches[1]; $arguments = $Matches[2]\n" +
		"    } elseif ($uninstallString -match '(?i)^\\s*(.+?\\.exe)\\s*(.*)$') {\n" +
		"      $exe = $Matches[1]; $arguments = $Matches[2]\n" +
		"    } else {\n" +
		"      $parts = $uninstallString -split '\\s+', 2\n" +
		"      $exe = $parts[0]; $arguments = if ($parts.Count -gt 1) { $parts[1] } else { '' }\n" +
		"    }\n" +
		"    if ($arguments) {\n" +
		"      $process = Start-Process -FilePath $exe -ArgumentList $arguments -Wait -PassThru\n" +
		"    } else {\n" +
		"      $process = Start-Process -FilePath $exe -Wait -PassThru\n" +
		"    }\n" +
		"    if ($process.ExitCode -notin @(0, 3010, 1641)) {\n" +
		"      throw \"Uninstaller failed with exit code $($process.ExitCode)\"\n" +
		"    }\n" +
		"    $uninstalled = $true\n" +
		"  }\n" +
		"}\n" +
		"if (-not $uninstalled -and $upgradeCode -ne '') {\n" +
		"  try {\n" +
		"    $installer = New-Object -ComObject WindowsInstaller.Installer\n" +
		"    foreach ($productCode in @($installer.RelatedProducts($upgradeCode))) {\n" +
		"      $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/x', $productCode, '/qn', '/norestart') -Wait -PassThru\n" +
		"      if ($process.ExitCode -notin @(0, 3010, 1641)) {\n" +
		"        throw \"msiexec failed with exit code $($process.ExitCode)\"\n" +
		"      }\n" +
		"      $uninstalled = $true\n" +
		"    }\n" +
		"  } catch { }\n" +
		"}\n" +
		"if (-not $uninstalled) {\n" +
		"  $winget = Get-Command 'winget.exe' -ErrorAction SilentlyContinue\n" +
		"  if ($null -ne $winget) {\n" +
		"    $process = Start-Process -FilePath $winget.Source -ArgumentList @('uninstall', '--id', $packageId, '--exact', '--silent', '--disable-interactivity') -Wait -PassThru\n" +
		"    if ($process.ExitCode -notin @(0, -1978335189, -1978335135)) {\n" +
		"      throw \"winget uninstall failed with exit code $($process.ExitCode)\"\n" +
		"    }\n" +
		"    $uninstalled = $true\n" +
		"  }\n" +
		"}\n" +
		"if (-not $uninstalled) { throw \"Unable to uninstall package $packageId\" }\n"
}

func normalizeMap(m map[string]any) map[string]any {
	normalized := make(map[string]any, len(m))
	for key, value := range m {
		normalized[normalizeKey(key)] = value
	}
	return normalized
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

func asMapSlice(value any) []map[string]any {
	if value == nil {
		return nil
	}
	if m := asMap(value); m != nil {
		return []map[string]any{m}
	}
	switch list := value.(type) {
	case []any:
		out := make([]map[string]any, 0, len(list))
		for _, item := range list {
			if m := asMap(item); m != nil {
				out = append(out, m)
			}
		}
		return out
	case []map[string]any:
		return list
	default:
		return nil
	}
}

func getVal(m map[string]any, keys ...string) any {
	if m == nil {
		return nil
	}
	normalized := make(map[string]any, len(m))
	for key, value := range m {
		normalized[normalizeKey(key)] = value
	}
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

func stringSliceField(m map[string]any, keys ...string) []string {
	for _, key := range keys {
		if value := getVal(m, key); value != nil {
			if values := asStringSlice(value); len(values) > 0 {
				return values
			}
		}
	}
	return nil
}

func asStringSlice(value any) []string {
	switch v := value.(type) {
	case string:
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return []string{trimmed}
		}
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := asString(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func asString(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return strings.TrimSpace(v.String())
	case int:
		return strconv.Itoa(v)
	case int8:
		return strconv.FormatInt(int64(v), 10)
	case int16:
		return strconv.FormatInt(int64(v), 10)
	case int32:
		return strconv.FormatInt(int64(v), 10)
	case int64:
		return strconv.FormatInt(v, 10)
	case uint:
		return strconv.FormatUint(uint64(v), 10)
	case uint8:
		return strconv.FormatUint(uint64(v), 10)
	case uint16:
		return strconv.FormatUint(uint64(v), 10)
	case uint32:
		return strconv.FormatUint(uint64(v), 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float32:
		return formatFloat(float64(v))
	case float64:
		return formatFloat(v)
	default:
		return ""
	}
}

func formatFloat(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return ""
	}
	if v == math.Trunc(v) {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func asBool(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "1", "yes", "y", "on":
			return true
		default:
			return false
		}
	case int:
		return v != 0
	case int64:
		return v != 0
	case float64:
		return v != 0
	default:
		return false
	}
}
