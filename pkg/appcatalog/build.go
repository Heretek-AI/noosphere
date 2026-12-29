package appcatalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type catalogGroup struct {
	appName          string
	platform         string
	slug             string
	name             string
	uniqueIdentifier string
	versions         []*FMAManifestApp
	refs             map[string]string
}

// WriteCatalog writes a generated Fleet-maintained app catalog into outputDir.
// Apps that share the same slug app name and platform are grouped into one
// <appName>/<platform>.json manifest with a versions list and refs map, and the
// catalog-wide apps.json list is written alongside them. The output shape
// matches the bundled pkg/appcatalog/outputs catalog.
func WriteCatalog(outputDir string, apps []*FMAManifestApp) error {
	if strings.TrimSpace(outputDir) == "" {
		return fmt.Errorf("appcatalog: output directory is empty")
	}

	groups := make(map[string]*catalogGroup)
	for _, app := range apps {
		if app == nil {
			return fmt.Errorf("appcatalog: cannot write nil app")
		}
		appName := app.SlugAppName()
		platform := app.Platform()
		if appName == "" || platform == "" {
			return fmt.Errorf("appcatalog: app %q has invalid slug %q", app.Name, app.Slug)
		}
		if !safePathComponent(appName) || !safePathComponent(platform) {
			return fmt.Errorf("appcatalog: app slug %q has an unsafe path component", app.Slug)
		}
		key := appName + "/" + platform
		group := groups[key]
		if group == nil {
			slug := app.Slug
			if slug == "" {
				slug = key
			}
			group = &catalogGroup{
				appName:  appName,
				platform: platform,
				slug:     slug,
				refs:     make(map[string]string),
			}
			groups[key] = group
		}
		if group.name == "" && app.Name != "" {
			group.name = app.Name
		}
		if group.uniqueIdentifier == "" && app.UniqueIdentifier != "" {
			group.uniqueIdentifier = app.UniqueIdentifier
		}

		version := *app
		// Per-app manifests in pkg/appcatalog/outputs only carry version
		// content; identity fields live in apps.json.
		version.Slug = ""
		version.Name = ""
		version.UniqueIdentifier = ""
		if version.InstallScriptRef == "" && version.InstallScript != "" {
			version.InstallScriptRef = "install"
		}
		if version.UninstallScriptRef == "" && version.UninstallScript != "" {
			version.UninstallScriptRef = "uninstall"
		}
		if version.InstallScript != "" && version.InstallScriptRef != "" {
			group.refs[version.InstallScriptRef] = version.InstallScript
		}
		if version.UninstallScript != "" && version.UninstallScriptRef != "" {
			group.refs[version.UninstallScriptRef] = version.UninstallScript
		}
		group.versions = append(group.versions, &version)
	}

	groupKeys := make([]string, 0, len(groups))
	for key := range groups {
		groupKeys = append(groupKeys, key)
	}
	sort.Strings(groupKeys)

	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return fmt.Errorf("appcatalog: creating output directory %s: %w", outputDir, err)
	}

	listApps := make([]FMAListFileApp, 0, len(groupKeys))
	for _, key := range groupKeys {
		group := groups[key]
		manifest := FMAManifestFile{
			Versions: group.versions,
			Refs:     group.refs,
		}
		data, err := marshalIndented(manifest)
		if err != nil {
			return fmt.Errorf("appcatalog: marshaling manifest for %s: %w", key, err)
		}
		appDir := filepath.Join(outputDir, group.appName)
		if err := os.MkdirAll(appDir, 0o755); err != nil {
			return fmt.Errorf("appcatalog: creating output directory %s: %w", appDir, err)
		}
		manifestPath := filepath.Join(appDir, group.platform+".json")
		if err := os.WriteFile(manifestPath, data, 0o644); err != nil {
			return fmt.Errorf("appcatalog: writing %s: %w", manifestPath, err)
		}

		name := group.name
		if name == "" {
			name = group.appName
		}
		entry := FMAListFileApp{
			Name:             name,
			Slug:             group.slug,
			Platform:         group.platform,
			UniqueIdentifier: group.uniqueIdentifier,
		}
		listApps = append(listApps, entry)
	}

	sort.Slice(listApps, func(i, j int) bool {
		if listApps[i].Slug != listApps[j].Slug {
			return listApps[i].Slug < listApps[j].Slug
		}
		return listApps[i].Platform < listApps[j].Platform
	})

	list := FMAListFile{
		Version: 2,
		Apps:    listApps,
	}
	listData, err := marshalIndented(list)
	if err != nil {
		return fmt.Errorf("appcatalog: marshaling apps list: %w", err)
	}
	listPath := filepath.Join(outputDir, "apps.json")
	if err := os.WriteFile(listPath, listData, 0o644); err != nil {
		return fmt.Errorf("appcatalog: writing %s: %w", listPath, err)
	}
	return nil
}

func marshalIndented(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func safePathComponent(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	return !strings.ContainsAny(value, `/\`)
}
