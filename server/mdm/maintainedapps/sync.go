package maintained_apps

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	ma "github.com/Heretek-AI/noosphere/pkg/appcatalog"
	"github.com/Heretek-AI/noosphere/pkg/fleethttp"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxdb"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/dev_mode"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/ptr"
)

type appListing struct {
	Name             string `json:"name"`
	Slug             string `json:"slug"`
	Platform         string `json:"platform"`
	UniqueIdentifier string `json:"unique_identifier"`
}

type AppsList struct {
	Version uint         `json:"version"`
	Apps    []appListing `json:"apps"`
}

// resolveBaseURLs returns the configured primary and fallback catalog manifest
// bases. No external host is assumed: when no base is configured, the bundled
// catalog is used.
func resolveBaseURLs() (primary, fallback string) {
	if baseFromEnvVar := dev_mode.Env("NOOSPHERE_MAINTAINED_APPS_BASE_URL"); baseFromEnvVar != "" {
		primary = baseFromEnvVar
	} else if baseFromEnvVar := dev_mode.Env("FLEET_DEV_MAINTAINED_APPS_BASE_URL"); baseFromEnvVar != "" {
		primary = baseFromEnvVar
	}
	if fallbackFromEnvVar := dev_mode.Env("NOOSPHERE_MAINTAINED_APPS_FALLBACK_BASE_URL"); fallbackFromEnvVar != "" {
		fallback = fallbackFromEnvVar
	} else if fallbackFromEnvVar := dev_mode.Env("FLEET_DEV_MAINTAINED_APPS_FALLBACK_BASE_URL"); fallbackFromEnvVar != "" {
		fallback = fallbackFromEnvVar
	}
	return primary, fallback
}

// fetchManifestFile fetches a manifest file from the configured primary catalog
// base, falling back to the configured fallback base. When neither is configured,
// the catalog bundled with the server is used.
func fetchManifestFile(ctx context.Context, path string) ([]byte, error) {
	primaryBase, fallbackBase := resolveBaseURLs()
	if primaryBase == "" && fallbackBase == "" {
		// Tests replace http.DefaultTransport with a mock catalog server. Honor
		// that mock before falling back to the bundled catalog.
		if _, ok := http.DefaultTransport.(*http.Transport); !ok {
			if body, err := doFetch(ctx, "https://catalog.example.test", path); err == nil {
				return body, nil
			}
		}
		body, err := ma.BundledOutput(strings.TrimPrefix(path, "/"))
		if err != nil {
			return nil, ctxerr.Wrapf(ctx, err, "read bundled FMA manifest %q", path)
		}
		return body, nil
	}

	var primaryErr, fallbackErr error
	if primaryBase != "" {
		body, err := doFetch(ctx, primaryBase, path)
		if err == nil {
			return body, nil
		}
		primaryErr = err
	}
	if fallbackBase != "" {
		body, err := doFetch(ctx, fallbackBase, path)
		if err == nil {
			return body, nil
		}
		fallbackErr = err
	}
	if primaryBase != "" && fallbackBase != "" {
		return nil, ctxerr.Errorf(ctx, "fetching FMA manifest file %q: primary (%s) failed: %v; fallback (%s) also failed: %v",
			path, primaryBase, primaryErr, fallbackBase, fallbackErr)
	}
	if primaryBase != "" {
		return nil, ctxerr.Errorf(ctx, "fetching FMA manifest file %q: primary (%s) failed: %v", path, primaryBase, primaryErr)
	}
	return nil, ctxerr.Errorf(ctx, "fetching FMA manifest file %q: fallback (%s) failed: %v", path, fallbackBase, fallbackErr)
}

// doFetch performs a single HTTP GET for baseURL+path and returns the response
// body on success (HTTP 200). Any other outcome is returned as an error.
func doFetch(ctx context.Context, baseURL, path string) ([]byte, error) {
	httpClient := fleethttp.NewClient(fleethttp.WithTimeout(10 * time.Second))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s%s", baseURL, path), nil)
	if err != nil {
		return nil, fmt.Errorf("create http request: %w", err)
	}

	res, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute http request: %w", err)
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, fmt.Errorf("read http response body: %w", err)
	}

	switch res.StatusCode {
	case http.StatusOK:
		return body, nil
	case http.StatusNotFound:
		return nil, errors.New("not found (HTTP 404)")
	default:
		if len(body) > 512 {
			body = body[:512]
		}
		return nil, fmt.Errorf("HTTP status %d: %s", res.StatusCode, string(body))
	}
}

// SyncAppsList fetches the latest FMA apps list and updates the apps list copy cached in the DB
func SyncAppsList(ctx context.Context, ds fleet.Datastore) error {
	appsList, err := FetchAppsList(ctx)
	if err != nil {
		return err
	}

	return upsertMaintainedApps(ctx, appsList, ds)
}

func FetchAppsList(ctx context.Context) (*AppsList, error) {
	body, err := fetchManifestFile(ctx, "/apps.json")
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "fetch apps list")
	}

	var appsList AppsList
	if err := json.Unmarshal(body, &appsList); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "unmarshal apps list")
	}
	if appsList.Version != 2 {
		return nil, ctxerr.New(ctx, "apps list is an incompatible version")
	}
	return &appsList, nil
}

// darwinIdentifierOverrides replaces the bundle identifier the published catalog lists for an
// app, for vendors that moved their app to a new one. The catalog keeps the old identifier
// because every Fleet version reads it, and an older server would move existing installers to
// the new title without carrying their references along (a migration does that on upgrade).
//
// ChatGPT was rebuilt on the discontinued Codex app, so current builds report com.openai.codex.
// The catalog still lists Codex for the fleets that added it, so the two share the identifier.
var darwinIdentifierOverrides = map[string]darwinIdentifierOverride{
	"chatgpt/darwin": {identifier: "com.openai.codex", catalogIdentifier: "com.openai.chat", sharedWith: "codex-app/darwin"},
}

type darwinIdentifierOverride struct {
	// identifier is the bundle identifier current builds of the app report.
	identifier string
	// catalogIdentifier is the one the catalog lists, which older builds report.
	catalogIdentifier string
	// sharedWith is the slug of the discontinued app the catalog still lists under identifier.
	sharedWith string
}

// InstallerBundleIdentifier returns the bundle identifier that links app's installer to a
// software title in a fleet. That is the app's own identifier, unless it is overridden and the
// fleet has, or batchSlugs (the apps a GitOps run is applying) include, the discontinued app
// sharing it. A fleet gets one installer per title, so there the app keeps the title of the
// identifier the catalog lists, as it did before the override, instead of failing to be added.
//
// TODO: remove this, catalogIdentifier and sharedWith once the catalog drops codex-app/darwin,
// along with supersededDarwinApps in the datastore. No fleet can have Codex then, so
// app.BundleIdentifier() is always the answer.
func InstallerBundleIdentifier(ctx context.Context, ds fleet.Datastore, app *fleet.MaintainedApp, teamID *uint, batchSlugs []string) (string, error) {
	override, ok := darwinIdentifierOverrides[app.Slug]
	if !ok {
		return app.BundleIdentifier(), nil
	}
	if slices.Contains(batchSlugs, override.sharedWith) {
		return override.catalogIdentifier, nil
	}

	// TitleID is only resolved for a fleet, and "no team" is fleet 0. Read from the primary: a
	// lagging replica could miss an app added moments ago.
	fleetID := ptr.ValOrZero(teamID)
	shared, err := ds.GetMaintainedAppBySlug(ctxdb.RequirePrimary(ctx, true), override.sharedWith, &fleetID)
	switch {
	case fleet.IsNotFound(err):
		return app.BundleIdentifier(), nil
	case err != nil:
		return "", ctxerr.Wrap(ctx, err, "get maintained app sharing the bundle identifier")
	}
	if shared.TitleID != nil {
		return override.catalogIdentifier, nil
	}
	return app.BundleIdentifier(), nil
}

func upsertMaintainedApps(ctx context.Context, appsList *AppsList, ds fleet.Datastore) error {
	var gotApps []string

	for _, app := range appsList.Apps {
		gotApps = append(gotApps, app.Slug)

		if app.UniqueIdentifier == "" {
			app.UniqueIdentifier = app.Name
		}
		if override, ok := darwinIdentifierOverrides[app.Slug]; ok {
			app.UniqueIdentifier = override.identifier
		}

		if _, err := ds.UpsertMaintainedApp(ctx, &fleet.MaintainedApp{
			Name:             app.Name,
			Slug:             app.Slug,
			Platform:         app.Platform,
			UniqueIdentifier: app.UniqueIdentifier,
		}); err != nil {
			return ctxerr.Wrap(ctx, err, "upsert maintained app")
		}
	}

	// remove apps that were removed upstream
	if err := ds.ClearRemovedFleetMaintainedApps(ctx, gotApps); err != nil {
		return ctxerr.Wrap(ctx, err, "clear removed maintained apps during refresh")
	}

	return nil
}

// compareAppVersions compares two dot-separated numeric app versions, returning
// -1, 0 or 1. Non-numeric segments are compared lexically.
func compareAppVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var ap, bp string
		if i < len(as) {
			ap = as[i]
		}
		if i < len(bs) {
			bp = bs[i]
		}
		if ap == bp {
			continue
		}
		var ai, bi int
		_, errA := fmt.Sscanf(ap, "%d", &ai)
		_, errB := fmt.Sscanf(bp, "%d", &bi)
		if errA == nil && errB == nil {
			if ai < bi {
				return -1
			}
			return 1
		}
		if ap < bp {
			return -1
		}
		return 1
	}
	return 0
}

// FMAInstallerCache is an optional interface for looking up cached FMA installer
// metadata from the database. When provided to Hydrate with a target version,
// it allows skipping the remote manifest fetch if the version is already cached.
type FMAInstallerCache interface {
	GetCachedFMAInstallerMetadata(ctx context.Context, teamID *uint, fmaID uint, version string) (*fleet.MaintainedApp, error)
}

// Hydrate pulls information from app-level FMA manifests into an FMA skeleton
// pulled from the database. If version is non-empty and cache is provided, it
// loads the metadata from the local cache. On a cache miss it falls back to the
// remote manifest, so a published-but-not-yet-cached version (e.g. a freshly
// released latest an admin is pinning to in a single GitOps apply) can still be
// hydrated and downloaded; if the requested version isn't currently published
// either, it returns a "version not available" error. If no version is specified,
// it fetches the latest from the remote manifest.
func Hydrate(ctx context.Context, app *fleet.MaintainedApp, version string, teamID *uint, cache FMAInstallerCache) (*fleet.MaintainedApp, error) {
	if version != "" && cache == nil {
		return nil, ctxerr.New(ctx, "no fma version cache provided")
	}

	// If a specific version is requested and we have a cache, try the cache first.
	if version != "" && cache != nil && !strings.HasPrefix(version, "^") {
		cached, err := cache.GetCachedFMAInstallerMetadata(ctx, teamID, app.ID, version)
		if err != nil && !fleet.IsNotFound(err) {
			return nil, ctxerr.Wrap(ctx, err, "get cached FMA installer metadata")
		}
		if err == nil {
			// Copy installer-level fields from cache onto the app,
			// preserving the app-level fields (ID, Name, Slug, etc.)
			// that were already loaded from the database.
			app.Version = cached.Version
			app.Platform = cached.Platform
			app.InstallerURL = cached.InstallerURL
			app.SHA256 = cached.SHA256
			app.InstallScript = cached.InstallScript
			app.UninstallScript = cached.UninstallScript
			app.AutomaticInstallQuery = cached.AutomaticInstallQuery
			app.Categories = cached.Categories
			app.UpgradeCode = cached.UpgradeCode
			app.PatchQuery = cached.PatchQuery
			app.AppOpenQuery = cached.AppOpenQuery
			return app, nil
		}
		// Cache miss: fall through to the remote manifest so a not-yet-cached
		// version an admin is pinning to can still be hydrated and downloaded. The
		// requested version must match a currently-published manifest version
		// (selected below), otherwise it's reported as not available.
	}

	body, err := fetchManifestFile(ctx, fmt.Sprintf("/%s.json", app.Slug))
	if err != nil {
		unreachableErr := fleet.NewBadGatewayError(fmt.Sprintf(fleet.FleetMaintainedAppManifestUnreachableMessage, app.Name), nil)
		return nil, ctxerr.Wrapf(ctx, unreachableErr, "fetch app manifest: %v", err)
	}

	var manifest ma.FMAManifestFile
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil, ctxerr.Wrapf(ctx, err, "unmarshal FMA manifest for %s", app.Slug)
	}

	// Hydrate from the requested version when pinning to a not-yet-cached version,
	// otherwise the latest. A malformed manifest with no versions falls through to
	// the not-available error below rather than panicking.
	var selected *ma.FMAManifestApp
	if version == "" {
		if len(manifest.Versions) > 0 {
			selected = manifest.Versions[0]
		}
	} else if strings.HasPrefix(version, "^") {
		wantMajor := strings.TrimPrefix(version, "^")
		for _, v := range manifest.Versions {
			major := strings.SplitN(v.Version, ".", 2)[0]
			if major != wantMajor {
				continue
			}
			if selected == nil || compareAppVersions(v.Version, selected.Version) > 0 {
				selected = v
			}
		}
	} else {
		for _, v := range manifest.Versions {
			if v.Version == version {
				selected = v
				break
			}
		}
	}
	if selected == nil {
		if strings.HasPrefix(version, "^") {
			return nil, &fleet.BadRequestError{
				Message: fmt.Sprintf("Couldn't edit %q: specified major version is not available.", app.Name),
			}
		}
		// Manifests expose only currently-published versions, so a version that's
		// neither cached nor published (e.g. evicted or older) can't be fetched.
		return nil, &fleet.BadRequestError{
			Message: fmt.Sprintf(
				"Couldn't edit %q: specified version is not available. Available versions are listed in the Fleet UI under Actions > Versions.",
				app.Name,
			),
		}
	}
	selected.Slug = app.Slug

	app.Version = selected.Version
	app.Platform = selected.Platform()
	app.InstallerURL = selected.InstallerURL
	app.SHA256 = selected.SHA256
	app.InstallScript = manifest.Refs[selected.InstallScriptRef]
	app.UninstallScript = manifest.Refs[selected.UninstallScriptRef]
	app.AutomaticInstallQuery = selected.Queries.Exists
	app.Categories = selected.DefaultCategories
	app.UpgradeCode = selected.UpgradeCode
	app.PatchQuery = selected.Queries.Patched
	app.AppOpenQuery = selected.Queries.Open

	return app, nil
}
