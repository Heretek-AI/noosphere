package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/server/dev_mode"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mock"
	"github.com/Heretek-AI/noosphere/server/ptr"
	"github.com/Heretek-AI/noosphere/server/test"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAutofillPolicySqlUsesEnvOpenAICompatibleProvider(t *testing.T) {
	t.Setenv("NOOSPHERE_AI_BASE_URL", "http://ai.example.test/v1")
	t.Setenv("NOOSPHERE_AI_API_KEY", "env-secret-key")
	t.Setenv("NOOSPHERE_AI_MODEL", "local-model")
	t.Setenv("NOOSPHERE_POLICY_AUTOFILL_URL", "")

	ds := new(mock.Store)
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{}, nil
	}
	ds.GetAllMDMConfigAssetsByNameFunc = func(ctx context.Context, names []fleet.MDMAssetName, _ sqlx.QueryerContext) (map[fleet.MDMAssetName]fleet.MDMConfigAsset, error) {
		return map[fleet.MDMAssetName]fleet.MDMConfigAsset{}, nil
	}
	generator := &fakeAIProfileGenerator{risks: "risks", fix: "fix"}
	var gotSettings fleet.AIProviderSettings
	var gotKey string
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{
		AIProfileGenerator: func(settings fleet.AIProviderSettings, apiKey string) (fleet.AIProfileGenerator, error) {
			gotSettings, gotKey = settings, apiKey
			return generator, nil
		},
	})
	ctx = test.UserContext(ctx, test.UserAdmin)

	risks, fix, err := svc.AutofillPolicySql(ctx, "SELECT 1;")
	require.NoError(t, err)
	assert.Equal(t, "risks", risks)
	assert.Equal(t, "fix", fix)
	assert.Equal(t, fleet.AIProviderOpenAICompatible, gotSettings.Provider)
	assert.Equal(t, "local-model", gotSettings.LowModel)
	assert.Equal(t, "local-model", gotSettings.HighModel)
	assert.Equal(t, "env-secret-key", gotKey)
	assert.Equal(t, []string{"policy:SELECT 1;"}, generator.calls)
}

func TestAutofillPolicySqlUsesKeylessLocalAIProvider(t *testing.T) {
	t.Setenv("NOOSPHERE_AI_BASE_URL", "http://ai.example.test")
	t.Setenv("NOOSPHERE_AI_API_KEY", "")
	t.Setenv("NOOSPHERE_AI_MODEL", "llama3")
	t.Setenv("NOOSPHERE_POLICY_AUTOFILL_URL", "")

	ds := new(mock.Store)
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{}, nil
	}
	ds.GetAllMDMConfigAssetsByNameFunc = func(ctx context.Context, names []fleet.MDMAssetName, _ sqlx.QueryerContext) (map[fleet.MDMAssetName]fleet.MDMConfigAsset, error) {
		return map[fleet.MDMAssetName]fleet.MDMConfigAsset{}, nil
	}
	generator := &fakeAIProfileGenerator{risks: "r", fix: "f"}
	var gotKey string
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{
		AIProfileGenerator: func(settings fleet.AIProviderSettings, apiKey string) (fleet.AIProfileGenerator, error) {
			gotKey = apiKey
			return generator, nil
		},
	})
	ctx = test.UserContext(ctx, test.UserAdmin)

	_, _, err := svc.AutofillPolicySql(ctx, "SELECT 1;")
	require.NoError(t, err)
	assert.Empty(t, gotKey)
}

func TestAutofillRequiresConfiguredAIProvider(t *testing.T) {
	t.Setenv("NOOSPHERE_AI_BASE_URL", "")
	t.Setenv("NOOSPHERE_AI_API_KEY", "")
	t.Setenv("NOOSPHERE_AI_MODEL", "")
	t.Setenv("NOOSPHERE_POLICY_AUTOFILL_URL", "")
	dev_mode.SetOverride("FLEET_DEV_AI_AUTOFILL_BASE_URL", "", t)

	ds := new(mock.Store)
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{MDM: fleet.MDM{EnabledAndConfigured: true}}, nil
	}
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{})
	ctx = test.UserContext(ctx, test.UserAdmin)

	_, _, err := svc.AutofillPolicySql(ctx, "SELECT 1;")
	require.ErrorContains(t, err, "AI features are not configured")

	_, _, err = svc.AutofillConfigProfileNameDescription(ctx, "Disable AirDrop", "apple")
	require.ErrorContains(t, err, "AI features are not configured")
}

func TestSoftwareCategoryCRUDUnlocked(t *testing.T) {
	ds := new(mock.Store)
	ds.TeamExistsFunc = func(ctx context.Context, id uint) (bool, error) { return id == 1, nil }
	ds.TeamLiteFunc = func(ctx context.Context, id uint) (*fleet.TeamLite, error) {
		return &fleet.TeamLite{ID: id, Name: "Team One"}, nil
	}
	var categories []fleet.SoftwareCategory
	ds.ListSoftwareCategoriesFunc = func(ctx context.Context, teamID uint) ([]fleet.SoftwareCategory, error) {
		return categories, nil
	}
	ds.NewSoftwareCategoryFunc = func(ctx context.Context, teamID uint, name string) (*fleet.SoftwareCategory, error) {
		c := &fleet.SoftwareCategory{ID: uint(len(categories) + 1), Name: name, TeamID: teamID}
		categories = append(categories, *c)
		return c, nil
	}
	ds.SoftwareCategoryFunc = func(ctx context.Context, id uint) (*fleet.SoftwareCategory, error) {
		for _, c := range categories {
			if c.ID == id {
				return &c, nil
			}
		}
		return nil, newNotFoundError()
	}
	ds.UpdateSoftwareCategoryFunc = func(ctx context.Context, id uint, name string) (*fleet.SoftwareCategory, error) {
		for i := range categories {
			if categories[i].ID == id {
				categories[i].Name = name
				return &categories[i], nil
			}
		}
		return nil, newNotFoundError()
	}
	ds.DeleteSoftwareCategoryFunc = func(ctx context.Context, id uint) error {
		for i := range categories {
			if categories[i].ID == id {
				categories = append(categories[:i], categories[i+1:]...)
				return nil
			}
		}
		return newNotFoundError()
	}

	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{})
	ctx = test.UserContext(ctx, test.UserAdmin)
	teamID := uint(1)

	created, err := svc.NewSoftwareCategory(ctx, &teamID, "  Tools  ")
	require.NoError(t, err)
	assert.Equal(t, "Tools", created.Name)
	assert.Equal(t, teamID, created.TeamID)

	list, err := svc.ListSoftwareCategories(ctx, &teamID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "Tools", list[0].Name)

	updated, err := svc.UpdateSoftwareCategory(ctx, created.ID, "Utilities")
	require.NoError(t, err)
	assert.Equal(t, "Utilities", updated.Name)

	host := &fleet.Host{TeamID: ptr.Uint(teamID)}
	deviceList, err := svc.ListSelfServiceSoftwareCategoriesForHost(ctx, host)
	require.NoError(t, err)
	require.Len(t, deviceList, 1)
	assert.Equal(t, "Utilities", deviceList[0].Name)

	require.NoError(t, svc.DeleteSoftwareCategory(ctx, created.ID))
	list, err = svc.ListSoftwareCategories(ctx, &teamID)
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestUploadVPPTokenUsesDirectAppleConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/client/config", r.URL.Path)
		_, _ = w.Write([]byte(`{"locationName":"Noosphere Org","countryISO2ACode":"DE"}`))
	}))
	t.Cleanup(srv.Close)
	dev_mode.SetOverride("FLEET_DEV_VPP_URL", srv.URL, t)

	expDate := time.Now().Add(48 * time.Hour).UTC().Format(fleet.VPPTimeFormat)
	raw := `{"expDate":"` + expDate + `","token":"disk-token","orgName":"Noosphere Inc"}`
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))

	ds := new(mock.Store)
	var inserted *fleet.VPPTokenData
	ds.InsertVPPTokenFunc = func(ctx context.Context, data *fleet.VPPTokenData) (*fleet.VPPTokenDB, error) {
		inserted = data
		return &fleet.VPPTokenDB{ID: 3, OrgName: "Noosphere Inc", Location: data.Location, CountryCode: data.CountryCode, Token: data.Token}, nil
	}
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{})
	ctx = test.UserContext(ctx, test.UserAdmin)

	tok, err := svc.UploadVPPToken(ctx, strings.NewReader(encoded))
	require.NoError(t, err)
	require.NotNil(t, inserted)
	assert.Equal(t, encoded, inserted.Token, "the uploaded token content is what Apple accepts as bearer")
	assert.Equal(t, "Noosphere Org", inserted.Location)
	assert.Equal(t, "de", inserted.CountryCode)
	assert.Equal(t, uint(3), tok.ID)

	_, err = svc.UploadVPPToken(ctx, strings.NewReader("not-a-vpp-token"))
	require.ErrorContains(t, err, "Invalid token")
}

func TestAddAppStoreAppUsesDirectAppleVPP(t *testing.T) {
	vppSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/client/config"):
			_, _ = w.Write([]byte(`{"locationName":"Noosphere Org","countryISO2ACode":"US"}`))
		case strings.Contains(r.URL.Path, "assets"):
			_, _ = w.Write([]byte(`{"assets":[{"adamId":"123","pricingParam":"STDQ","availableCount":4}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(vppSrv.Close)
	dev_mode.SetOverride("FLEET_DEV_VPP_URL", vppSrv.URL, t)

	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"123","attributes":{"name":"Example App","platformAttributes":{"osx":{"bundleId":"com.example.app","artwork":{"url":"https://example.com/{w}x{h}.png"},"latestVersionInfo":{"versionDisplay":"1.0"}}},"deviceFamilies":["mac"]}}]}`))
	}))
	t.Cleanup(metaSrv.Close)
	dev_mode.SetOverride("FLEET_DEV_STOKEN_AUTHENTICATED_APPS_URL", metaSrv.URL, t)

	teamID := uint(4)
	allTeams := []fleet.TeamTuple{}
	token := &fleet.VPPTokenDB{ID: 2, OrgName: "Noosphere Inc", Location: "Noosphere Org", CountryCode: "us", Token: "bearer-token", Teams: allTeams}
	ds := new(mock.Store)
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{MDM: fleet.MDM{EnabledAndConfigured: true}}, nil
	}
	ds.GetAllMDMConfigAssetsByNameFunc = func(ctx context.Context, names []fleet.MDMAssetName, _ sqlx.QueryerContext) (map[fleet.MDMAssetName]fleet.MDMConfigAsset, error) {
		return map[fleet.MDMAssetName]fleet.MDMConfigAsset{
			fleet.MDMAssetVPPProxyBearerToken: {Name: fleet.MDMAssetVPPProxyBearerToken, Value: []byte("metadata-bearer")},
		}, nil
	}
	ds.TeamExistsFunc = func(ctx context.Context, id uint) (bool, error) { return id == teamID, nil }
	ds.ListVPPTokensFunc = func(ctx context.Context) ([]*fleet.VPPTokenDB, error) {
		return []*fleet.VPPTokenDB{token}, nil
	}
	ds.GetVPPAppMetadataByAdamIDPlatformTeamIDFunc = func(ctx context.Context, adamID string, platform fleet.InstallableDevicePlatform, teamID *uint) (*fleet.VPPApp, error) {
		return nil, newNotFoundError()
	}
	var inserted *fleet.VPPApp
	ds.InsertVPPAppWithTeamFunc = func(ctx context.Context, app *fleet.VPPApp, teamID *uint, existing *uint) (*fleet.VPPApp, error) {
		inserted = app
		app.TitleID = 7
		app.AppTeamID = 9
		return app, nil
	}
	ds.TeamLiteFunc = func(ctx context.Context, id uint) (*fleet.TeamLite, error) {
		return &fleet.TeamLite{ID: id, Name: "Team Four"}, nil
	}
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{})
	ctx = test.UserContext(ctx, test.UserAdmin)

	added, err := svc.AddAppStoreApp(ctx, &teamID, fleet.VPPAppTeam{
		VPPAppID:    fleet.VPPAppID{AdamID: "123", Platform: fleet.MacOSPlatform},
		SelfService: true,
		VersionName: "1.0",
	})
	require.NoError(t, err)
	require.NotNil(t, inserted)
	assert.Equal(t, "Example App", inserted.Name)
	assert.Equal(t, "com.example.app", inserted.BundleIdentifier)
	assert.Equal(t, "https://example.com/512x512.png", inserted.IconURL)
	assert.Equal(t, "us", inserted.CountryCode)
	assert.Equal(t, uint(7), added.TitleID)
	assert.Equal(t, uint(9), added.AppTeamID)
	assert.Equal(t, token.ID, *inserted.VPPTokenID)
}

type memoryInstallerStore struct {
	mu    sync.Mutex
	files map[string][]byte
}

func newMemoryInstallerStore() *memoryInstallerStore {
	return &memoryInstallerStore{files: map[string][]byte{}}
}

func (m *memoryInstallerStore) Get(_ context.Context, id string) (io.ReadCloser, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[id]
	if !ok {
		return nil, 0, newNotFoundError()
	}
	return io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
}

func (m *memoryInstallerStore) Put(_ context.Context, id string, content io.ReadSeeker) error {
	b, err := io.ReadAll(content)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[id] = b
	return nil
}

func (m *memoryInstallerStore) Exists(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.files[id]
	return ok, nil
}

func (m *memoryInstallerStore) Cleanup(context.Context, []string, time.Time) (int, error) {
	return 0, nil
}
func (m *memoryInstallerStore) Sign(context.Context, string, time.Duration) (string, error) {
	return "", nil
}

type m6KVStore struct {
	mu   sync.Mutex
	data map[string]string
}

func (m *m6KVStore) Set(_ context.Context, key, value string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = value
	return nil
}

func (m *m6KVStore) Get(_ context.Context, key string) (*string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	if !ok {
		return nil, nil
	}
	return &v, nil
}

func (m *m6KVStore) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

func TestUploadSoftwareInstallerStoresAndRegistersPackage(t *testing.T) {
	f, err := fleet.NewKeepFileReader(getPathRelative("testdata/software-installers/ruby.deb"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	// Read the bytes for the expected hash before passing the reader to the service.
	expectedBytes, err := io.ReadAll(f)
	require.NoError(t, err)
	sum := sha256.Sum256(expectedBytes)
	require.NoError(t, f.Rewind())

	ds := new(mock.Store)
	ds.TeamExistsFunc = func(ctx context.Context, id uint) (bool, error) { return true, nil }
	ds.ValidateEmbeddedSecretsFunc = func(ctx context.Context, docs []string) error { return nil }
	ds.ValidateReferencedCustomHostVitalsFunc = func(ctx context.Context, docs []string) error { return nil }
	var captured *fleet.UploadSoftwareInstallerPayload
	ds.MatchOrCreateSoftwareInstallerFunc = func(ctx context.Context, payload *fleet.UploadSoftwareInstallerPayload) (uint, uint, error) {
		captured = payload
		return 11, 22, nil
	}
	ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerIDFunc = func(ctx context.Context, teamID *uint, titleID, installerID uint, withScripts bool) (*fleet.SoftwareInstaller, error) {
		return &fleet.SoftwareInstaller{
			InstallerID:   installerID,
			TitleID:       &titleID,
			TeamID:        teamID,
			Name:          "ruby.deb",
			SoftwareTitle: "ruby",
			Version:       "1:2.5.1",
			Platform:      "linux",
			StorageID:     hex.EncodeToString(sum[:]),
			DisplayName:   "Ruby",
			InstallScript: "install",
			Extension:     "deb",
		}, nil
	}
	store := newMemoryInstallerStore()
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{SoftwareInstallStore: store})
	ctx = test.UserContext(ctx, test.UserAdmin)

	installer, err := svc.UploadSoftwareInstaller(ctx, &fleet.UploadSoftwareInstallerPayload{
		InstallerFile: f,
		Filename:      "ruby.deb",
		InstallScript: "install",
		SelfService:   true,
	})
	require.NoError(t, err)
	require.NotNil(t, captured)
	assert.Equal(t, "ruby", captured.Title)
	assert.Equal(t, "1:2.5.1", captured.Version)
	assert.Equal(t, "deb_packages", captured.Source)
	assert.Equal(t, "linux", captured.Platform)
	assert.Equal(t, "deb", captured.Extension)
	assert.Equal(t, hex.EncodeToString(sum[:]), captured.StorageID)
	assert.NotNil(t, captured.ValidatedLabels)
	assert.Equal(t, uint(11), installer.InstallerID)
	assert.Equal(t, uint(22), *installer.TitleID)
	stored, ok := store.files[captured.StorageID]
	require.True(t, ok)
	assert.Equal(t, expectedBytes, stored)

	// Unsupported shebang is rejected before touching the datastore.
	captured = nil
	_, err = svc.UploadSoftwareInstaller(ctx, &fleet.UploadSoftwareInstallerPayload{
		InstallerFile: f,
		Filename:      "ruby.deb",
		InstallScript: "#!/usr/bin/perl\nprint 1;",
	})
	require.Error(t, err)
	assert.Nil(t, captured)
}

func TestSoftwareInstallerTokenIsOneTimeAndDownloads(t *testing.T) {
	store := newMemoryInstallerStore()
	store.files["sha-1"] = []byte("installer-bytes")
	kv := &m6KVStore{data: map[string]string{}}
	ds := new(mock.Store)
	teamID := uint(0)
	pkg := &fleet.SoftwareInstaller{InstallerID: 5, TitleID: new(uint(6)), TeamID: &teamID, Name: "ruby.deb", StorageID: "sha-1"}
	ds.GetSoftwarePackagesByTeamAndTitleIDFunc = func(ctx context.Context, teamID *uint, titleID uint) ([]*fleet.SoftwareInstaller, error) {
		return []*fleet.SoftwareInstaller{pkg}, nil
	}
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{SoftwareInstallStore: store, KeyValueStore: kv})
	ctx = test.UserContext(ctx, test.UserAdmin)

	token, err := svc.GenerateSoftwareInstallerToken(ctx, "media", 6, &teamID, nil)
	require.NoError(t, err)
	require.NotEmpty(t, token)

	meta, err := svc.GetSoftwareInstallerTokenMetadata(ctx, token, 6)
	require.NoError(t, err)
	assert.Equal(t, uint(6), meta.TitleID)
	assert.Equal(t, uint(0), meta.TeamID)

	_, err = svc.GetSoftwareInstallerTokenMetadata(ctx, token, 6)
	require.Error(t, err)

	_, err = svc.GenerateSoftwareInstallerToken(ctx, "bozo", 6, &teamID, nil)
	require.Error(t, err)

	payload, err := svc.DownloadSoftwareInstaller(ctx, true, "media", 6, &teamID, nil)
	require.NoError(t, err)
	defer payload.Installer.Close()
	b, err := io.ReadAll(payload.Installer)
	require.NoError(t, err)
	assert.Equal(t, []byte("installer-bytes"), b)
	assert.Equal(t, "ruby.deb", payload.Filename)
}

func TestAddFleetMaintainedAppDownloadsAndRegisters(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slack/darwin.json":
			_, _ = w.Write([]byte(`{
				"versions": [{
					"version": "1.2.3",
					"installer_url": "` + srvURL + `/Slack.dmg",
					"sha256": "8f4b3431acf48b356456aa33a431d392583b31974864ac3cdd711edecfff076d",
					"install_script_ref": "install",
					"uninstall_script_ref": "uninstall",
					"queries": {"exists": "SELECT 1 FROM apps WHERE bundle_identifier = 'com.tinyspeck.slackmacgap';"}
				}],
				"refs": {"install": "install script", "uninstall": "uninstall script"}
			}`))
		case "/Slack.dmg":
			_, _ = w.Write([]byte("fake slack installer"))
		default:
			http.NotFound(w, r)
		}
	}))
	srvURL = srv.URL
	t.Cleanup(srv.Close)
	dev_mode.SetOverride("NOOSPHERE_MAINTAINED_APPS_BASE_URL", srv.URL, t)

	ds := new(mock.Store)
	ds.TeamExistsFunc = func(ctx context.Context, id uint) (bool, error) { return true, nil }
	ds.TeamLiteFunc = func(ctx context.Context, id uint) (*fleet.TeamLite, error) {
		return &fleet.TeamLite{ID: id, Name: "Team"}, nil
	}
	ds.GetMaintainedAppByIDFunc = func(ctx context.Context, appID uint, teamID *uint) (*fleet.MaintainedApp, error) {
		return &fleet.MaintainedApp{
			ID:               appID,
			Name:             "Slack",
			Slug:             "slack/darwin",
			Platform:         "darwin",
			UniqueIdentifier: "com.tinyspeck.slackmacgap",
		}, nil
	}
	ds.ValidateEmbeddedSecretsFunc = func(ctx context.Context, docs []string) error { return nil }
	ds.ValidateReferencedCustomHostVitalsFunc = func(ctx context.Context, docs []string) error { return nil }
	var captured *fleet.UploadSoftwareInstallerPayload
	ds.MatchOrCreateSoftwareInstallerFunc = func(ctx context.Context, payload *fleet.UploadSoftwareInstallerPayload) (uint, uint, error) {
		captured = payload
		return 50, 60, nil
	}
	ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerIDFunc = func(ctx context.Context, teamID *uint, titleID, installerID uint, withScripts bool) (*fleet.SoftwareInstaller, error) {
		return &fleet.SoftwareInstaller{
			InstallerID:   installerID,
			TitleID:       &titleID,
			TeamID:        teamID,
			Name:          "Slack.dmg",
			SoftwareTitle: "Slack",
			Version:       "1.2.3",
			Platform:      "darwin",
			Source:        "apps",
		}, nil
	}
	store := newMemoryInstallerStore()
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{SoftwareInstallStore: store})
	ctx = test.UserContext(ctx, test.UserAdmin)

	titleID, err := svc.AddFleetMaintainedApp(ctx, nil, 1, "", "", "", "", true, false, nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, uint(60), titleID)
	require.NotNil(t, captured)
	assert.Equal(t, "Slack", captured.Title)
	assert.Equal(t, "1.2.3", captured.Version)
	assert.Equal(t, "apps", captured.Source)
	assert.Equal(t, "darwin", captured.Platform)
	assert.Equal(t, "com.tinyspeck.slackmacgap", captured.BundleIdentifier)
	assert.Equal(t, "install script", captured.InstallScript)
	assert.Equal(t, "uninstall script", captured.UninstallScript)
	require.NotNil(t, captured.FleetMaintainedAppID)
	assert.Equal(t, uint(1), *captured.FleetMaintainedAppID)
	assert.Equal(t, "Slack", captured.FMAName)
	assert.True(t, captured.SelfService)
	require.Len(t, store.files, 1)
	for _, b := range store.files {
		assert.Equal(t, []byte("fake slack installer"), b)
	}
}

func TestInHouseAppTokenDeliversPackageAndManifest(t *testing.T) {
	store := newMemoryInstallerStore()
	raw := []byte("fake ipa bytes")
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])
	store.files[shaHex] = raw

	ds := new(mock.Store)
	ds.GetInHouseAppInstallTokenMetadataFunc = func(ctx context.Context, token string) (*fleet.InHouseAppInstallTokenMetadata, error) {
		return &fleet.InHouseAppInstallTokenMetadata{
			Token:           token,
			SoftwareTitleID: 12,
			TeamID:          3,
			HostID:          9,
			ExpiresAt:       time.Now().Add(time.Hour),
		}, nil
	}
	ds.GetInHouseAppMetadataByTeamAndTitleIDFunc = func(ctx context.Context, teamID *uint, titleID uint) (*fleet.SoftwareInstaller, error) {
		require.NotNil(t, teamID)
		assert.Equal(t, uint(3), *teamID)
		return &fleet.SoftwareInstaller{
			InstallerID:      4,
			TitleID:          &titleID,
			TeamID:           teamID,
			Name:             "MyApp.ipa",
			StorageID:        shaHex,
			SoftwareTitle:    "MyApp",
			BundleIdentifier: "com.example.myapp",
		}, nil
	}
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
		cfg := &fleet.AppConfig{}
		cfg.ServerSettings.ServerURL = "https://noosphere.example"
		return cfg, nil
	}
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{SoftwareInstallStore: store})

	pkg, err := svc.GetInHouseAppPackage(ctx, 12, "install-token")
	require.NoError(t, err)
	b, err := io.ReadAll(pkg.Installer)
	require.NoError(t, err)
	_ = pkg.Installer.Close()
	assert.Equal(t, raw, b)
	assert.Equal(t, "MyApp.ipa", pkg.Filename)

	manifest, err := svc.GetInHouseAppManifest(ctx, 12, "install-token")
	require.NoError(t, err)
	assert.Contains(t, string(manifest), "https://noosphere.example/api/latest/fleet/software/titles/12/in_house_app/manifest/install-token")
	assert.Contains(t, string(manifest), shaHex)

	// A token for another title is rejected.
	_, err = svc.GetInHouseAppPackage(ctx, 13, "install-token")
	require.Error(t, err)
}

func TestUpdateAppStoreAppUpdatesVersionAndSelfService(t *testing.T) {
	teamID := uint(4)
	token := &fleet.VPPTokenDB{ID: 2, OrgName: "Noosphere Inc", Location: "Noosphere Org", CountryCode: "us", Token: "bearer-token"}
	selected := &fleet.VPPAppStoreApp{
		VPPAppID:       fleet.VPPAppID{AdamID: "123", Platform: fleet.MacOSPlatform},
		Name:           "Example App",
		LatestVersion:  "1.0",
		VPPAppsTeamsID: 9,
		VPPTokenID:     ptr.Uint(token.ID),
		VersionName:    fleet.DefaultAppStoreAppVersionName,
		TitleID:        7,
	}
	ds := new(mock.Store)
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{MDM: fleet.MDM{EnabledAndConfigured: true}}, nil
	}
	ds.TeamExistsFunc = func(ctx context.Context, id uint) (bool, error) { return id == teamID, nil }
	ds.TeamLiteFunc = func(ctx context.Context, id uint) (*fleet.TeamLite, error) {
		return &fleet.TeamLite{ID: id, Name: "Team Four"}, nil
	}
	ds.GetAppStoreAppVersionsByTeamAndTitleIDFunc = func(ctx context.Context, teamID uint, titleID uint) ([]*fleet.VPPAppStoreApp, error) {
		cp := *selected
		if ds.InsertVPPAppWithTeamFuncInvoked {
			cp.SelfService = true
			cp.VersionName = "1.2"
			cp.DisplayName = "Example"
		}
		return []*fleet.VPPAppStoreApp{&cp}, nil
	}
	ds.GetVPPAppByTeamAndTitleIDFunc = func(ctx context.Context, teamID *uint, titleID uint, vppAppTeamID uint) (*fleet.VPPApp, error) {
		return &fleet.VPPApp{
			VPPAppTeam: fleet.VPPAppTeam{
				VPPAppID:    selected.VPPAppID,
				AppTeamID:   selected.VPPAppsTeamsID,
				VPPTokenID:  selected.VPPTokenID,
				VersionName: selected.VersionName,
			},
			Name:          selected.Name,
			LatestVersion: selected.LatestVersion,
			TitleID:       titleID,
		}, nil
	}
	var captured *fleet.VPPApp
	var existingID *uint
	ds.InsertVPPAppWithTeamFunc = func(ctx context.Context, app *fleet.VPPApp, teamID *uint, existingVPPAppTeamID *uint) (*fleet.VPPApp, error) {
		captured = app
		existingID = existingVPPAppTeamID
		app.AppTeamID = selected.VPPAppsTeamsID
		app.TitleID = selected.TitleID
		return app, nil
	}
	ds.GetVPPTokenFunc = func(ctx context.Context, tokenID uint) (*fleet.VPPTokenDB, error) {
		return token, nil
	}
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{})
	ctx = test.UserContext(ctx, test.UserAdmin)

	updated, act, err := svc.UpdateAppStoreApp(ctx, selected.TitleID, &teamID, fleet.AppStoreAppUpdatePayload{
		VersionName: ptr.String("1.2"),
		SelfService: ptr.Bool(true),
		DisplayName: ptr.String("Example"),
	})
	require.NoError(t, err)
	require.NotNil(t, captured)
	require.NotNil(t, existingID)
	assert.Equal(t, selected.VPPAppsTeamsID, *existingID)
	assert.True(t, captured.SelfService)
	assert.Equal(t, "1.2", captured.VersionName)
	require.NotNil(t, captured.DisplayName)
	assert.Equal(t, "Example", *captured.DisplayName)
	require.NotNil(t, updated)
	assert.True(t, updated.SelfService)
	assert.Equal(t, "1.2", updated.VersionName)
	require.NotNil(t, updated.VPPToken)
	assert.Equal(t, token.ID, updated.VPPToken.ID)
	require.NotNil(t, act)
	assert.True(t, act.SelfService)
	assert.Equal(t, "1.2", act.VersionName)
	assert.Equal(t, uint(7), act.SoftwareTitleID)
}

func TestBatchAssociateVPPAppsUsesDirectAppleMetadata(t *testing.T) {
	vppSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/client/config"):
			_, _ = w.Write([]byte(`{"locationName":"Noosphere Org","countryISO2ACode":"US"}`))
		case strings.Contains(r.URL.Path, "assets"):
			_, _ = w.Write([]byte(`{"assets":[{"adamId":"123","pricingParam":"STDQ","availableCount":4}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(vppSrv.Close)
	dev_mode.SetOverride("FLEET_DEV_VPP_URL", vppSrv.URL, t)

	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"123","attributes":{"name":"Example App","platformAttributes":{"osx":{"bundleId":"com.example.app","artwork":{"url":"https://example.com/{w}x{h}.png"},"latestVersionInfo":{"versionDisplay":"1.0"}}},"deviceFamilies":["mac"]}}]}`))
	}))
	t.Cleanup(metaSrv.Close)
	dev_mode.SetOverride("FLEET_DEV_STOKEN_AUTHENTICATED_APPS_URL", metaSrv.URL, t)

	token := &fleet.VPPTokenDB{ID: 2, OrgName: "Noosphere Inc", Location: "Noosphere Org", CountryCode: "us", Token: "bearer-token", Teams: []fleet.TeamTuple{}}
	ds := new(mock.Store)
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{MDM: fleet.MDM{EnabledAndConfigured: true}}, nil
	}
	ds.GetAllMDMConfigAssetsByNameFunc = func(ctx context.Context, names []fleet.MDMAssetName, _ sqlx.QueryerContext) (map[fleet.MDMAssetName]fleet.MDMConfigAsset, error) {
		return map[fleet.MDMAssetName]fleet.MDMConfigAsset{
			fleet.MDMAssetVPPProxyBearerToken: {Name: fleet.MDMAssetVPPProxyBearerToken, Value: []byte("metadata-bearer")},
		}, nil
	}
	ds.ListVPPTokensFunc = func(ctx context.Context) ([]*fleet.VPPTokenDB, error) {
		return []*fleet.VPPTokenDB{token}, nil
	}
	ds.GetDuplicateStringGroupsUnderCollationFunc = func(ctx context.Context, values []string) ([]fleet.DuplicateStringGroup, error) {
		return nil, nil
	}
	var insertedApps []*fleet.VPPApp
	ds.BatchInsertVPPAppsFunc = func(ctx context.Context, apps []*fleet.VPPApp) error {
		insertedApps = apps
		for _, app := range apps {
			app.TitleID = 7
		}
		return nil
	}
	var incoming []fleet.VPPAppTeam
	var titleIDs map[string]uint
	var setTeamID *uint
	ds.SetTeamVPPAppsFunc = func(ctx context.Context, teamID *uint, apps []fleet.VPPAppTeam, appStoreAppIDsToTitleIDs map[string]uint) (bool, error) {
		setTeamID = teamID
		incoming = apps
		titleIDs = appStoreAppIDsToTitleIDs
		return true, nil
	}
	ds.GetVPPAppsFunc = func(ctx context.Context, teamID *uint) ([]fleet.VPPAppResponse, error) {
		return []fleet.VPPAppResponse{{
			TeamID:     teamID,
			TitleID:    ptr.Uint(7),
			AppStoreID: "123",
			Platform:   fleet.MacOSPlatform,
		}}, nil
	}
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{})
	ctx = test.UserContext(ctx, test.UserAdmin)

	apps, categories, err := svc.BatchAssociateVPPApps(ctx, "", []fleet.VPPBatchPayload{{
		AppStoreID:  "123",
		Platform:    fleet.MacOSPlatform,
		VersionName: "1.2",
		SelfService: true,
		DisplayName: "Example",
		Categories:  nil,
	}}, false)
	require.NoError(t, err)
	require.Len(t, insertedApps, 1)
	assert.Equal(t, "Example App", insertedApps[0].Name)
	assert.Equal(t, "com.example.app", insertedApps[0].BundleIdentifier)
	assert.Equal(t, "1.0", insertedApps[0].LatestVersion)
	assert.Nil(t, setTeamID)
	require.Len(t, incoming, 1)
	assert.Equal(t, fleet.VPPAppID{AdamID: "123", Platform: fleet.MacOSPlatform}, incoming[0].VPPAppID)
	assert.True(t, incoming[0].SelfService)
	assert.Equal(t, "1.2", incoming[0].VersionName)
	assert.Equal(t, token.ID, *incoming[0].VPPTokenID)
	assert.Equal(t, map[string]uint{"123_darwin": 7}, titleIDs)
	assert.Empty(t, categories)
	require.Len(t, apps, 1)
	assert.Equal(t, "123", apps[0].AppStoreID)
}

func TestSoftwareInstallerInstallAndUninstallRequests(t *testing.T) {
	teamID := uint(3)
	host := &fleet.Host{ID: 42, TeamID: &teamID}
	ds := new(mock.Store)
	ds.HostFunc = func(ctx context.Context, id uint) (*fleet.Host, error) {
		if id != host.ID {
			return nil, newNotFoundError()
		}
		return host, nil
	}
	ds.GetSoftwarePackagesByTeamAndTitleIDFunc = func(ctx context.Context, teamID *uint, titleID uint) ([]*fleet.SoftwareInstaller, error) {
		return []*fleet.SoftwareInstaller{
			{InstallerID: 5, TitleID: &titleID, TeamID: teamID, SelfService: false},
			{InstallerID: 6, TitleID: &titleID, TeamID: teamID, SelfService: true},
		}, nil
	}
	type installCall struct {
		hostID      uint
		installerID uint
		opts        fleet.HostSoftwareInstallOptions
	}
	var installs []installCall
	ds.InsertSoftwareInstallRequestFunc = func(ctx context.Context, hostID uint, softwareInstallerID uint, opts fleet.HostSoftwareInstallOptions) (string, error) {
		installs = append(installs, installCall{hostID: hostID, installerID: softwareInstallerID, opts: opts})
		return "install-uuid", nil
	}
	type uninstallCall struct {
		execID      string
		hostID      uint
		installerID uint
		selfService bool
	}
	var uninstalls []uninstallCall
	ds.InsertSoftwareUninstallRequestFunc = func(ctx context.Context, executionID string, hostID uint, softwareInstallerID uint, selfService bool) error {
		uninstalls = append(uninstalls, uninstallCall{execID: executionID, hostID: hostID, installerID: softwareInstallerID, selfService: selfService})
		return nil
	}
	svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{})
	ctx = test.UserContext(ctx, test.UserAdmin)

	require.NoError(t, svc.InstallSoftwareTitle(ctx, host.ID, 12))
	require.Len(t, installs, 1)
	assert.Equal(t, host.ID, installs[0].hostID)
	assert.Equal(t, uint(5), installs[0].installerID)
	assert.True(t, installs[0].opts.WithRetries)
	assert.False(t, installs[0].opts.SelfService)
	require.NotNil(t, installs[0].opts.UserID)

	require.NoError(t, svc.UninstallSoftwareTitle(ctx, host.ID, 12))
	require.Len(t, uninstalls, 1)
	assert.Equal(t, host.ID, uninstalls[0].hostID)
	assert.Equal(t, uint(5), uninstalls[0].installerID)
	assert.False(t, uninstalls[0].selfService)

	// Self-service install chooses the self-service package and records a
	// self-service request without a user ID.
	require.NoError(t, svc.SelfServiceInstallSoftwareTitle(ctx, host, 12))
	require.Len(t, installs, 2)
	assert.Equal(t, uint(6), installs[1].installerID)
	assert.True(t, installs[1].opts.SelfService)
	assert.True(t, installs[1].opts.WithRetries)
	assert.Nil(t, installs[1].opts.UserID)

	// A title with only non-self-service packages cannot be installed by a host.
	ds.GetSoftwarePackagesByTeamAndTitleIDFunc = func(ctx context.Context, teamID *uint, titleID uint) ([]*fleet.SoftwareInstaller, error) {
		return []*fleet.SoftwareInstaller{{InstallerID: 5, TitleID: &titleID, TeamID: teamID}}, nil
	}
	err := svc.SelfServiceInstallSoftwareTitle(ctx, host, 12)
	require.ErrorContains(t, err, "not available for self-service")
}
