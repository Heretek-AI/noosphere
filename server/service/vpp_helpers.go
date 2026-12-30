package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/apple_apps"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/vpp"
	"github.com/Heretek-AI/noosphere/server/ptr"
)

var errVPPTokenInvalid = fleet.NewInvalidArgumentError(
	"token",
	"Invalid token. Please provide a valid content token from Apple Business.",
).WithStatus(http.StatusUnprocessableEntity)

// parseVPPTokenFile decodes the Apple Business Manager .vpptoken file. The
// uploaded bytes are a base64-encoded JSON document (VPPTokenRaw); the original
// base64 string is what Fleet presents as the Apple VPP bearer token.
func parseVPPTokenFile(file io.ReadSeeker) (string, fleet.VPPTokenRaw, error) {
	var raw fleet.VPPTokenRaw
	if file == nil {
		return "", raw, errVPPTokenInvalid
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return "", raw, errVPPTokenInvalid
	}
	tokenStr := strings.TrimSpace(string(data))
	decoded, err := base64.StdEncoding.DecodeString(tokenStr)
	if err != nil {
		return "", raw, errVPPTokenInvalid
	}
	if err := json.Unmarshal(decoded, &raw); err != nil || raw.OrgName == "" || raw.Token == "" || raw.ExpDate == "" {
		return "", raw, errVPPTokenInvalid
	}
	return tokenStr, raw, nil
}

// vppTokenDataFromFile asks Apple for the token's location and storefront
// country, which also validates it, and verifies the uploaded file is a
// base64-encoded Apple Business Manager token document.
func (svc *Service) vppTokenDataFromFile(ctx context.Context, file io.ReadSeeker) (*fleet.VPPTokenData, error) {
	if file == nil {
		return nil, errVPPTokenInvalid
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, errVPPTokenInvalid
	}
	tokenStr := strings.TrimSpace(string(data))
	if tokenStr == "" {
		return nil, errVPPTokenInvalid
	}
	cfg, err := vpp.GetConfig(ctx, tokenStr)
	if err != nil {
		var appleErr *vpp.ErrorResponse
		if errors.As(err, &appleErr) {
			if appleErr.ErrorNumber == 9622 || strings.Contains(strings.ToLower(appleErr.ErrorMessage), "invalid") ||
				strings.Contains(strings.ToLower(appleErr.ErrorMessage), "token") {
				return nil, errVPPTokenInvalid
			}
			return nil, appleErr
		}
		return nil, ctxerr.Wrap(ctx, err, "getting VPP token configuration from Apple")
	}
	decoded, err := base64.StdEncoding.DecodeString(tokenStr)
	if err != nil {
		return nil, errVPPTokenInvalid
	}
	var raw fleet.VPPTokenRaw
	if err := json.Unmarshal(decoded, &raw); err != nil || raw.OrgName == "" || raw.Token == "" || raw.ExpDate == "" {
		return nil, errVPPTokenInvalid
	}
	return &fleet.VPPTokenData{
		Location:    cfg.LocationName,
		Token:       tokenStr,
		CountryCode: cfg.CountryCode,
	}, nil
}

// vppMetadataConfig returns the Apple App Store metadata client configuration.
// The bearer token comes from MDM config or the stored VPP proxy bearer asset;
// no Fleet-hosted metadata proxy is used.
func (svc *Service) vppMetadataConfig(ctx context.Context) (apple_apps.Config, error) {
	token := strings.TrimSpace(svc.config.MDM.AppleConnectJWT)
	if token == "" {
		assets, err := svc.ds.GetAllMDMConfigAssetsByName(ctx, []fleet.MDMAssetName{fleet.MDMAssetVPPProxyBearerToken}, nil)
		if err != nil && !fleet.IsNotFound(err) {
			return apple_apps.Config{}, ctxerr.Wrap(ctx, err, "get VPP metadata bearer token")
		}
		if asset, ok := assets[fleet.MDMAssetVPPProxyBearerToken]; ok && len(asset.Value) > 0 {
			token = strings.TrimSpace(string(asset.Value))
		}
	}
	if token == "" {
		return apple_apps.Config{}, ctxerr.New(ctx, "Apple VPP metadata bearer token is not configured (set mdm.apple_vpp_app_metadata_api_bearer_token or NOOSPHERE_MDM_APPLE_VPP_APP_METADATA_API_BEARER_TOKEN)")
	}
	return apple_apps.Configure(ctx, svc.ds, svc.config.License.Key, token), nil
}

func (svc *Service) teamVPPTokens(ctx context.Context, teamID *uint) ([]*fleet.VPPTokenDB, error) {
	tokens, err := svc.ds.ListVPPTokens(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "listing VPP tokens")
	}
	teamValue := ptr.ValOrZero(teamID)
	available := make([]*fleet.VPPTokenDB, 0, len(tokens))
	for _, tok := range tokens {
		if tok.AvailableToTeam(teamValue) {
			available = append(available, tok)
		}
	}
	return available, nil
}

// selectVPPToken picks the token a fleet operation should use. action is the
// user-facing error prefix, e.g. "Couldn't list apps.".
func (svc *Service) selectVPPToken(ctx context.Context, teamID, tokenID *uint, action string) (*fleet.VPPTokenDB, error) {
	if tokenID != nil {
		tok, err := svc.ds.GetVPPToken(ctx, *tokenID)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "getting VPP token")
		}
		if !tok.AvailableToTeam(ptr.ValOrZero(teamID)) {
			return nil, fleet.NewInvalidArgumentError("vpp_token_id", fmt.Sprintf(`%s VPP token %q isn't assigned to this fleet.`, action, tok.Location)).WithStatus(http.StatusUnprocessableEntity)
		}
		return tok, nil
	}
	tokens, err := svc.teamVPPTokens(ctx, teamID)
	if err != nil {
		return nil, err
	}
	switch len(tokens) {
	case 0:
		return nil, fleet.NewInvalidArgumentError("vpp_token_id", fmt.Sprintf("%s No VPP token is configured for this fleet.", action)).WithStatus(http.StatusUnprocessableEntity)
	case 1:
		return tokens[0], nil
	default:
		return nil, fleet.NewInvalidArgumentError("vpp_token_id", fmt.Sprintf("%s This fleet has more than one VPP token. Please specify vpp_token_id.", action)).WithStatus(http.StatusUnprocessableEntity)
	}
}

func (svc *Service) requireAppleMDMForApps(ctx context.Context) error {
	appConfig, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config")
	}
	if !appConfig.MDM.EnabledAndConfigured {
		return fleet.NewInvalidArgumentError("mdm", fleet.MDMNotConfiguredMessage).WithStatus(http.StatusBadRequest)
	}
	return nil
}

func (svc *Service) ensureTeamExists(ctx context.Context, teamID *uint) error {
	if teamID == nil || *teamID == 0 {
		return nil
	}
	exists, err := svc.ds.TeamExists(ctx, *teamID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "checking if fleet exists")
	}
	if !exists {
		return fleet.NewInvalidArgumentError("fleet_id", fmt.Sprintf("Fleet %d does not exist", *teamID)).WithStatus(http.StatusNotFound)
	}
	return nil
}

func (svc *Service) fetchVPPAppsForToken(ctx context.Context, token *fleet.VPPTokenDB) ([]*fleet.VPPApp, error) {
	if token == nil {
		return nil, ctxerr.New(ctx, "no VPP token selected")
	}
	assets, err := vpp.GetAssets(ctx, token.Token, nil)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "getting VPP assets from Apple")
	}
	if len(assets) == 0 {
		return []*fleet.VPPApp{}, nil
	}
	ids := make([]string, 0, len(assets))
	for _, asset := range assets {
		if asset.AdamID != "" && !slices.Contains(ids, asset.AdamID) {
			ids = append(ids, asset.AdamID)
		}
	}
	sort.Strings(ids)
	cfg, err := svc.vppMetadataConfig(ctx)
	if err != nil {
		return nil, err
	}
	meta, err := apple_apps.GetMetadata(ids, token.CountryCode, token.Token, cfg)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "getting VPP app metadata from Apple")
	}
	apps := make([]*fleet.VPPApp, 0, len(meta)*2)
	for _, id := range ids {
		m, ok := meta[id]
		if !ok {
			continue
		}
		for _, app := range apple_apps.ToVPPApps(m) {
			a := app
			apps = append(apps, &a)
		}
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].AdamID != apps[j].AdamID {
			return apps[i].AdamID < apps[j].AdamID
		}
		return apps[i].Platform < apps[j].Platform
	})
	return apps, nil
}

func (svc *Service) fetchVPPAppMetadata(ctx context.Context, token *fleet.VPPTokenDB, adamID string) (map[fleet.InstallableDevicePlatform]fleet.VPPApp, error) {
	if token == nil {
		return nil, ctxerr.New(ctx, "no VPP token selected")
	}
	if adamID == "" {
		return nil, fleet.NewInvalidArgumentError("app_store_id", "app_store_id is required")
	}
	assets, err := vpp.GetAssets(ctx, token.Token, &vpp.AssetFilter{AdamID: adamID})
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "getting VPP asset from Apple")
	}
	found := false
	for _, asset := range assets {
		if asset.AdamID == adamID {
			found = true
			break
		}
	}
	if !found {
		return nil, fleet.NewInvalidArgumentError("app_store_id", fmt.Sprintf("Couldn't add software. %q isn't available in Apple Business or Play Store. Please purchase a license in Apple Business or find the app in Play Store and try again.", adamID)).WithStatus(http.StatusUnprocessableEntity)
	}
	cfg, err := svc.vppMetadataConfig(ctx)
	if err != nil {
		return nil, err
	}
	meta, err := apple_apps.GetMetadata([]string{adamID}, token.CountryCode, token.Token, cfg)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "getting VPP app metadata from Apple")
	}
	m, ok := meta[adamID]
	if !ok {
		return nil, fleet.NewInvalidArgumentError("app_store_id", "Apple did not return metadata for this app.").WithStatus(http.StatusUnprocessableEntity)
	}
	return apple_apps.ToVPPApps(m), nil
}

// translateSoftwareCategoryNames maps legacy category names (without emoji)
// to their stored display names, preserving nil to keep PATCH clear-vs-keep
// semantics intact.
func translateSoftwareCategoryNames(names []string) []string {
	if names == nil {
		return nil
	}
	return fleet.TranslateLegacySoftwareCategoryNames(names)
}

func (svc *Service) vppCategoryIDs(ctx context.Context, teamID *uint, names []string) ([]uint, error) {
	if names == nil {
		return nil, nil
	}
	if len(names) == 0 {
		return []uint{}, nil
	}
	names = fleet.TranslateLegacySoftwareCategoryNames(names)
	byName, err := svc.ds.GetSoftwareCategoryNameToIDMap(ctx, ptr.ValOrZero(teamID), names)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get software category IDs")
	}
	ids := make([]uint, 0, len(names))
	seen := map[uint]struct{}{}
	for _, name := range names {
		id, ok := byName[name]
		if !ok {
			// Unknown category names are silently ignored, matching the software
			// installer update behavior and keeping GitOps payloads forward-compatible.
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids, nil
}

// decodeVPPConfiguration decodes the API's managed app configuration value.
// The API sends Apple plists as a JSON string and Android policies as a JSON
// object. macOS/unsupported platforms silently discard configuration.
func decodeVPPConfiguration(platform fleet.InstallableDevicePlatform, raw json.RawMessage) (cfg []byte, provided bool, err error) {
	if len(raw) == 0 {
		return nil, false, nil
	}
	if string(raw) == "null" {
		return []byte{}, true, nil
	}
	if !platform.SupportsManagedAppConfiguration() {
		if platform == fleet.AndroidPlatform {
			if !json.Valid(raw) {
				return nil, true, fleet.NewInvalidArgumentError("configuration", "The configuration must be valid JSON.").WithStatus(http.StatusUnprocessableEntity)
			}
			return append([]byte(nil), raw...), true, nil
		}
		return nil, true, nil
	}
	var asString string
	if err := json.Unmarshal(raw, &asString); err != nil {
		return nil, true, fleet.NewInvalidArgumentError("configuration", "The configuration must be a JSON string containing an XML plist.").WithStatus(http.StatusUnprocessableEntity)
	}
	cfg = []byte(asString)
	if err := fleet.ValidateAppleAppConfiguration(cfg); err != nil {
		return nil, true, err
	}
	return cfg, true, nil
}

// validateVPPConfigVitalRefs verifies that $FLEET_HOST_VITAL_<id> references in
// a decoded managed app configuration point to existing custom host vitals.
func (svc *Service) validateVPPConfigVitalRefs(ctx context.Context, platform fleet.InstallableDevicePlatform, cfg []byte) error {
	if len(cfg) == 0 || !platform.SupportsManagedAppConfiguration() {
		return nil
	}
	if err := svc.ds.ValidateReferencedCustomHostVitals(ctx, []string{string(cfg)}); err != nil {
		if fleet.IsInvalidReferencedCustomHostVitalsError(err) {
			return fleet.NewInvalidArgumentError("configuration", err.Error())
		}
		return ctxerr.Wrap(ctx, err, "validating referenced custom host vitals")
	}
	return nil
}

func (svc *Service) vppTeamName(ctx context.Context, teamID *uint) (*string, error) {
	if teamID == nil || *teamID == 0 {
		return nil, nil
	}
	tm, err := svc.ds.TeamLite(ctx, *teamID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get fleet name")
	}
	return &tm.Name, nil
}

func activityLabelsFromScope(scope *fleet.LabelIdentsWithScope) (includeAny, excludeAny, includeAll []fleet.ActivitySoftwareLabel) {
	if scope == nil {
		return nil, nil, nil
	}
	names := make([]string, 0, len(scope.ByName))
	for name := range scope.ByName {
		names = append(names, name)
	}
	sort.Strings(names)
	labels := make([]fleet.ActivitySoftwareLabel, 0, len(names))
	for _, name := range names {
		l := scope.ByName[name]
		labels = append(labels, fleet.ActivitySoftwareLabel{Name: l.LabelName, ID: l.LabelID})
	}
	switch scope.LabelScope {
	case fleet.LabelScopeIncludeAny:
		includeAny = labels
	case fleet.LabelScopeExcludeAny:
		excludeAny = labels
	case fleet.LabelScopeIncludeAll:
		includeAll = labels
	}
	return includeAny, excludeAny, includeAll
}

func activityTokenFromDatabase(token *fleet.VPPTokenDB) *fleet.ActivityVPPToken {
	if token == nil {
		return nil
	}
	return &fleet.ActivityVPPToken{ID: token.ID, Location: token.Location, CountryCode: token.CountryCode}
}

// vppVersionName returns the stored/default version name.
func vppVersionName(name string) string {
	if name == "" {
		return fleet.DefaultAppStoreAppVersionName
	}
	return name
}

func (svc *Service) validateVPPConfigString(s string) error {
	if len(s) > fleet.MaxAppStoreAppVersionNameLength {
		return fleet.NewInvalidArgumentError("name", fmt.Sprintf("Version name can't be longer than %d characters.", fleet.MaxAppStoreAppVersionNameLength)).WithStatus(http.StatusUnprocessableEntity)
	}
	return nil
}

func vppTokenExpired(tok *fleet.VPPTokenDB) bool {
	return tok != nil && !tok.RenewDate.IsZero() && tok.RenewDate.Before(time.Now())
}
