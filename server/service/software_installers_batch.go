package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Heretek-AI/noosphere/pkg/file"
	"github.com/Heretek-AI/noosphere/pkg/fleethttp"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	maintained_apps "github.com/Heretek-AI/noosphere/server/mdm/maintainedapps"
	"github.com/Heretek-AI/noosphere/server/ptr"
	"github.com/google/uuid"
)

const maxBatchSoftwareURLLength = 4000

func (svc *Service) setBatchStatus(ctx context.Context, requestUUID, value string) {
	if svc.keyValueStore != nil {
		_ = svc.keyValueStore.Set(ctx, requestUUID, value, time.Hour)
	}
}

func (svc *Service) setBatchProgress(ctx context.Context, requestUUID string, index int, status fleet.SoftwarePackageDownloadStatus) {
	if svc.keyValueStore != nil {
		_ = svc.keyValueStore.Set(ctx, requestUUID+":"+strconv.Itoa(index)+":"+string(status), "1", time.Hour)
	}
}

// BatchSetSoftwareInstallers applies the software (and App Store) configuration
// for a fleet. Downloads and manifest lookups happen asynchronously; request
// shape errors are returned synchronously.
func (svc *Service) BatchSetSoftwareInstallers(ctx context.Context, tmName string, payloads []*fleet.SoftwareInstallerPayload, dryRun bool) (string, error) {
	var teamID *uint
	if tmName != "" {
		tm, err := svc.ds.TeamByName(ctx, tmName)
		if err != nil {
			svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
			return "", ctxerr.Wrap(ctx, err, "get fleet for software batch")
		}
		id := tm.ID
		teamID = &id
	}
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return "", err
	}
	if dryRun && len(payloads) == 0 {
		pending, err := svc.ds.GetSoftwareInstallersPendingDeletion(ctx, teamID, nil)
		if err != nil {
			svc.authz.SkipAuthorization(ctx)
			return "", ctxerr.Wrap(ctx, err, "get software installers pending deletion")
		}
		if len(pending) == 0 {
			return "", nil
		}
	}
	if err := svc.validateBatchSoftwarePayloads(ctx, teamID, payloads, dryRun); err != nil {
		return "", err
	}

	requestUUID := uuid.NewString()
	if svc.keyValueStore != nil {
		if err := svc.keyValueStore.Set(ctx, requestUUID, fleet.BatchSetSoftwareInstallersStatusProcessing, time.Hour); err != nil {
			return "", ctxerr.Wrap(ctx, err, "set batch status")
		}
	}

	workerCtx := context.WithoutCancel(ctx)
	go svc.processSoftwareInstallersBatch(workerCtx, requestUUID, tmName, teamID, payloads, dryRun)
	return requestUUID, nil
}

func (svc *Service) validateBatchSoftwarePayloads(ctx context.Context, teamID *uint, payloads []*fleet.SoftwareInstallerPayload, dryRun bool) error {
	for _, p := range payloads {
		if p == nil {
			continue
		}
		if p.URL != "" && !strings.HasPrefix(p.URL, "script://") {
			u, err := url.Parse(p.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(p.URL) > maxBatchSoftwareURLLength {
				return fleet.NewInvalidArgumentError("software.url", fmt.Sprintf("Couldn't edit software. The URL %q is invalid.", p.URL))
			}
		}
		if p.URL == "" && p.SHA256 == "" && (p.Slug == nil || *p.Slug == "") {
			return fleet.NewInvalidArgumentError("software", "Couldn't edit software. One or more software packages is missing url or hash_sha256 fields.")
		}
		for _, cat := range p.Categories.Value {
			if utf8.RuneCountInString(cat) > fleet.SoftwareCategoryNameMaxLength {
				return fleet.NewInvalidArgumentError("name", fmt.Sprintf("name must be at most %d characters", fleet.SoftwareCategoryNameMaxLength))
			}
		}
		if _, err := svc.labelsScopeForSoftware(ctx, teamID, p.LabelsIncludeAny, p.LabelsExcludeAny, p.LabelsIncludeAll); err != nil {
			return fleet.NewInvalidArgumentError("software", err.Error()).WithStatus(http.StatusBadRequest)
		}
		scripts := []string{p.InstallScript, p.PostInstallScript, p.UninstallScript}
		for _, script := range scripts {
			if err := fleet.ValidateFleetVariablesInScript(script); err != nil {
				return err
			}
		}
		if !dryRun {
			for _, script := range scripts {
				if script == "" {
					continue
				}
				if err := fleet.ValidateEmbeddedSecretsAndCustomHostVitals(ctx, svc.ds, []string{script}); err != nil {
					return fleet.NewInvalidArgumentError("script", err.Error())
				}
			}
		}
	}
	return nil
}

type batchProgressEntry struct {
	name   string
	status fleet.SoftwarePackageDownloadStatus
}

func (svc *Service) processSoftwareInstallersBatch(
	ctx context.Context,
	requestUUID string,
	teamName string,
	teamID *uint,
	payloads []*fleet.SoftwareInstallerPayload,
	dryRun bool,
) {
	fail := func(err error) {
		svc.setBatchStatus(ctx, requestUUID, fleet.BatchSetSoftwareInstallersStatusFailed+":"+err.Error())
	}
	if svc.softwareInstallStore == nil {
		fail(ctxerr.New(ctx, "software installer store is not configured"))
		return
	}
	// Fail before downloading anything if a hash-only package has no stored
	// bytes to reuse; a failed batch must not leave partial downloads behind.
	for _, p := range payloads {
		if p == nil || p.URL != "" || p.SHA256 == "" || (p.Slug != nil && *p.Slug != "") {
			continue
		}
		existing, err := svc.findReusableBatchInstaller(ctx, teamID, p.SHA256, "")
		if err != nil {
			fail(err)
			return
		}
		if existing == nil {
			fail(fmt.Errorf("package not found with hash %s", p.SHA256))
			return
		}
		exists, err := svc.softwareInstallStore.Exists(ctx, existing.StorageID)
		if err != nil {
			fail(ctxerr.Wrap(ctx, err, "check installer store"))
			return
		}
		if !exists {
			fail(fmt.Errorf("package not found with hash %s", p.SHA256))
			return
		}
	}

	var batchSlugs []string
	for _, p := range payloads {
		if p != nil && p.Slug != nil && *p.Slug != "" {
			batchSlugs = append(batchSlugs, *p.Slug)
		}
	}
	progress := make([]batchProgressEntry, len(payloads))
	uploads := make([]*fleet.UploadSoftwareInstallerPayload, 0, len(payloads))
	resultCategories := make([]string, 0)
	seenCategories := map[string]struct{}{}
	for i, p := range payloads {
		if p == nil {
			continue
		}
		upload, progressName, status, cats, err := svc.prepareBatchSoftwareUpload(ctx, teamID, p, i, progress, batchSlugs)
		if err != nil {
			fail(err)
			return
		}
		progress[i] = batchProgressEntry{name: progressName, status: status}
		for _, cat := range cats {
			exists := false
			for _, existing := range resultCategories {
				if (fleet.SoftwareCategoryReferenceMatches(cat, existing) && fleet.SoftwareCategoryReferenceMatches(existing, cat)) || fleet.SoftwareCategoryNamesEqual(existing, cat) {
					exists = true
					break
				}
			}
			if exists {
				continue
			}
			seenCategories[cat] = struct{}{}
			resultCategories = append(resultCategories, cat)
		}
		uploads = append(uploads, upload)
	}

	groupsByTitle := make(map[string][]*fleet.UploadSoftwareInstallerPayload)
	for _, up := range uploads {
		key := up.Source + "\x00" + up.UniqueIdentifier()
		groupsByTitle[key] = append(groupsByTitle[key], up)
	}
	for _, group := range groupsByTitle {
		if err := fleet.ValidateTitlePackages(group, teamName); err != nil {
			fail(err)
			return
		}
	}

	incoming := make([]fleet.SoftwareTitleIdentifier, 0, len(uploads))
	for _, up := range uploads {
		incoming = append(incoming, fleet.SoftwareTitleIdentifier{
			UniqueIdentifier: up.UniqueIdentifier(),
			Source:           up.Source,
		})
	}
	deleted, err := svc.ds.GetSoftwareInstallersPendingDeletion(ctx, teamID, incoming)
	if err != nil {
		fail(ctxerr.Wrap(ctx, err, "get software installers pending deletion"))
		return
	}
	if len(deleted) > 0 {
		// A title the payload attaches to by name is not being deleted even when
		// its unique identifier differs from the incoming identifier.
		keptTitleIDs := map[uint]struct{}{}
		for _, up := range uploads {
			titleID, err := svc.ds.GetExistingSoftwareInstallerTitleID(ctx, up)
			if err == nil {
				keptTitleIDs[titleID] = struct{}{}
			} else if !fleet.IsNotFound(err) {
				fail(ctxerr.Wrap(ctx, err, "get existing software title"))
				return
			}
		}
		if len(keptTitleIDs) > 0 {
			filtered := deleted[:0]
			for _, d := range deleted {
				if _, keep := keptTitleIDs[d.TitleID]; !keep {
					filtered = append(filtered, d)
				}
			}
			deleted = filtered
		}
	}

	if !dryRun {
		modifiedInstallerIDs, err := svc.ds.BatchSetSoftwareInstallers(ctx, teamID, uploads)
		if err != nil {
			fail(err)
			return
		}
		if err := svc.applyBatchSetupExperienceCrossInstallers(ctx, teamID, uploads); err != nil {
			fail(err)
			return
		}
		if svc.installAttemptCounter != nil && len(modifiedInstallerIDs) > 0 {
			if err := svc.installAttemptCounter.ResetInstallerAttempts(ctx, modifiedInstallerIDs); err != nil && svc.logger != nil {
				svc.logger.WarnContext(ctx, "failed to reset software install attempts for batch update", "err", err)
			}
		}
	}

	var teamIDValue uint
	if teamID != nil {
		teamIDValue = *teamID
	}
	packages, err := svc.ds.GetSoftwareInstallers(ctx, teamIDValue)
	if err != nil {
		fail(ctxerr.Wrap(ctx, err, "get software installers after batch"))
		return
	}
	downloadProgress := make([]fleet.SoftwarePackageDownloadProgress, len(progress))
	for i, p := range progress {
		downloadProgress[i] = fleet.SoftwarePackageDownloadProgress{Name: p.name, Status: p.status}
	}
	result := &fleet.BatchSetSoftwareInstallersResult{
		Status:           fleet.BatchSetSoftwareInstallersStatusCompleted,
		Packages:         packages,
		DeletedPackages:  deleted,
		Categories:       resultCategories,
		DownloadProgress: downloadProgress,
	}
	if payload, err := json.Marshal(result); err == nil && svc.keyValueStore != nil {
		_ = svc.keyValueStore.Set(ctx, requestUUID+":result", string(payload), time.Hour)
	}
	svc.setBatchStatus(ctx, requestUUID, fleet.BatchSetSoftwareInstallersStatusCompleted)
}

func batchURLBaseName(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	base := path.Base(u.Path)
	if base == "." || base == "/" {
		return ""
	}
	return base
}

func (svc *Service) prepareBatchSoftwareUpload(
	ctx context.Context,
	teamID *uint,
	p *fleet.SoftwareInstallerPayload,
	index int,
	progress []batchProgressEntry,
	batchSlugs []string,
) (*fleet.UploadSoftwareInstallerPayload, string, fleet.SoftwarePackageDownloadStatus, []string, error) {
	up := &fleet.UploadSoftwareInstallerPayload{
		TeamID:                teamID,
		URL:                   p.URL,
		InstallScript:         p.InstallScript,
		PreInstallQuery:       p.PreInstallQuery,
		PostInstallScript:     p.PostInstallScript,
		UninstallScript:       p.UninstallScript,
		SelfService:           p.SelfService,
		DisplayName:           p.DisplayName,
		InstallDuringSetup:    p.InstallDuringSetup,
		LabelsIncludeAny:      p.LabelsIncludeAny,
		LabelsExcludeAny:      p.LabelsExcludeAny,
		LabelsIncludeAll:      p.LabelsIncludeAll,
		InstallScriptEdited:   p.InstallScript != "",
		UninstallScriptEdited: p.UninstallScript != "",
		Configuration:         p.Configuration,
		RollbackVersion:       p.RollbackVersion,
	}
	if user := userFromContext(ctx); user != nil {
		up.UserID = user.ID
	}
	labelsScope, err := svc.labelsScopeForSoftware(ctx, teamID, p.LabelsIncludeAny, p.LabelsExcludeAny, p.LabelsIncludeAll)
	if err != nil {
		return nil, "", "", nil, fleet.NewInvalidArgumentError("software", err.Error()).WithStatus(http.StatusBadRequest)
	}
	up.ValidatedLabels = labelsScope

	progressName := batchURLBaseName(p.URL)
	var cats []string
	status := fleet.SoftwarePackageDownloadSkipped

	if p.Slug != nil && *p.Slug != "" {
		upload, err := svc.prepareFMAUpload(ctx, teamID, p, up, batchSlugs)
		if err != nil {
			return nil, "", "", nil, err
		}
		up = upload
		if progressName == "" {
			progressName = up.Filename
		}
		if up.FMAVersionCached || up.InstallerFile == nil {
			status = fleet.SoftwarePackageDownloadSkipped
		} else {
			status = fleet.SoftwarePackageDownloadFinished
		}
		cats, err = svc.assignBatchCategories(ctx, teamID, p, up, up.Categories)
		if err != nil {
			return nil, "", "", nil, err
		}
		if err := applyBatchSetupExperiencePlatforms(p, up); err != nil {
			return nil, "", "", nil, err
		}
		return up, progressName, status, cats, nil
	}

	if strings.HasPrefix(p.URL, "script://") {
		if err := svc.prepareBatchScriptUpload(ctx, p, up); err != nil {
			return nil, "", "", nil, err
		}
		if err := svc.finalizeSoftwareInstallerPayload(ctx, up); err != nil {
			return nil, "", "", nil, err
		}
		if err := applyBatchSetupExperiencePlatforms(p, up); err != nil {
			return nil, "", "", nil, err
		}
		cats, err = svc.assignBatchCategories(ctx, teamID, p, up, nil)
		if err != nil {
			return nil, "", "", nil, err
		}
		if progressName == "" {
			progressName = up.Filename
		}
		return up, progressName, fleet.SoftwarePackageDownloadSkipped, cats, nil
	}

	// Custom package: first try reusing bytes we already have by hash.
	reused := false
	if (p.URL == "" || p.SHA256 != "") && !p.AlwaysDownload {
		existing, err := svc.findReusableBatchInstaller(ctx, teamID, p.SHA256, p.URL)
		if err != nil {
			return nil, "", "", nil, err
		}
		if existing != nil {
			exists, err := svc.softwareInstallStore.Exists(ctx, existing.StorageID)
			if err != nil {
				return nil, "", "", nil, ctxerr.Wrap(ctx, err, "check installer store")
			}
			if exists {
				up, err = svc.applyExistingInstallerToUpload(ctx, teamID, p, up, existing)
				if err != nil {
					return nil, "", "", nil, err
				}
				reused = true
				status = fleet.SoftwarePackageDownloadSkipped
				if progressName == "" {
					progressName = up.Filename
				}
			} else if p.URL == "" {
				return nil, "", "", nil, fmt.Errorf("package not found with hash %s", p.SHA256)
			}
		} else if p.URL == "" {
			return nil, "", "", nil, fmt.Errorf("package not found with hash %s", p.SHA256)
		}
	}
	if !reused {
		downloadStatus, err := svc.downloadBatchInstaller(ctx, teamID, p, up, progressName)
		if err != nil {
			return nil, "", "", nil, err
		}
		status = downloadStatus
		if progressName == "" {
			progressName = up.Filename
		}
	}
	if err := svc.finalizeSoftwareInstallerPayload(ctx, up); err != nil {
		return nil, "", "", nil, err
	}
	if err := applyBatchSetupExperiencePlatforms(p, up); err != nil {
		return nil, "", "", nil, err
	}
	cats, err = svc.assignBatchCategories(ctx, teamID, p, up, nil)
	if err != nil {
		return nil, "", "", nil, err
	}
	return up, progressName, status, cats, nil
}

// prepareBatchScriptUpload handles GitOps script packages, which reference their
// contents by a script://<filename> placeholder URL instead of a real download.
func (svc *Service) prepareBatchScriptUpload(ctx context.Context, p *fleet.SoftwareInstallerPayload, up *fleet.UploadSoftwareInstallerPayload) error {
	filename := strings.TrimPrefix(p.URL, "script://")
	if filename == "" {
		return fleet.NewInvalidArgumentError("software.url", "Couldn't edit software. Enter a valid script filename.").WithStatus(http.StatusBadRequest)
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(filename)), ".")
	if !fleet.IsScriptPackage(ext) {
		return fleet.NewInvalidArgumentError("software.url", fmt.Sprintf("Couldn't edit software. Unsupported script package %q.", filename)).WithStatus(http.StatusBadRequest)
	}
	contents := p.InstallScript
	hash := sha256.Sum256([]byte(contents))
	sha := hex.EncodeToString(hash[:])
	if p.SHA256 != "" && !strings.EqualFold(p.SHA256, sha) {
		return fleet.NewInvalidArgumentError("software.sha256", fmt.Sprintf("downloaded installer hash does not match provided hash for installer with url %s", p.URL)).WithStatus(http.StatusBadRequest)
	}
	if svc.softwareInstallStore == nil {
		return ctxerr.New(ctx, "software installer store is not configured")
	}
	exists, err := svc.softwareInstallStore.Exists(ctx, sha)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "check installer store")
	}
	if !exists {
		if err := svc.softwareInstallStore.Put(ctx, sha, bytes.NewReader([]byte(contents))); err != nil {
			return ctxerr.Wrap(ctx, err, "store installer")
		}
	}
	up.URL = ""
	up.StorageID = sha
	up.Filename = filename
	up.InstallScript = contents
	if err := applyExtractedInstallerMetadata(up, &file.InstallerMetadata{
		Name:      strings.TrimSuffix(filename, filepath.Ext(filename)),
		Extension: ext,
	}); err != nil {
		return err
	}
	return nil
}

func applyBatchSetupExperiencePlatforms(p *fleet.SoftwareInstallerPayload, up *fleet.UploadSoftwareInstallerPayload) error {
	if p == nil || p.SetupExperiencePlatforms == nil {
		return nil
	}
	allowed := fleet.AllowedSetupExperiencePlatforms(up.Extension, up.Platform)
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, platform := range allowed {
		allowedSet[platform] = struct{}{}
	}
	var cross []string
	nativeSelected := false
	for _, platform := range *p.SetupExperiencePlatforms {
		platform = fleet.CanonicalPlatform(platform)
		if _, ok := allowedSet[platform]; !ok {
			return fleet.NewInvalidArgumentError(
				"setup_experience_platform",
				fmt.Sprintf(`platform %q is not a valid "setup_experience_platform" value for a .%s package`, platform, up.Extension),
			)
		}
		if platform == up.Platform {
			nativeSelected = true
		} else {
			cross = append(cross, platform)
		}
	}
	up.InstallDuringSetup = ptr.Bool(nativeSelected)
	up.SetupExperiencePlatforms = &cross
	return nil
}

func (svc *Service) applyBatchSetupExperienceCrossInstallers(ctx context.Context, teamID *uint, uploads []*fleet.UploadSoftwareInstallerPayload) error {
	for _, up := range uploads {
		if up == nil || up.SetupExperiencePlatforms == nil {
			continue
		}
		titleID, err := svc.ds.GetExistingSoftwareInstallerTitleID(ctx, up)
		if err != nil {
			return ctxerr.Wrapf(ctx, err, "resolve title for setup experience platforms of %q", up.Filename)
		}
		pkgs, err := svc.ds.GetSoftwarePackagesByTeamAndTitleID(ctx, teamID, titleID)
		if err != nil {
			return ctxerr.Wrapf(ctx, err, "list packages for setup experience platforms of %q", up.Filename)
		}
		var pkg *fleet.SoftwareInstaller
		for _, candidate := range pkgs {
			if candidate.StorageID == up.StorageID && candidate.Name == up.Filename {
				pkg = candidate
				break
			}
		}
		if pkg == nil && len(pkgs) == 1 {
			pkg = pkgs[0]
		}
		if pkg == nil {
			return fmt.Errorf("could not find installer %q to apply setup experience platforms", up.Filename)
		}
		teamFleetID := uint(0)
		if teamID != nil {
			teamFleetID = *teamID
		}
		if err := svc.ds.SetSetupExperienceCrossInstallersForInstaller(ctx, pkg.InstallerID, teamFleetID, *up.SetupExperiencePlatforms); err != nil {
			return ctxerr.Wrap(ctx, err, "set setup experience cross-platform installers")
		}
	}
	return nil
}

func (svc *Service) canReadInstallerTeam(ctx context.Context, teamID *uint) bool {
	if teamID == nil || *teamID == 0 {
		return true
	}
	return svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamID}, fleet.ActionRead) == nil
}

func (svc *Service) findReusableBatchInstaller(ctx context.Context, teamID *uint, sha, rawURL string) (*fleet.ExistingSoftwareInstaller, error) {
	if sha == "" {
		return nil, nil
	}
	byTeam, err := svc.ds.GetTeamsWithInstallerByHash(ctx, sha, rawURL)
	if err != nil {
		return nil, err
	}
	if len(byTeam) == 0 {
		return nil, nil
	}
	var targetKey uint
	if teamID != nil {
		targetKey = *teamID
	}
	order := []uint{targetKey}
	for k := range byTeam {
		if k != targetKey {
			order = append(order, k)
		}
	}
	for _, k := range order {
		rows := byTeam[k]
		if len(rows) == 0 {
			continue
		}
		var rowTeam *uint
		if k != 0 {
			rid := k
			rowTeam = &rid
		}
		if k != targetKey && !svc.canReadInstallerTeam(ctx, rowTeam) {
			continue
		}
		return rows[0], nil
	}
	return nil, nil
}

func (svc *Service) loadExistingInstallerFull(ctx context.Context, existing *fleet.ExistingSoftwareInstaller) (*fleet.SoftwareInstaller, error) {
	meta, err := svc.ds.GetSoftwareInstallerMetadataByID(ctx, existing.InstallerID)
	if err != nil {
		return nil, err
	}
	if meta.TitleID == nil {
		return nil, errors.New("existing installer has no software title")
	}
	return svc.ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, existing.TeamID, *meta.TitleID, existing.InstallerID, true)
}

func (svc *Service) applyExistingInstallerToUpload(
	ctx context.Context,
	teamID *uint,
	p *fleet.SoftwareInstallerPayload,
	up *fleet.UploadSoftwareInstallerPayload,
	existing *fleet.ExistingSoftwareInstaller,
) (*fleet.UploadSoftwareInstallerPayload, error) {
	full, err := svc.loadExistingInstallerFull(ctx, existing)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "load existing software installer")
	}
	up.StorageID = existing.StorageID
	up.HTTPETag = existing.HTTPETag
	up.Filename = existing.Filename
	up.Extension = existing.Extension
	up.Version = existing.Version
	up.Platform = existing.Platform
	up.Source = existing.Source
	up.UpgradeCode = existing.UpgradeCode
	up.PackageIDs = existing.PackageIDs
	if existing.BundleIdentifier != nil {
		up.BundleIdentifier = *existing.BundleIdentifier
	}
	up.Title = existing.Title
	if p.URL == "" {
		up.URL = ""
	}
	if existing.Extension != "exe" {
		if up.InstallScript == "" {
			up.InstallScript = full.InstallScript
			up.InstallScriptEdited = full.InstallScriptEdited
		}
		if up.UninstallScript == "" {
			up.UninstallScript = full.UninstallScript
			up.UninstallScriptEdited = full.UninstallScriptEdited
		}
	}
	if up.PostInstallScript == "" {
		up.PostInstallScript = full.PostInstallScript
	}
	return up, nil
}

func waitBatchRetry(ctx context.Context) error {
	timer := time.NewTimer(fleet.BatchSoftwareInstallerRetryInterval())
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (svc *Service) downloadBatchInstaller(
	ctx context.Context,
	teamID *uint,
	p *fleet.SoftwareInstallerPayload,
	up *fleet.UploadSoftwareInstallerPayload,
	progressName string,
) (fleet.SoftwarePackageDownloadStatus, error) {
	// Find an existing installer for the same URL to support conditional GETs.
	teamExisting, err := svc.ds.GetInstallerByTeamAndURL(ctx, teamID, p.URL)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "look up installer by URL")
	}
	base := teamExisting
	if base == nil {
		cross, err := svc.ds.GetInstallerByTeamAndURL(ctx, nil, p.URL)
		if err != nil {
			return "", ctxerr.Wrap(ctx, err, "look up installer by URL across fleets")
		}
		if cross != nil && svc.canReadInstallerTeam(ctx, cross.TeamID) {
			base = cross
		}
	}
	ifNameMatch := ""
	if base != nil && base.HTTPETag != nil && *base.HTTPETag != "" && !p.AlwaysDownload && base.StorageID != "" {
		if ok, err := svc.softwareInstallStore.Exists(ctx, base.StorageID); err == nil && ok {
			ifNameMatch = *base.HTTPETag
		}
	}

	client := fleethttp.NewClient(fleethttp.WithTimeout(5 * time.Minute))
	var resp *http.Response
	var lastDownloadErr error
	for attempt := 1; attempt <= fleet.BatchDownloadMaxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
		if err != nil {
			return "", ctxerr.Wrapf(ctx, err, "create request for %s", p.URL)
		}
		if ifNameMatch != "" {
			req.Header.Set("If-None-Match", ifNameMatch)
		}
		resp, err = client.Do(req)
		if err != nil {
			lastDownloadErr = err
		} else if resp.StatusCode == http.StatusNotModified && base != nil {
			break
		} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			break
		} else {
			statusCode := resp.StatusCode
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			resp = nil
			lastDownloadErr = fmt.Errorf("validation failed: software.url URL (%q) returned %q. Please make sure that URLs are reachable from your Fleet server.", p.URL, http.StatusText(statusCode))
			if statusCode < 500 && statusCode != http.StatusTooManyRequests {
				return "", lastDownloadErr
			}
		}
		if attempt < fleet.BatchDownloadMaxRetries {
			if err := waitBatchRetry(ctx); err != nil {
				return "", ctxerr.Wrap(ctx, err, "wait to retry installer download")
			}
		}
	}
	if resp == nil {
		if lastDownloadErr != nil {
			return "", lastDownloadErr
		}
		return "", fmt.Errorf("download installer from %s failed", p.URL)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && base != nil {
		up, err = svc.applyExistingInstallerToUpload(ctx, teamID, p, up, base)
		if err != nil {
			return "", err
		}
		if err := svc.finalizeSoftwareInstallerPayload(ctx, up); err != nil {
			return "", err
		}
		if progressName == "" {
			progressName = up.Filename
		}
		return fleet.SoftwarePackageDownloadSkipped, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("validation failed: software.url URL (%q) returned %q. Please make sure that URLs are reachable from your Fleet server.", p.URL, http.StatusText(resp.StatusCode))
	}

	filename := maintained_apps.FilenameFromResponse(resp)
	if filename == "" {
		filename = batchURLBaseName(p.URL)
	}
	tfr, err := fleet.NewTempFileReader(resp.Body, nil)
	if err != nil {
		return "", ctxerr.Wrapf(ctx, err, "read installer from %s", p.URL)
	}
	defer tfr.Close()
	sha, err := file.SHA256FromTempFileReader(tfr)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "hash installer")
	}
	if p.SHA256 != "" && sha != p.SHA256 {
		return "", fmt.Errorf("downloaded installer hash does not match provided hash for installer with url %s", p.URL)
	}
	exists, err := svc.softwareInstallStore.Exists(ctx, sha)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "check installer store")
	}
	if !exists {
		var putErr error
		for attempt := 1; attempt <= fleet.BatchUploadMaxRetries; attempt++ {
			if err := tfr.Rewind(); err != nil {
				putErr = err
				break
			}
			putErr = svc.softwareInstallStore.Put(ctx, sha, tfr)
			if putErr == nil {
				break
			}
			if attempt < fleet.BatchUploadMaxRetries {
				if err := waitBatchRetry(ctx); err != nil {
					return "", ctxerr.Wrap(ctx, err, "wait to retry installer upload")
				}
			}
		}
		if putErr != nil {
			return "", ctxerr.Wrap(ctx, putErr, "store installer")
		}
		if err := tfr.Rewind(); err != nil {
			return "", ctxerr.Wrap(ctx, err, "rewind installer")
		}
	}
	up.StorageID = sha
	if etag := resp.Header.Get("ETag"); etag != "" {
		up.HTTPETag = &etag
	}
	up.Filename = filename

	if err := svc.extractBatchInstallerMetadata(ctx, up, tfr); err != nil {
		return "", err
	}
	if p.URL != "" && up.Filename == "" {
		up.Filename = batchURLBaseName(p.URL)
	}
	if up.Filename == "" && up.Extension != "" {
		title := up.Title
		if title == "" {
			title = "installer"
		}
		up.Filename = title + "." + up.Extension
	}
	if err := svc.finalizeSoftwareInstallerPayload(ctx, up); err != nil {
		return "", err
	}
	return fleet.SoftwarePackageDownloadFinished, nil
}

func (svc *Service) extractBatchInstallerMetadata(ctx context.Context, payload *fleet.UploadSoftwareInstallerPayload, tfr *fleet.TempFileReader) error {
	if payload.Filename != "" && strings.TrimPrefix(path.Ext(payload.Filename), ".") != "" {
		meta, err := svc.extractInstallerMetadata(ctx, payload, tfr)
		if err != nil {
			return err
		}
		// Re-read the script package contents after metadata extraction if any.
		return applyExtractedInstallerMetadata(payload, meta)
	}
	meta, err := file.ExtractInstallerMetadata(tfr)
	if err != nil {
		if errors.Is(err, file.ErrUnsupportedType) || errors.Is(err, file.ErrInvalidInstaller) || errors.Is(err, file.ErrInvalidTarball) {
			return fleet.NewInvalidArgumentError("software", "Couldn't add. The file is not a supported or valid installer.").WithStatus(http.StatusBadRequest)
		}
		return ctxerr.Wrap(ctx, err, "extract installer metadata")
	}
	if meta == nil {
		return fleet.NewInvalidArgumentError("software", "Couldn't add. The file is not a supported installer.").WithStatus(http.StatusBadRequest)
	}
	if err := tfr.Rewind(); err != nil {
		return ctxerr.Wrap(ctx, err, "rewind installer")
	}
	if meta.Extension == "" {
		return fleet.NewInvalidArgumentError("software", "Couldn't add. Unsupported installer file type.").WithStatus(http.StatusBadRequest)
	}
	if payload.Filename == "" {
		payload.Filename = meta.Name + "." + meta.Extension
	}
	return applyExtractedInstallerMetadata(payload, meta)
}

func (svc *Service) prepareFMAUpload(
	ctx context.Context,
	teamID *uint,
	p *fleet.SoftwareInstallerPayload,
	up *fleet.UploadSoftwareInstallerPayload,
	batchSlugs []string,
) (*fleet.UploadSoftwareInstallerPayload, error) {
	slug := *p.Slug
	lookupTeamID := teamID
	if lookupTeamID == nil {
		lookupTeamID = new(uint)
	}
	app, err := svc.ds.GetMaintainedAppBySlug(ctx, slug, lookupTeamID)
	if err != nil {
		return nil, ctxerr.Wrapf(ctx, err, "get maintained app %q", slug)
	}
	bundleIdentifier, err := maintained_apps.InstallerBundleIdentifier(ctx, svc.ds, app, teamID, batchSlugs)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "resolve maintained app bundle identifier")
	}
	applyBundleIdentifier := func(u *fleet.UploadSoftwareInstallerPayload, err error) (*fleet.UploadSoftwareInstallerPayload, error) {
		if err != nil {
			return nil, err
		}
		if u != nil && app.Platform != string(fleet.WindowsPlatform) {
			u.BundleIdentifier = bundleIdentifier
		}
		return u, nil
	}

	// Resolve a cached version for a pin without asking the manifest. A literal
	// pin can be served from cache even when the manifest no longer publishes it
	// (for example a rollback after a newer release).
	cachedForPin := func(pin string) (*fleet.UploadSoftwareInstallerPayload, error) {
		if app.TitleID == nil {
			return nil, nil
		}
		versions, err := svc.ds.GetFleetMaintainedVersionsByTitleID(ctx, teamID, *app.TitleID)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "list cached FMA versions")
		}
		var chosen string
		for _, v := range versions {
			if fmaVersionMatchesPin(v.Version, pin) {
				if chosen == "" || batchVersionGreater(v.Version, chosen) {
					chosen = v.Version
				}
			}
		}
		if chosen == "" {
			return nil, nil
		}
		c, err := svc.ds.GetCachedFMAInstallerMetadata(ctx, teamID, app.ID, chosen)
		if err != nil {
			if fleet.IsNotFound(err) {
				return nil, nil
			}
			return nil, ctxerr.Wrap(ctx, err, "get cached FMA metadata")
		}
		exists, err := svc.softwareInstallStore.Exists(ctx, c.SHA256)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check FMA installer store")
		}
		if !exists {
			return nil, nil
		}
		app.Version = c.Version
		app.Platform = c.Platform
		app.InstallerURL = c.InstallerURL
		app.SHA256 = c.SHA256
		app.InstallScript = c.InstallScript
		app.UninstallScript = c.UninstallScript
		app.AutomaticInstallQuery = c.AutomaticInstallQuery
		app.Categories = c.Categories
		app.UpgradeCode = c.UpgradeCode
		app.PatchQuery = c.PatchQuery
		app.AppOpenQuery = c.AppOpenQuery
		return applyBundleIdentifier(svc.buildFMAUploadFromCached(ctx, teamID, p, up, app, c))
	}
	if p.RollbackVersion != "" && !strings.HasPrefix(p.RollbackVersion, "^") {
		upload, err := cachedForPin(p.RollbackVersion)
		if err != nil || upload != nil {
			return upload, err
		}
	}

	hydrated, err := maintained_apps.Hydrate(ctx, app, p.RollbackVersion, teamID, svc.ds)
	if err != nil {
		if strings.HasPrefix(p.RollbackVersion, "^") {
			var badReq *fleet.BadRequestError
			if errors.As(err, &badReq) && strings.Contains(badReq.Message, "specified major version is not available") {
				upload, cachedErr := cachedForPin(p.RollbackVersion)
				if cachedErr != nil {
					return nil, cachedErr
				}
				if upload != nil {
					return upload, nil
				}
			}
		}
		return nil, err
	}
	app = hydrated
	// Another team's manifest may publish a hash we have already cached.
	if cachedVersion, storageID, err := svc.findCachedFMAVersion(ctx, teamID, app); err != nil {
		return nil, err
	} else if cachedVersion != "" {
		ok, err := svc.softwareInstallStore.Exists(ctx, storageID)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check FMA installer store")
		}
		if ok {
			c, err := svc.ds.GetCachedFMAInstallerMetadata(ctx, teamID, app.ID, cachedVersion)
			if err != nil {
				return nil, ctxerr.Wrap(ctx, err, "get cached FMA metadata")
			}
			// Rebuilds of the same version with different bytes must be downloaded.
			if app.SHA256 == "" || app.SHA256 == "no_check" || app.SHA256 == storageID {
				manifestCategories := app.Categories
				app.Version = c.Version
				app.Platform = c.Platform
				app.InstallerURL = c.InstallerURL
				app.SHA256 = c.SHA256
				app.InstallScript = c.InstallScript
				app.UninstallScript = c.UninstallScript
				app.AutomaticInstallQuery = c.AutomaticInstallQuery
				app.Categories = manifestCategories
				app.UpgradeCode = c.UpgradeCode
				app.PatchQuery = c.PatchQuery
				app.AppOpenQuery = c.AppOpenQuery
				return applyBundleIdentifier(svc.buildFMAUploadFromCached(ctx, teamID, p, up, app, c))
			}
		}
	}

	return applyBundleIdentifier(svc.downloadFMAUpload(ctx, teamID, p, up, app))
}

func batchVersionGreater(a, b string) bool {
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
			return ai > bi
		}
		return ap > bp
	}
	return false
}

func fmaVersionMatchesPin(version, pin string) bool {
	if pin == "" {
		return true
	}
	if strings.HasPrefix(pin, "^") {
		want := strings.TrimPrefix(pin, "^")
		return strings.SplitN(version, ".", 2)[0] == want
	}
	return version == pin
}

func (svc *Service) findCachedFMAVersion(ctx context.Context, teamID *uint, app *fleet.MaintainedApp) (version, storageID string, err error) {
	if app.TitleID == nil {
		return "", "", nil
	}
	versions, err := svc.ds.GetFleetMaintainedVersionsByTitleID(ctx, teamID, *app.TitleID)
	if err != nil {
		return "", "", ctxerr.Wrap(ctx, err, "list cached FMA versions")
	}
	for _, v := range versions {
		if v.Version != app.Version {
			continue
		}
		ok, storageID, err := svc.ds.HasFMAInstallerVersion(ctx, teamID, app.ID, v.Version)
		if err != nil {
			return "", "", err
		}
		if ok {
			return v.Version, storageID, nil
		}
	}
	return "", "", nil
}

func (svc *Service) buildFMAUploadFromCached(
	ctx context.Context,
	teamID *uint,
	p *fleet.SoftwareInstallerPayload,
	up *fleet.UploadSoftwareInstallerPayload,
	app *fleet.MaintainedApp,
	cached *fleet.MaintainedApp,
) (*fleet.UploadSoftwareInstallerPayload, error) {
	storageID := cached.SHA256
	meta, err := svc.ds.GetSoftwareInstallerMetadataByStorageID(ctx, storageID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get cached FMA installer metadata")
	}
	fmaID := app.ID
	up.FleetMaintainedAppID = &fmaID
	up.FMAName = app.Name
	up.StorageID = storageID
	up.Version = app.Version
	up.Platform = app.Platform
	up.Source = app.Source()
	up.Extension = meta.Extension
	if up.Extension == "" {
		up.Extension = installerExtension(app.InstallerURL, meta.Filename)
	}
	up.Filename = meta.Filename
	if up.Filename == "" {
		up.Filename = batchURLBaseName(app.InstallerURL)
	}
	up.PackageIDs = meta.PackageIDs
	up.UpgradeCode = app.UpgradeCode
	if up.UpgradeCode == "" {
		up.UpgradeCode = meta.UpgradeCode
	}
	up.BundleIdentifier = app.BundleIdentifier()
	if app.Platform == "windows" {
		up.Title = app.UniqueIdentifier
	} else {
		up.Title = app.Name
	}
	up.URL = app.InstallerURL
	up.PatchQuery = app.PatchQuery
	up.AppOpenQuery = app.AppOpenQuery
	up.FMAVersionCached = true
	if up.InstallScript == "" {
		up.InstallScript = cached.InstallScript
	} else {
		up.InstallScriptEdited = true
	}
	if up.UninstallScript == "" {
		up.UninstallScript = cached.UninstallScript
	} else {
		up.UninstallScriptEdited = true
	}
	if up.PreInstallQuery == "" {
		up.PreInstallQuery = app.AutomaticInstallQuery
	}
	up.AutomaticInstallQuery = app.AutomaticInstallQuery
	up.Categories = app.Categories
	if up.Categories == nil {
		up.Categories = cached.Categories
	}
	if err := svc.finalizeSoftwareInstallerPayload(ctx, up); err != nil {
		return nil, err
	}
	return up, nil
}

func (svc *Service) downloadFMAUpload(
	ctx context.Context,
	teamID *uint,
	p *fleet.SoftwareInstallerPayload,
	up *fleet.UploadSoftwareInstallerPayload,
	app *fleet.MaintainedApp,
) (*fleet.UploadSoftwareInstallerPayload, error) {
	client := fleethttp.NewClient(fleethttp.WithTimeout(maintainedAppInstallTimeout()))
	var (
		tfr      *fleet.TempFileReader
		filename string
		dlErr    error
	)
	for attempt := 1; attempt <= fleet.BatchDownloadMaxRetries; attempt++ {
		tfr, filename, dlErr = maintained_apps.DownloadInstaller(ctx, app.InstallerURL, client)
		if dlErr == nil {
			break
		}
		if attempt < fleet.BatchDownloadMaxRetries {
			if err := waitBatchRetry(ctx); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "wait to retry FMA installer download")
			}
		}
	}
	if dlErr != nil {
		return nil, dlErr
	}
	defer tfr.Close()
	sha, err := file.SHA256FromTempFileReader(tfr)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "hash FMA installer")
	}
	exists, err := svc.softwareInstallStore.Exists(ctx, sha)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "check installer store")
	}
	if !exists {
		var putErr error
		for attempt := 1; attempt <= fleet.BatchUploadMaxRetries; attempt++ {
			if err := tfr.Rewind(); err != nil {
				putErr = err
				break
			}
			putErr = svc.softwareInstallStore.Put(ctx, sha, tfr)
			if putErr == nil {
				break
			}
			if attempt < fleet.BatchUploadMaxRetries {
				if err := waitBatchRetry(ctx); err != nil {
					return nil, ctxerr.Wrap(ctx, err, "wait to retry FMA installer upload")
				}
			}
		}
		if putErr != nil {
			return nil, ctxerr.Wrap(ctx, putErr, "store FMA installer")
		}
		if err := tfr.Rewind(); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "rewind FMA installer")
		}
	}
	if filename == "" {
		filename = batchURLBaseName(app.InstallerURL)
	}
	ext := installerExtension(app.InstallerURL, filename)
	if up.Extension == "" {
		up.Extension = ext
	}
	if up.Filename == "" {
		up.Filename = filename
	}
	up.StorageID = sha
	fmaID := app.ID
	up.FleetMaintainedAppID = &fmaID
	up.FMAName = app.Name
	up.Version = app.Version
	up.Platform = app.Platform
	up.Source = app.Source()
	up.BundleIdentifier = app.BundleIdentifier()
	if app.Platform == "windows" {
		up.Title = app.UniqueIdentifier
	} else {
		up.Title = app.Name
	}
	up.URL = app.InstallerURL
	up.UpgradeCode = app.UpgradeCode
	up.PatchQuery = app.PatchQuery
	up.AppOpenQuery = app.AppOpenQuery
	if strings.EqualFold(app.Version, "latest") {
		if err := tfr.Rewind(); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "rewind FMA installer")
		}
		if meta, err := file.ExtractInstallerMetadata(tfr); err == nil && meta != nil {
			if meta.Version != "" {
				up.Version = meta.Version
			}
			if meta.BundleIdentifier != "" && up.BundleIdentifier == "" {
				up.BundleIdentifier = meta.BundleIdentifier
			}
			if meta.UpgradeCode != "" && up.UpgradeCode == "" {
				up.UpgradeCode = meta.UpgradeCode
			}
			if len(meta.PackageIDs) > 0 && len(up.PackageIDs) == 0 {
				up.PackageIDs = meta.PackageIDs
			}
		}
	}
	if up.InstallScript == "" {
		up.InstallScript = app.InstallScript
	} else {
		up.InstallScriptEdited = true
	}
	if up.UninstallScript == "" {
		up.UninstallScript = app.UninstallScript
	} else {
		up.UninstallScriptEdited = true
	}
	if up.PreInstallQuery == "" {
		up.PreInstallQuery = app.AutomaticInstallQuery
	}
	up.AutomaticInstallQuery = app.AutomaticInstallQuery
	up.Categories = app.Categories
	up.InstallerFile = tfr
	// Let extraction defaults apply to FMA packages as well.
	up.FMAVersionCached = false
	if err := svc.finalizeSoftwareInstallerPayload(ctx, up); err != nil {
		return nil, err
	}
	return up, nil
}

func (svc *Service) assignBatchCategories(
	ctx context.Context,
	teamID *uint,
	p *fleet.SoftwareInstallerPayload,
	up *fleet.UploadSoftwareInstallerPayload,
	defaults []string,
) ([]string, error) {
	var raw []string
	if p.Categories.Set {
		raw = p.Categories.Value
	} else if defaults != nil {
		raw = defaults
	}
	if raw == nil {
		up.CategoryIDs = nil
		up.Categories = nil
		return nil, nil
	}
	translated := fleet.TranslateLegacySoftwareCategoryNames(raw)
	deduped := make([]string, 0, len(translated))
	for _, name := range translated {
		seen := false
		for _, existing := range deduped {
			if (fleet.SoftwareCategoryReferenceMatches(name, existing) && fleet.SoftwareCategoryReferenceMatches(existing, name)) || fleet.SoftwareCategoryNamesEqual(existing, name) {
				seen = true
				break
			}
		}
		if !seen {
			deduped = append(deduped, name)
		}
	}
	ids, err := svc.vppCategoryIDs(ctx, teamID, deduped)
	if err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []uint{}
	}
	up.CategoryIDs = ids
	up.Categories = deduped
	return deduped, nil
}
