// Package fleetdbase contains functions to interact with the configured
// self-hosted fleetd base artifact store.
package fleetdbase

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"

	"github.com/Heretek-AI/noosphere/server/dev_mode"
)

type Metadata struct {
	MSIURL           string `json:"fleetd_base_msi_url"`
	MSISha256        string `json:"fleetd_base_msi_sha256"`
	PKGURL           string `json:"fleetd_base_pkg_url"`
	PKGSha256        string `json:"fleetd_base_pkg_sha256"`
	ManifestPlistURL string `json:"fleetd_base_manifest_plist_url"`
	Version          string `json:"version"`
}

func getBaseURL() string {
	if u := os.Getenv("NOOSPHERE_DOWNLOAD_BASE_URL"); u != "" {
		return u
	}
	if devURL := dev_mode.Env("FLEET_DEV_DOWNLOAD_FLEETDM_URL"); devURL != "" {
		return devURL
	}
	return ""
}

func GetMetadata() (*Metadata, error) {
	baseURL := getBaseURL()
	if baseURL == "" {
		return nil, errors.New("download base URL is not configured (set NOOSPHERE_DOWNLOAD_BASE_URL)")
	}
	rawURL := fmt.Sprintf("%s/stable/meta.json", baseURL)

	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	resp, err := http.Get(parsedURL.String())
	if err != nil {
		return nil, fmt.Errorf("failed to fetch metadata: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	var meta Metadata
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &meta, nil
}

func GetPKGManifestURL() string {
	baseURL := getBaseURL()
	if baseURL == "" {
		return ""
	}
	return fmt.Sprintf("%s/stable/fleetd-base-manifest.plist", baseURL)
}
