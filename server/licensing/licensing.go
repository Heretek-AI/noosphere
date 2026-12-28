// Package licensing is Noosphere's MIT-clean replacement for the deleted
// proprietary license loader. Noosphere requires no license key: LoadLicense
// always returns a valid, non-expiring FOSS entitlement without contacting any
// external service. Unlocking the remaining entitlement checks is handled by
// the FOSS feature-gate milestone.
package licensing

import (
	"github.com/Heretek-AI/noosphere/server/fleet"
)

// LoadLicense returns the FOSS license context for any input key.
// The key argument is accepted for source compatibility with callers that
// still pass a configured key, but it is intentionally ignored: Noosphere has
// no proprietary license keys.
func LoadLicense(_ string) (*fleet.LicenseInfo, error) {
	return &fleet.LicenseInfo{
		Tier:                  fleet.TierPremium,
		Organization:          "Noosphere",
		AllowDisableTelemetry: true,
	}, nil
}
