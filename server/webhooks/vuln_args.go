package webhooks

import (
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

type VulnArgs struct {
	Vulnerablities []fleet.SoftwareVulnerability
	Meta           map[string]fleet.CVEMeta
	AppConfig      *fleet.AppConfig
	Time           time.Time
}
