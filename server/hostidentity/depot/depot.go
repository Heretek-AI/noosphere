// Package depot provides the host identity SCEP certificate depot.
// The clean-room SQL-backed depot is rebuilt in the host identity milestone;
// this placeholder satisfies the datastore constructor contract.
package depot

import (
	"log/slog"

	"github.com/Heretek-AI/noosphere/server/config"
	"github.com/Heretek-AI/noosphere/server/fleet"
	scep_depot "github.com/Heretek-AI/noosphere/server/mdm/scep/depot"
)

// NewHostIdentitySCEPDepot returns a SCEP depot for host identity
// certificates. It currently returns a not-configured depot.
func NewHostIdentitySCEPDepot(_ any, _ fleet.Datastore, _ *slog.Logger, _ *config.FleetConfig) (scep_depot.Depot, error) {
	return nil, nil
}
