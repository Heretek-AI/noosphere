// Package enterprise wraps the Android Management service with Noosphere's
// additional management capabilities. The clean-room implementation is
// rebuilt in the Android MDM milestone; this wrapper keeps the server wiring
// compiling while returning the core service unchanged.
package enterprise

import (
	"github.com/fleetdm/fleet/v4/server/mdm/android"
)

// NewService wraps base with the extended Android management service.
func NewService(base android.Service, _ ...any) (android.Service, error) {
	return base, nil
}
