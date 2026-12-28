package update

import "github.com/Heretek-AI/noosphere/server/fleet"

// OrbitConfigFetcher allows fetching Orbit configuration.
type OrbitConfigFetcher interface {
	// GetConfig returns the Orbit configuration.
	GetConfig() (*fleet.OrbitConfig, error)
}
