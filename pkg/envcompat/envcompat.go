// Package envcompat resolves Noosphere environment variables with a
// deprecated Fleet-era fallback. Canonical variables use the NOOSPHERE_
// prefix; legacy FLEET_<suffix> names are still read once and emit a
// deprecation warning so self-hosters can migrate gradually.
package envcompat

import (
	"fmt"
	"os"
	"sync"
)

const (
	prefix       = "NOOSPHERE_"
	legacyPrefix = "FLEET_"
)

var warned sync.Map

func warnLegacy(legacy, current string) {
	if _, seen := warned.LoadOrStore(legacy, struct{}{}); !seen {
		fmt.Fprintf(os.Stderr, "WARNING: environment variable %s is deprecated; use %s instead\n", legacy, current)
	}
}

// LookupEnv returns NOOSPHERE_<suffix> when set, otherwise the deprecated
// FLEET_<suffix> with a warning. suffix must not include the prefix or
// leading underscore (for example "SERVER_ADDRESS").
func LookupEnv(suffix string) (string, bool) {
	current := prefix + suffix
	if v, ok := os.LookupEnv(current); ok {
		return v, true
	}
	legacy := legacyPrefix + suffix
	if v, ok := os.LookupEnv(legacy); ok {
		warnLegacy(legacy, current)
		return v, true
	}
	return "", false
}

// Getenv returns the value of NOOSPHERE_<suffix>, falling back to the
// deprecated FLEET_<suffix>, or "" when neither is set.
func Getenv(suffix string) string {
	v, _ := LookupEnv(suffix)
	return v
}
