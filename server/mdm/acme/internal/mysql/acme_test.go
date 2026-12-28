package mysql

import "github.com/Heretek-AI/noosphere/server/mdm/acme/internal/testutils"

// testEnv holds test dependencies.
type testEnv struct {
	*testutils.TestDB
	ds *Datastore
}
