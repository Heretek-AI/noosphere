package dep_test

import (
	"testing"

	"github.com/Heretek-AI/noosphere/server/archtest/test_files/testfiledeps/testpkgdependency"
)

func Test(t *testing.T) {
	testpkgdependency.OohNoBadCode()
}
