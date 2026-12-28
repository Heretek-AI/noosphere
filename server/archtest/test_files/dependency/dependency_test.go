package dependency

import (
	"testing"

	"github.com/Heretek-AI/noosphere/server/archtest/test_files/testfiledeps/transitivetestdep"
)

func TestDependency(t *testing.T) {
	transitivetestdep.TransitiveTestHelper()
}
