package dep

import (
	"testing"

	"github.com/Heretek-AI/noosphere/server/archtest/test_files/testfiledeps/testonlydependency"
)

func TestDoIBreakYou(t *testing.T) {
	testonlydependency.OohNoBadCode()
}
