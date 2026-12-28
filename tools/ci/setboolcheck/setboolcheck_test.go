package setboolcheck_test

import (
	"testing"

	"github.com/Heretek-AI/noosphere/tools/ci/setboolcheck"
	"golang.org/x/tools/go/analysis/analysistest"
)

func TestAnalyzer(t *testing.T) {
	testdata := analysistest.TestData()
	analysistest.Run(t, testdata, setboolcheck.Analyzer, "example")
}
