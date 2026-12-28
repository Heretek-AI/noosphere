package apiparamcheck_test

import (
	"testing"

	"github.com/Heretek-AI/noosphere/tools/ci/apiparamcheck"
	"golang.org/x/tools/go/analysis/analysistest"
)

func TestAnalyzer(t *testing.T) {
	testdata := analysistest.TestData()
	analysistest.Run(t, testdata, apiparamcheck.Analyzer, "example")
}
