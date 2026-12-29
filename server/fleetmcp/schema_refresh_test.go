package fleetmcp

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Heretek-AI/noosphere/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSchemaRefreshRequiresConfiguredURL(t *testing.T) {
	t.Setenv("NOOSPHERE_MCP_SCHEMA_URL", "")
	t.Setenv("FLEET_MCP_SCHEMA_URL", "")

	err := RefreshSchemaNow(t.Context(), slog.New(slog.DiscardHandler))
	require.ErrorContains(t, err, "NOOSPHERE_MCP_SCHEMA_URL")
	assert.Equal(t, "embed", SchemaSource().Origin, "the embedded schema must remain loaded")
}

func TestSchemaRefreshUsesConfiguredURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/schema.json", r.URL.Path)
		_, _ = w.Write([]byte(`[{"name":"probe_table","platforms":["all"],"description":"probe","columns":[{"name":"id","type":"text","description":"id"}]}]`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("NOOSPHERE_MCP_SCHEMA_URL", srv.URL+"/schema.json")
	t.Cleanup(func() {
		// Restore the embedded schema for other tests in this package.
		tables, err := parseSchemaJSON(schema.OsqueryFleetSchemaJSON)
		require.NoError(t, err)
		storeSchema(tables, schemaSource{Origin: "embed"})
	})

	require.NoError(t, RefreshSchemaNow(t.Context(), slog.New(slog.DiscardHandler)))
	src := SchemaSource()
	assert.Equal(t, "live", src.Origin)
	assert.Equal(t, srv.URL+"/schema.json", src.URL)
	_, err := GetOsquerySchemaForTables([]string{"probe_table"})
	require.NoError(t, err)
}
