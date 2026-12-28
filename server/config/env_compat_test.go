package config

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEnvNamePrefixes(t *testing.T) {
	require.Equal(t, "NOOSPHERE_SERVER_PRIVATE_KEY", envNameFromConfigKey("server.private_key"))
	require.Equal(t, "FLEET_SERVER_PRIVATE_KEY", legacyEnvNameFromConfigKey("server.private_key"))
}

func TestBindEnvPrefersNoosphereAndFallsBackToFleet(t *testing.T) {
	newManager := func() Manager {
		return Manager{
			viper:    viper.New(),
			command:  &cobra.Command{Use: "test"},
			defaults: map[string]interface{}{"server.private_key": ""},
		}
	}

	t.Run("NOOSPHERE wins over legacy FLEET", func(t *testing.T) {
		t.Setenv("NOOSPHERE_SERVER_PRIVATE_KEY", "new-value")
		t.Setenv("FLEET_SERVER_PRIVATE_KEY", "legacy-value")
		man := newManager()
		man.bindEnv("server.private_key")
		require.Equal(t, "new-value", man.viper.GetString("server.private_key"))
	})

	t.Run("legacy FLEET is used when NOOSPHERE is unset", func(t *testing.T) {
		t.Setenv("FLEET_SERVER_PRIVATE_KEY", "legacy-value")
		man := newManager()
		man.bindEnv("server.private_key")
		require.Equal(t, "legacy-value", man.viper.GetString("server.private_key"))
	})
}
