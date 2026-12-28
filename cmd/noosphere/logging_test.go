package main

import (
	"testing"

	"github.com/Heretek-AI/noosphere/server/config"
	"github.com/stretchr/testify/assert"
)

func TestShouldEnableAuditLog(t *testing.T) {
	for _, tc := range []struct {
		name      string
		enabled   bool
		wantAudit bool
	}{
		{name: "enabled", enabled: true, wantAudit: true},
		{name: "disabled", enabled: false, wantAudit: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.FleetConfig{}
			cfg.Activity.EnableAuditLog = tc.enabled
			assert.Equal(t, tc.wantAudit, shouldEnableAuditLog(cfg))
		})
	}
}

func TestBuildLoggingConfigMapsConfig(t *testing.T) {
	cfg := config.FleetConfig{}
	cfg.Firehose.Region = "us-east-1"
	cfg.PubSub.Project = "fleet-project"
	cfg.Nats.Server = "nats://localhost:4222"

	got := buildLoggingConfig(cfg)

	assert.Equal(t, "us-east-1", got.Firehose.Region)
	assert.Equal(t, "fleet-project", got.PubSub.Project)
	assert.Equal(t, "nats://localhost:4222", got.Nats.Server)
}
