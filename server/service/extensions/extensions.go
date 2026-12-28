// Package extensions holds the MIT-clean replacements for the deleted
// proprietary service extensions. Feature behavior is rebuilt in the
// corresponding clean-room milestones; the wrappers here keep the server
// wiring compiling and return the base service unchanged.
package extensions

import (
	"context"
	"log/slog"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

// NewService wraps svc with the extended service implementation. Until the
// clean-room feature packages land, it returns svc unchanged.
func NewService(svc fleet.Service, _ ...any) (fleet.Service, error) {
	return svc, nil
}

// UninstallSoftwareMigration removes legacy software installations.
func UninstallSoftwareMigration(_ context.Context, _ fleet.Datastore, _ any, _ *slog.Logger) error {
	return nil
}

// UpgradeCodeMigration updates upgrade codes for MSI packages.
func UpgradeCodeMigration(_ context.Context, _ fleet.Datastore, _ any, _ *slog.Logger) error {
	return nil
}

// AutoUpdateFleetMaintainedApps updates maintained app installers.
func AutoUpdateFleetMaintainedApps(_ context.Context, _ fleet.Datastore, _ any, _ *slog.Logger) error {
	return nil
}

// ReconcileAppStoreAppConfigurations reconciles App Store app configurations.
func ReconcileAppStoreAppConfigurations(_ context.Context, _ fleet.Datastore, _ any, _ any, _ *slog.Logger) error {
	return nil
}

// ValidateSoftwareLabels validates label scoping for a new software installer.
func ValidateSoftwareLabels(_ context.Context, _ fleet.Service, _ any, _, _, _ []string) (*fleet.LabelIdentsWithScope, error) {
	return &fleet.LabelIdentsWithScope{}, nil
}

// ValidateSoftwareLabelsForUpdate validates label scoping for an updated
// software installer and reports whether the labels changed.
func ValidateSoftwareLabelsForUpdate(_ context.Context, _ fleet.Service, _ any, _, _, _ []string) (bool, *fleet.LabelIdentsWithScope, error) {
	return false, &fleet.LabelIdentsWithScope{}, nil
}
