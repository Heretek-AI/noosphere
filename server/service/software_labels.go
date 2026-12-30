package service

import (
	"context"
	"fmt"
	"net/http"

	"github.com/Heretek-AI/noosphere/server/authz"
	authz_ctx "github.com/Heretek-AI/noosphere/server/contexts/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/ptr"
)

func (svc *Service) validateSoftwareLabelPayload(
	ctx context.Context,
	teamID *uint,
	includeAny, excludeAny, includeAll []string,
) (*fleet.LabelIdentsWithScope, error) {
	authCtx, ok := authz_ctx.FromContext(ctx)
	if !ok || !authCtx.Checked() {
		return nil, ctxerr.New(ctx, "Authentication required")
	}
	user := authz.UserFromContext(ctx)
	if user == nil {
		return nil, ctxerr.New(ctx, "Authentication required")
	}

	nonEmpty := 0
	if len(includeAny) > 0 {
		nonEmpty++
	}
	if len(excludeAny) > 0 {
		nonEmpty++
	}
	if len(includeAll) > 0 {
		nonEmpty++
	}
	if nonEmpty > 1 {
		return nil, fleet.NewInvalidArgumentError("labels", `Only one of "labels_include_all", "labels_include_any" or "labels_exclude_any" can be included.`).WithStatus(http.StatusBadRequest)
	}
	if nonEmpty == 0 {
		return &fleet.LabelIdentsWithScope{}, nil
	}

	var (
		scope fleet.LabelScope
		names []string
	)
	switch {
	case len(includeAll) > 0:
		scope = fleet.LabelScopeIncludeAll
		names = includeAll
	case len(includeAny) > 0:
		scope = fleet.LabelScopeIncludeAny
		names = includeAny
	default:
		scope = fleet.LabelScopeExcludeAny
		names = excludeAny
	}

	uniqueNames := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		uniqueNames = append(uniqueNames, name)
	}

	labelTeamID := ptr.ValOrZero(teamID)
	ids, err := svc.ds.LabelIDsByName(ctx, uniqueNames, fleet.TeamFilter{User: user, TeamID: &labelTeamID})
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "getting label IDs by name")
	}
	for _, name := range uniqueNames {
		if _, ok := ids[name]; !ok {
			return nil, fleet.NewInvalidArgumentError("labels", fmt.Sprintf(
				`Couldn't update. Label %q doesn't exist. Please remove the label from the software.`,
				name,
			)).WithStatus(http.StatusBadRequest)
		}
	}
	byName := make(map[string]fleet.LabelIdent, len(uniqueNames))
	for _, name := range uniqueNames {
		byName[name] = fleet.LabelIdent{LabelID: ids[name], LabelName: name}
	}
	return &fleet.LabelIdentsWithScope{LabelScope: scope, ByName: byName}, nil
}

func (svc *Service) ValidateSoftwareLabels(
	ctx context.Context,
	_ any,
	includeAny, excludeAny, includeAll []string,
) (*fleet.LabelIdentsWithScope, error) {
	return svc.validateSoftwareLabelPayload(ctx, nil, includeAny, excludeAny, includeAll)
}

func softwareScopeFromLabels(labels []fleet.SoftwareScopeLabel) map[string]fleet.LabelIdent {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]fleet.LabelIdent, len(labels))
	for _, l := range labels {
		out[l.LabelName] = fleet.LabelIdent{LabelID: l.LabelID, LabelName: l.LabelName}
	}
	return out
}

func existingInstallerLabels(inst *fleet.SoftwareInstaller) *fleet.LabelIdentsWithScope {
	var scope fleet.LabelScope
	var byName map[string]fleet.LabelIdent
	switch {
	case len(inst.LabelsIncludeAll) > 0:
		scope = fleet.LabelScopeIncludeAll
		byName = softwareScopeFromLabels(inst.LabelsIncludeAll)
	case len(inst.LabelsIncludeAny) > 0:
		scope = fleet.LabelScopeIncludeAny
		byName = softwareScopeFromLabels(inst.LabelsIncludeAny)
	case len(inst.LabelsExcludeAny) > 0:
		scope = fleet.LabelScopeExcludeAny
		byName = softwareScopeFromLabels(inst.LabelsExcludeAny)
	default:
		return nil
	}
	return &fleet.LabelIdentsWithScope{LabelScope: scope, ByName: byName}
}

func (svc *Service) ValidateSoftwareLabelsForUpdate(
	ctx context.Context,
	existing any,
	includeAny, excludeAny, includeAll []string,
) (bool, *fleet.LabelIdentsWithScope, error) {
	if authCtx, ok := authz_ctx.FromContext(ctx); !ok || !authCtx.Checked() || authz.UserFromContext(ctx) == nil {
		return false, nil, ctxerr.New(ctx, "Authentication required")
	}
	inst, ok := existing.(*fleet.SoftwareInstaller)
	if !ok || inst == nil {
		return false, nil, ctxerr.New(ctx, "existing installer must be provided")
	}

	desired, err := svc.validateSoftwareLabelPayload(ctx, inst.TeamID, includeAny, excludeAny, includeAll)
	if err != nil {
		return false, nil, err
	}
	existingLabels := existingInstallerLabels(inst)
	if existingLabels == nil && desired.LabelScope == "" {
		return false, nil, nil
	}
	if existingLabels != nil && existingLabels.Equal(desired) {
		return false, nil, nil
	}
	return true, desired, nil
}
