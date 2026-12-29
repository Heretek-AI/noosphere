package scim

import (
	"context"
	"errors"
	"strings"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

// linkFleetUser resolves a matching Fleet account for a SCIM user and records
// the durable link used to deprovision the account on later deactivation or
// deletion, even if the SCIM identifiers change first.
func (h *userHandler) linkFleetUser(ctx context.Context, user *fleet.ScimUser) {
	if user == nil || user.ID == 0 || user.FleetUserID != nil {
		return
	}
	fleetUser, err := h.resolveFleetUser(ctx, user)
	if err != nil {
		if h.logger != nil {
			h.logger.ErrorContext(ctx, "scim: resolve Fleet user for link", "scim_user_id", user.ID, "err", err)
		}
		return
	}
	if fleetUser == nil || fleetUser.Deleted {
		return
	}
	if err := h.ds.SetScimUserFleetUserID(ctx, user.ID, fleetUser.ID); err != nil {
		if h.logger != nil {
			h.logger.ErrorContext(ctx, "scim: set Fleet user link", "scim_user_id", user.ID, "fleet_user_id", fleetUser.ID, "err", err)
		}
		return
	}
	id := fleetUser.ID
	user.FleetUserID = &id
}

func (h *userHandler) resolveFleetUser(ctx context.Context, users ...*fleet.ScimUser) (*fleet.User, error) {
	for _, u := range users {
		if u == nil || u.FleetUserID == nil {
			continue
		}
		fleetUser, err := h.ds.UserByID(ctx, *u.FleetUserID)
		switch {
		case err == nil:
			return fleetUser, nil
		case fleet.IsNotFound(err):
			// The Fleet user was deleted (the FK sets scim_users.user_id to
			// NULL); retry from identifiers below.
		default:
			return nil, err
		}
	}

	for _, email := range scimEmailCandidates(users...) {
		fleetUser, err := h.ds.UserByEmail(ctx, email)
		switch {
		case err == nil && fleetUser != nil:
			return fleetUser, nil
		case err == nil:
			continue
		case fleet.IsNotFound(err):
			continue
		default:
			return nil, err
		}
	}
	return nil, nil
}

// deprovisionFleetUser deletes the Fleet account matched by a SCIM user that
// was deactivated or deleted. It returns an error only for unexpected datastore
// failures; not finding a matching Fleet account is not an error.
func (h *userHandler) deprovisionFleetUser(ctx context.Context, oldUser, newUser *fleet.ScimUser, isDelete bool) error {
	fleetUser, err := h.resolveFleetUser(ctx, oldUser, newUser)
	if err != nil {
		return err
	}

	scimUser := newUser
	if scimUser == nil {
		scimUser = oldUser
	}
	if fleetUser == nil {
		// If the SCIM record has neither a durable link nor any email
		// identifier, we cannot know which Fleet account to deprovision;
		// record an activity so operators can investigate.
		hasLink := (oldUser != nil && oldUser.FleetUserID != nil) || (newUser != nil && newUser.FleetUserID != nil)
		if !hasLink && len(scimEmailCandidates(oldUser, newUser)) == 0 {
			shouldWarn := isDelete || oldUser == nil || oldUser.Active == nil || *oldUser.Active
			if shouldWarn && scimUser != nil {
				h.newActivity(ctx, fleet.ActivityTypeScimUserDeprovisionSkipped{
					ScimUserID:   scimUser.ID,
					ScimUserName: scimUser.UserName,
				})
			}
		}
		return nil
	}

	if fleetUser.GlobalRole != nil && *fleetUser.GlobalRole == fleet.RoleAdmin {
		if err := h.ds.DeleteUserIfNotLastAdmin(ctx, fleetUser.ID); err != nil {
			if errors.Is(err, fleet.ErrLastGlobalAdmin) {
				if h.logger != nil {
					h.logger.WarnContext(ctx, "scim: skip deprovisioning last global admin", "fleet_user_id", fleetUser.ID, "err", err)
				}
				return nil
			}
			if fleet.IsNotFound(err) {
				return nil
			}
			return err
		}
	} else {
		if err := h.ds.DeleteUser(ctx, fleetUser.ID); err != nil {
			if fleet.IsNotFound(err) {
				return nil
			}
			return err
		}
	}

	h.newActivity(ctx, fleet.ActivityTypeDeletedUser{
		UserID:               fleetUser.ID,
		UserName:             fleetUser.Name,
		UserEmail:            fleetUser.Email,
		FromScimUserDeletion: true,
	})
	return nil
}

func (h *userHandler) newActivity(ctx context.Context, activity fleet.ActivityDetails) {
	if h.svc == nil {
		return
	}
	if err := h.svc.NewActivity(ctx, nil, activity); err != nil && h.logger != nil {
		h.logger.ErrorContext(ctx, "scim: create activity", "activity", activity.ActivityName(), "err", err)
	}
}

func scimEmailCandidates(users ...*fleet.ScimUser) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || fleet.ValidateEmail(s) != nil {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	// Prefer each user's userName, then primary email, then other emails.
	for _, u := range users {
		if u != nil {
			add(u.UserName)
		}
	}
	for _, u := range users {
		if u == nil {
			continue
		}
		for _, e := range u.Emails {
			if e.Primary != nil && *e.Primary {
				add(e.Email)
			}
		}
	}
	for _, u := range users {
		if u == nil {
			continue
		}
		for _, e := range u.Emails {
			add(e.Email)
		}
	}
	return out
}
