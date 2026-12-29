// Package googleworkspace creates the Google Workspace directory sync client
// used by the google_workspace_sync cron job. It pulls users, groups and their
// memberships from the Admin SDK Directory API using a service account with
// domain-wide delegation, enforcing the configured sync limits.
package googleworkspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"

	"github.com/Heretek-AI/noosphere/pkg/fleethttp"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/ptr"
)

const (
	// Google Admin SDK limits for list calls.
	usersListMaxResults   int64 = 500
	groupsListMaxResults  int64 = 200
	membersListMaxResults int64 = 200

	maxGoogleAPIAttempts = 5
	initialRetryBackoff  = 300 * time.Millisecond
	maxRetryBackoff      = 8 * time.Second
	maxRetryAfterDelay   = 10 * time.Second
)

// Limits bounds the number of Google Workspace objects synced.
type Limits struct {
	MaxUsers            int
	MaxGroups           int
	MaxGroupMembers     int
	MaxGroupMemberships int
}

// DirectoryFactory builds a Google Workspace directory client for one integration.
type DirectoryFactory = func(ctx context.Context, intg *fleet.GoogleWorkspaceIntegration, logger *slog.Logger) (fleet.GoogleWorkspaceDirectory, error)

// NewDirectoryFactory returns a directory factory enforcing limits.
func NewDirectoryFactory(limits Limits) DirectoryFactory {
	return func(ctx context.Context, intg *fleet.GoogleWorkspaceIntegration, logger *slog.Logger) (fleet.GoogleWorkspaceDirectory, error) {
		if intg == nil {
			return nil, errors.New("google workspace integration is required")
		}
		domain := strings.TrimSpace(intg.Domain)
		if domain == "" {
			return nil, errors.New("google workspace domain is required")
		}
		impersonated := strings.TrimSpace(intg.ImpersonatedUserEmail)
		if impersonated == "" {
			return nil, errors.New("google workspace impersonated user email is required")
		}
		clientEmail := strings.TrimSpace(intg.ApiKey.Values[fleet.GoogleCalendarEmail])
		if clientEmail == "" {
			return nil, fmt.Errorf("google workspace api_key_json.%s is required", fleet.GoogleCalendarEmail)
		}
		privateKey := strings.TrimSpace(intg.ApiKey.Values[fleet.GoogleCalendarPrivateKey])
		if privateKey == "" {
			return nil, fmt.Errorf("google workspace api_key_json.%s is required", fleet.GoogleCalendarPrivateKey)
		}

		// Build a service account JSON document for oauth2's JWT helper. The
		// stored map already preserves the original key file fields; ensure
		// the required type and token URI defaults are present if an operator
		// supplied only the credential fields.
		testEndpoint := strings.TrimSpace(os.Getenv("FLEET_TEST_GOOGLE_WORKSPACE_ENDPOINT"))
		keyValues := make(map[string]string, len(intg.ApiKey.Values)+2)
		for k, v := range intg.ApiKey.Values {
			keyValues[k] = v
		}
		if strings.TrimSpace(keyValues["type"]) == "" {
			keyValues["type"] = "service_account"
		}
		if testEndpoint == "" {
			// Never let the stored service account JSON redirect OAuth token
			// exchanges away from Google's token endpoint in production.
			keyValues["token_uri"] = google.JWTTokenURL
		} else if strings.TrimSpace(keyValues["token_uri"]) == "" {
			// Under the test seam, a service account JSON without token_uri
			// keeps the normal Google default, matching JWTConfigFromJSON.
			keyValues["token_uri"] = google.JWTTokenURL
		}
		keyValues[fleet.GoogleCalendarEmail] = clientEmail
		keyValues[fleet.GoogleCalendarPrivateKey] = privateKey
		keyJSON, err := json.Marshal(keyValues)
		if err != nil {
			return nil, fmt.Errorf("google workspace marshal service account key: %w", err)
		}

		scopes := []string{
			admin.AdminDirectoryUserReadonlyScope,
			admin.AdminDirectoryGroupReadonlyScope,
			admin.AdminDirectoryGroupMemberReadonlyScope,
		}
		jwtConfig, err := google.JWTConfigFromJSON(keyJSON, scopes...)
		if err != nil {
			return nil, fmt.Errorf("google workspace parse service account key: %w", err)
		}
		jwtConfig.Subject = impersonated
		if ca := strings.TrimSpace(keyValues["client_email"]); ca != "" {
			jwtConfig.Email = ca
		}

		// Perform both the OAuth token exchange and Admin SDK requests through
		// Fleet's outbound HTTP client so the same network controls apply as
		// for other integrations.
		oauthCtx := fleethttp.WithOAuth2Client(ctx)
		client := jwtConfig.Client(oauthCtx)
		opts := []option.ClientOption{option.WithHTTPClient(client)}
		if testEndpoint != "" {
			endpoint := strings.TrimRight(testEndpoint, "/") + "/"
			opts = append(opts, option.WithEndpoint(endpoint))
			if logger != nil {
				logger.WarnContext(ctx, "using Google Workspace endpoint override; do not use in production",
					"env", "FLEET_TEST_GOOGLE_WORKSPACE_ENDPOINT", "endpoint", testEndpoint)
			}
		}
		svc, err := admin.NewService(oauthCtx, opts...)
		if err != nil {
			return nil, fmt.Errorf("google workspace admin service: %w", err)
		}
		if logger == nil {
			logger = slog.New(slog.DiscardHandler)
		}
		return newDirectory(svc, domain, limits, logger), nil
	}
}

type directory struct {
	svc    *admin.Service
	domain string
	limits Limits
	logger *slog.Logger
}

func newDirectory(svc *admin.Service, domain string, limits Limits, logger *slog.Logger) *directory {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &directory{
		svc:    svc,
		domain: domain,
		limits: limits,
		logger: logger,
	}
}

// ListUsers returns every user in the configured domain mapped to a Fleet
// SCIM user. Group memberships are resolved separately from ListGroups.
func (d *directory) ListUsers(ctx context.Context) ([]*fleet.ScimUser, error) {
	var users []*fleet.ScimUser
	pageToken := ""
	for {
		resp, err := doWithRetry(ctx, d.logger, func() (*admin.Users, error) {
			call := d.svc.Users.List().Domain(d.domain).MaxResults(usersListMaxResults).Context(ctx)
			if pageToken != "" {
				call = call.PageToken(pageToken)
			}
			return call.Do()
		})
		if err != nil {
			return nil, fmt.Errorf("google workspace list users: %w", err)
		}
		for _, gu := range resp.Users {
			if gu == nil {
				continue
			}
			users = append(users, googleUserToScimUser(gu))
			if d.logger != nil {
				d.logger.DebugContext(ctx, "google workspace user", "user_name", gu.PrimaryEmail, "external_id", gu.Id)
			}
		}
		if d.limits.MaxUsers > 0 && len(users) > d.limits.MaxUsers {
			return nil, fmt.Errorf("exceeded the limit of %d users; raise google_workspace.max_users to sync this domain", d.limits.MaxUsers)
		}
		pageToken = resp.NextPageToken
		if pageToken == "" {
			break
		}
	}
	return users, nil
}

// ListGroups returns every group in the configured domain along with the
// external IDs (Google user IDs) of each group's direct user members.
func (d *directory) ListGroups(ctx context.Context) ([]*fleet.GoogleWorkspaceGroup, error) {
	var groups []*fleet.GoogleWorkspaceGroup
	totalMemberships := 0
	pageToken := ""
	for {
		resp, err := doWithRetry(ctx, d.logger, func() (*admin.Groups, error) {
			call := d.svc.Groups.List().Domain(d.domain).MaxResults(groupsListMaxResults).Context(ctx)
			if pageToken != "" {
				call = call.PageToken(pageToken)
			}
			return call.Do()
		})
		if err != nil {
			return nil, fmt.Errorf("google workspace list groups: %w", err)
		}
		for _, gg := range resp.Groups {
			if gg == nil {
				continue
			}
			members, count, err := d.listGroupMembers(ctx, gg.Id)
			if err != nil {
				return nil, err
			}
			totalMemberships += count
			if d.limits.MaxGroupMembers > 0 && count > d.limits.MaxGroupMembers {
				return nil, fmt.Errorf("exceeded the limit of %d members in group %q; raise google_workspace.max_group_members to sync this domain", d.limits.MaxGroupMembers, gg.Id)
			}
			if d.limits.MaxGroupMemberships > 0 && totalMemberships > d.limits.MaxGroupMemberships {
				return nil, fmt.Errorf("exceeded the limit of %d group memberships; raise google_workspace.max_group_memberships to sync this domain", d.limits.MaxGroupMemberships)
			}
			displayName := gg.Name
			if displayName == "" {
				displayName = gg.Email
			}
			groups = append(groups, &fleet.GoogleWorkspaceGroup{
				ExternalID:        gg.Id,
				DisplayName:       displayName,
				MemberExternalIDs: members,
			})
			if d.logger != nil {
				d.logger.DebugContext(ctx, "google workspace group", "display_name", displayName, "external_id", gg.Id)
			}
			if d.limits.MaxGroups > 0 && len(groups) > d.limits.MaxGroups {
				return nil, fmt.Errorf("exceeded the limit of %d groups; raise google_workspace.max_groups to sync this domain", d.limits.MaxGroups)
			}
		}
		pageToken = resp.NextPageToken
		if pageToken == "" {
			break
		}
	}
	return groups, nil
}

func (d *directory) listGroupMembers(ctx context.Context, groupID string) ([]string, int, error) {
	var members []string
	count := 0
	pageToken := ""
	for {
		resp, err := doWithRetry(ctx, d.logger, func() (*admin.Members, error) {
			call := d.svc.Members.List(groupID).MaxResults(membersListMaxResults).Context(ctx)
			if pageToken != "" {
				call = call.PageToken(pageToken)
			}
			return call.Do()
		})
		if err != nil {
			return nil, 0, fmt.Errorf("google workspace list members for group %q: %w", groupID, err)
		}
		for _, m := range resp.Members {
			if m == nil {
				continue
			}
			count++
			if d.limits.MaxGroupMembers > 0 && count > d.limits.MaxGroupMembers {
				return nil, count, fmt.Errorf("exceeded the limit of %d members in group %q; raise google_workspace.max_group_members to sync this domain", d.limits.MaxGroupMembers, groupID)
			}
			// Fleet's group sync maps user memberships; group members
			// (nested groups) are not represented in ScimGroup.
			if m.Type == "" || strings.EqualFold(m.Type, "USER") {
				if m.Id != "" {
					members = append(members, m.Id)
				}
			}
		}
		pageToken = resp.NextPageToken
		if pageToken == "" {
			break
		}
	}
	return members, count, nil
}

func googleUserToScimUser(u *admin.User) *fleet.ScimUser {
	scimUser := &fleet.ScimUser{
		ExternalID: ptr.String(u.Id),
		UserName:   u.PrimaryEmail,
		Active:     ptr.Bool(!u.Suspended && !u.Archived),
	}
	if u.Name != nil {
		if u.Name.GivenName != "" {
			scimUser.GivenName = ptr.String(u.Name.GivenName)
		}
		if u.Name.FamilyName != "" {
			scimUser.FamilyName = ptr.String(u.Name.FamilyName)
		}
	}
	if dept := googleUserDepartment(u); dept != "" {
		scimUser.Department = ptr.String(dept)
	}
	if emails := googleUserEmails(u); len(emails) > 0 {
		scimUser.Emails = emails
	}
	return scimUser
}

func googleUserDepartment(u *admin.User) string {
	orgs, ok := decodeSlice[admin.UserOrganization](u.Organizations)
	if !ok || len(orgs) == 0 {
		return ""
	}
	for _, org := range orgs {
		if org.Primary && org.Department != "" {
			return org.Department
		}
	}
	for _, org := range orgs {
		if org.Department != "" {
			return org.Department
		}
	}
	return ""
}

func googleUserEmails(u *admin.User) []fleet.ScimUserEmail {
	emails := make([]fleet.ScimUserEmail, 0, 1)
	if u.PrimaryEmail != "" {
		emails = append(emails, fleet.ScimUserEmail{
			Email:   u.PrimaryEmail,
			Primary: ptr.Bool(true),
		})
	}
	emailList, _ := decodeSlice[admin.UserEmail](u.Emails)
	for _, e := range emailList {
		if e.Address == "" || strings.EqualFold(e.Address, u.PrimaryEmail) {
			continue
		}
		entry := fleet.ScimUserEmail{
			Email:   e.Address,
			Primary: ptr.Bool(false),
		}
		if e.Type != "" {
			t := e.Type
			entry.Type = &t
		}
		emails = append(emails, entry)
	}
	return emails
}

// decodeSlice converts an Admin SDK untyped JSON array field (interface{})
// into a typed slice by round-tripping through JSON.
func decodeSlice[T any](raw interface{}) ([]T, bool) {
	if raw == nil {
		return nil, false
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, false
	}
	var out []T
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, false
	}
	return out, true
}

// doWithRetry retries transient Google API failures (429 and 5xx) with
// bounded exponential backoff, honoring Retry-After when present.
func doWithRetry[T any](ctx context.Context, logger *slog.Logger, fn func() (T, error)) (T, error) {
	var zero T
	var lastErr error
	delay := initialRetryBackoff
	for attempt := 1; attempt <= maxGoogleAPIAttempts; attempt++ {
		res, err := fn()
		if err == nil {
			return res, nil
		}
		lastErr = err
		status, header := googleErrorStatus(err)
		if !retryableGoogleStatus(status) || attempt == maxGoogleAPIAttempts {
			return zero, err
		}
		wait := delay
		if retryAfter, ok := parseRetryAfterHeader(header); ok {
			wait = retryAfter
		}
		if wait > maxRetryAfterDelay {
			wait = maxRetryAfterDelay
		}
		if logger != nil {
			logger.DebugContext(ctx, "google workspace transient error; retrying",
				"status", status, "attempt", attempt, "wait", wait.String(), "err", err)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return zero, ctx.Err()
		case <-timer.C:
		}
		delay *= 2
		if delay > maxRetryBackoff {
			delay = maxRetryBackoff
		}
	}
	return zero, lastErr
}

func googleErrorStatus(err error) (int, http.Header) {
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) {
		return apiErr.Code, apiErr.Header
	}
	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) && retrieveErr.Response != nil {
		return retrieveErr.Response.StatusCode, retrieveErr.Response.Header
	}
	return 0, nil
}

func retryableGoogleStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusInternalServerError ||
		status == http.StatusBadGateway || status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func parseRetryAfterHeader(header http.Header) (time.Duration, bool) {
	if header == nil {
		return 0, false
	}
	raw := strings.TrimSpace(header.Get("Retry-After"))
	if raw == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}
