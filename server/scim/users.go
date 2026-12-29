package scim

import (
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"

	scimlib "github.com/elimity-com/scim"
	scimerrors "github.com/elimity-com/scim/errors"
	scimoptional "github.com/elimity-com/scim/optional"
	scimschema "github.com/elimity-com/scim/schema"
	scimfilter "github.com/scim2/filter-parser/v2"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

const (
	userNameAttr    = "userName"
	externalIDAttr  = "externalId"
	nameAttr        = "name"
	givenNameAttr   = "givenName"
	familyNameAttr  = "familyName"
	emailsAttr      = "emails"
	emailValueAttr  = "value"
	emailTypeAttr   = "type"
	emailPrimAttr   = "primary"
	activeAttr      = "active"
	departmentAttr  = "department"
	groupsAttr      = "groups"
	membersAttr     = "members"
	displayNameAttr = "displayName"
)

// userSchema returns the SCIM core User schema accepted by Fleet. Fleet only
// stores the attributes documented in the SCIM REST API: userName, name
// (givenName/familyName), emails, active, externalId (common), and department
// (enterprise extension).
func userSchema() scimschema.Schema {
	return scimschema.Schema{
		ID:          scimschema.UserSchema,
		Name:        scimoptional.NewString("User"),
		Description: scimoptional.NewString("SCIM User"),
		Attributes: []scimschema.CoreAttribute{
			scimschema.SimpleCoreAttribute(scimschema.SimpleStringParams(scimschema.StringParams{
				Name:       userNameAttr,
				Required:   true,
				Uniqueness: scimschema.AttributeUniquenessServer(),
			})),
			scimschema.ComplexCoreAttribute(scimschema.ComplexParams{
				Name:     nameAttr,
				Required: true,
				SubAttributes: []scimschema.SimpleParams{
					scimschema.SimpleStringParams(scimschema.StringParams{
						Name:     givenNameAttr,
						Required: true,
					}),
					scimschema.SimpleStringParams(scimschema.StringParams{
						Name:     familyNameAttr,
						Required: true,
					}),
				},
			}),
			scimschema.ComplexCoreAttribute(scimschema.ComplexParams{
				Name:        emailsAttr,
				MultiValued: true,
				SubAttributes: []scimschema.SimpleParams{
					scimschema.SimpleStringParams(scimschema.StringParams{
						Name: emailValueAttr,
					}),
					scimschema.SimpleStringParams(scimschema.StringParams{
						Name:            emailTypeAttr,
						CanonicalValues: []string{"work", "home", "other"},
					}),
					scimschema.SimpleBooleanParams(scimschema.BooleanParams{
						Name: emailPrimAttr,
					}),
				},
			}),
			scimschema.SimpleCoreAttribute(scimschema.SimpleBooleanParams(scimschema.BooleanParams{
				Name: activeAttr,
			})),
		},
	}
}

type userHandler struct {
	ds     fleet.Datastore
	svc    fleet.Service
	logger *slog.Logger
}

func userID(id uint) string {
	return strconv.FormatUint(uint64(id), 10)
}

func parseUserID(id string) (uint, bool) {
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint(n), true
}

func (h *userHandler) Create(r *http.Request, attributes scimlib.ResourceAttributes) (scimlib.Resource, error) {
	ctx := r.Context()
	user, err := userFromResourceAttributes(attributes)
	if err != nil {
		return scimlib.Resource{}, err
	}

	id, err := h.ds.CreateScimUser(ctx, user)
	if err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, "")
	}
	user.ID = id

	if user.Active != nil && !*user.Active {
		if err := h.deprovisionFleetUser(ctx, nil, user, false); err != nil {
			return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id2str(id))
		}
	} else {
		h.linkFleetUser(ctx, user)
	}

	return userResource(user), nil
}

func (h *userHandler) Get(r *http.Request, id string) (scimlib.Resource, error) {
	ctx := r.Context()
	uid, ok := parseUserID(id)
	if !ok {
		return scimlib.Resource{}, scimerrors.ScimErrorResourceNotFound(id)
	}
	user, err := h.ds.ScimUserByID(ctx, uid)
	if err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
	}
	return userResource(user), nil
}

func (h *userHandler) GetAll(r *http.Request, params scimlib.ListRequestParams) (scimlib.Page, error) {
	ctx := r.Context()
	opts := fleet.ScimUsersListOptions{
		ScimListOptions: fleet.ScimListOptions{
			StartIndex: uint(params.StartIndex),
			PerPage:    uint(params.Count),
		},
	}
	if params.FilterValidator != nil {
		if err := applyUserFilter(params.FilterValidator.GetFilter(), &opts); err != nil {
			return scimlib.Page{}, err
		}
	}
	// The datastore treats PerPage == 0 as the default page size, while SCIM
	// count=0 means only return totalResults.
	countZero := params.Count == 0
	if countZero {
		opts.PerPage = 1
	}

	users, total, err := h.ds.ListScimUsers(ctx, opts)
	if err != nil {
		return scimlib.Page{}, scimErrorFromError(ctx, h.logger, err, "")
	}
	if countZero {
		return scimlib.Page{TotalResults: int(total), Resources: nil}, nil
	}

	resources := make([]scimlib.Resource, 0, len(users))
	for i := range users {
		resources = append(resources, userResource(&users[i]))
	}
	return scimlib.Page{
		TotalResults: int(total),
		Resources:    resources,
	}, nil
}

func (h *userHandler) Replace(r *http.Request, id string, attributes scimlib.ResourceAttributes) (scimlib.Resource, error) {
	ctx := r.Context()
	uid, ok := parseUserID(id)
	if !ok {
		return scimlib.Resource{}, scimerrors.ScimErrorResourceNotFound(id)
	}
	existing, err := h.ds.ScimUserByID(ctx, uid)
	if err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
	}

	user, err := userFromResourceAttributes(attributes)
	if err != nil {
		return scimlib.Resource{}, err
	}
	user.ID = uid
	user.FleetUserID = existing.FleetUserID

	if _, err := h.ds.ReplaceScimUser(ctx, user); err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
	}

	// Link on writes using the pre-mutation SCIM identifiers, so a later
	// identifier change cannot lose the Fleet-user association.
	if user.Active != nil && !*user.Active {
		h.linkFleetUser(ctx, existing)
		if existing.FleetUserID != nil {
			user.FleetUserID = existing.FleetUserID
		}
		if err := h.deprovisionFleetUser(ctx, existing, nil, false); err != nil {
			return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
		}
	} else {
		h.linkFleetUser(ctx, existing)
		if existing.FleetUserID != nil {
			user.FleetUserID = existing.FleetUserID
		}
	}

	return userResource(user), nil
}

func (h *userHandler) Delete(r *http.Request, id string) error {
	ctx := r.Context()
	uid, ok := parseUserID(id)
	if !ok {
		return scimerrors.ScimErrorResourceNotFound(id)
	}
	existing, err := h.ds.ScimUserByID(ctx, uid)
	if err != nil {
		return scimErrorFromError(ctx, h.logger, err, id)
	}
	if _, err := h.ds.DeleteScimUser(ctx, uid); err != nil {
		return scimErrorFromError(ctx, h.logger, err, id)
	}
	if err := h.deprovisionFleetUser(ctx, existing, nil, true); err != nil {
		return scimErrorFromError(ctx, h.logger, err, id)
	}
	return nil
}

func (h *userHandler) Patch(r *http.Request, id string, operations []scimlib.PatchOperation) (scimlib.Resource, error) {
	ctx := r.Context()
	uid, ok := parseUserID(id)
	if !ok {
		return scimlib.Resource{}, scimerrors.ScimErrorResourceNotFound(id)
	}
	existing, err := h.ds.ScimUserByID(ctx, uid)
	if err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
	}

	user := *existing
	user.Emails = append([]fleet.ScimUserEmail(nil), existing.Emails...)

	for _, op := range operations {
		if err := applyUserPatchOperation(&user, op); err != nil {
			return scimlib.Resource{}, err
		}
	}

	if strings.TrimSpace(user.UserName) == "" {
		return scimlib.Resource{}, invalidValue("userName is required")
	}
	if err := validateUserEmails(user.Emails); err != nil {
		return scimlib.Resource{}, err
	}

	if _, err := h.ds.ReplaceScimUser(ctx, &user); err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
	}

	// Link using the pre-mutation SCIM record and resolve deactivation from the
	// persisted record rather than the incoming request state.
	h.linkFleetUser(ctx, existing)
	if existing.FleetUserID != nil {
		user.FleetUserID = existing.FleetUserID
	}
	if user.Active != nil && !*user.Active {
		if err := h.deprovisionFleetUser(ctx, existing, nil, false); err != nil {
			return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
		}
	}

	return userResource(&user), nil
}

func userResource(user *fleet.ScimUser) scimlib.Resource {
	attrs := scimlib.ResourceAttributes{
		userNameAttr: user.UserName,
	}

	if user.GivenName != nil || user.FamilyName != nil {
		name := map[string]interface{}{}
		if user.GivenName != nil {
			name[givenNameAttr] = *user.GivenName
		}
		if user.FamilyName != nil {
			name[familyNameAttr] = *user.FamilyName
		}
		attrs[nameAttr] = name
	}

	if user.Active != nil {
		attrs[activeAttr] = *user.Active
	}
	if len(user.Emails) > 0 {
		attrs[emailsAttr] = emailsToAttribute(user.Emails)
	}

	groups := make([]interface{}, 0, len(user.Groups))
	for _, group := range user.Groups {
		gid := groupID(group.ID)
		groups = append(groups, map[string]interface{}{
			"value":   gid,
			"$ref":    "Groups/" + gid,
			"display": group.DisplayName,
		})
	}
	attrs[groupsAttr] = groups

	if user.Department != nil {
		attrs[enterpriseUserSchemaID] = map[string]interface{}{
			departmentAttr: *user.Department,
		}
	}

	res := scimlib.Resource{
		ID:         userID(user.ID),
		Attributes: attrs,
	}
	if user.ExternalID != nil {
		res.ExternalID = scimoptional.NewString(*user.ExternalID)
	}
	if !user.UpdatedAt.IsZero() {
		t := user.UpdatedAt
		res.Meta.LastModified = &t
	}
	return res
}

func emailsToAttribute(emails []fleet.ScimUserEmail) []interface{} {
	out := make([]interface{}, 0, len(emails))
	for _, e := range emails {
		m := map[string]interface{}{emailValueAttr: e.Email}
		if e.Type != nil {
			m[emailTypeAttr] = *e.Type
		}
		if e.Primary != nil {
			m[emailPrimAttr] = *e.Primary
		}
		out = append(out, m)
	}
	return out
}

func userFromResourceAttributes(attributes scimlib.ResourceAttributes) (*fleet.ScimUser, error) {
	user := &fleet.ScimUser{}

	userName, ok := stringAttr(attributes, userNameAttr)
	if !ok || strings.TrimSpace(userName) == "" {
		return nil, invalidValue("userName is required")
	}
	user.UserName = userName

	if ext, ok := attributes[externalIDAttr]; ok {
		s, ok := ext.(string)
		if !ok {
			return nil, invalidValue("externalId must be a string")
		}
		user.ExternalID = newStringPtr(s)
	}

	nameRaw, ok := attrValue(attributes, nameAttr)
	if !ok {
		return nil, invalidValue("name is required")
	}
	nameMap, ok := nameRaw.(map[string]interface{})
	if !ok {
		return nil, invalidValue("name must be an object")
	}
	given, _ := stringAttr(nameMap, givenNameAttr)
	family, _ := stringAttr(nameMap, familyNameAttr)
	if strings.TrimSpace(given) == "" {
		return nil, invalidValue("name.givenName is required")
	}
	if strings.TrimSpace(family) == "" {
		return nil, invalidValue("name.familyName is required")
	}
	user.GivenName = newStringPtr(given)
	user.FamilyName = newStringPtr(family)

	if activeRaw, ok := attrValue(attributes, activeAttr); ok {
		active, ok := activeRaw.(bool)
		if !ok {
			return nil, invalidValue("active must be a boolean")
		}
		user.Active = newBoolPtr(active)
	}

	if emailsRaw, ok := attrValue(attributes, emailsAttr); ok {
		emails, err := emailsFromValue(emailsRaw)
		if err != nil {
			return nil, err
		}
		user.Emails = emails
	}

	if deptRaw, ok := attrValue(attributes, departmentAttr); ok {
		if dept, ok := deptRaw.(string); ok {
			user.Department = newStringPtr(dept)
		}
	} else if extRaw, ok := attrValue(attributes, enterpriseUserSchemaID); ok {
		if extMap, ok := extRaw.(map[string]interface{}); ok {
			if deptRaw, ok := attrValue(extMap, departmentAttr); ok {
				if dept, ok := deptRaw.(string); ok {
					user.Department = newStringPtr(dept)
				}
			}
		}
	}

	return user, nil
}

func emailsFromValue(value interface{}) ([]fleet.ScimUserEmail, error) {
	var items []interface{}
	switch v := value.(type) {
	case []interface{}:
		items = v
	case map[string]interface{}:
		items = []interface{}{v}
	case nil:
		return nil, nil
	default:
		return nil, invalidValue("emails must be an array")
	}

	emails := make([]fleet.ScimUserEmail, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		if !ok {
			return nil, invalidValue("emails entries must be objects")
		}
		var e fleet.ScimUserEmail
		if v, ok := stringAttr(m, emailValueAttr); ok {
			e.Email = v
		}
		if v, ok := stringAttr(m, emailTypeAttr); ok {
			t := v
			e.Type = &t
		}
		if v, ok := attrValue(m, emailPrimAttr); ok {
			b, ok := v.(bool)
			if !ok {
				return nil, invalidValue("emails.primary must be a boolean")
			}
			e.Primary = &b
		}
		emails = append(emails, e)
	}
	if err := validateUserEmails(emails); err != nil {
		return nil, err
	}
	return emails, nil
}

func validateUserEmails(emails []fleet.ScimUserEmail) error {
	primary := 0
	for _, e := range emails {
		if len(e.Email) > fleet.SCIMMaxFieldLength {
			return invalidValue(fmt.Sprintf("email exceeds maximum length of %d characters", fleet.SCIMMaxFieldLength))
		}
		if e.Type != nil && len(*e.Type) > 31 {
			return invalidValue("email type exceeds maximum length of 31 characters")
		}
		if e.Primary != nil && *e.Primary {
			primary++
		}
	}
	if primary > 1 {
		return invalidValue("only one email can be marked as primary")
	}
	return nil
}

func applyUserFilter(expr scimfilter.Expression, opts *fleet.ScimUsersListOptions) error {
	switch e := expr.(type) {
	case *scimfilter.AttributeExpression:
		if e.Operator != scimfilter.EQ {
			return invalidFilter()
		}
		if !isUserAttrPath(e.AttributePath, userNameAttr) {
			return invalidFilter()
		}
		value, ok := e.CompareValue.(string)
		if !ok {
			return invalidFilter()
		}
		opts.UserNameFilter = &value
		return nil
	case *scimfilter.ValuePath:
		if !isUserAttrPath(e.AttributePath, emailsAttr) {
			return invalidFilter()
		}
		var typ, value *string
		var extract func(scimfilter.Expression) error
		extract = func(expr scimfilter.Expression) error {
			switch c := expr.(type) {
			case *scimfilter.AttributeExpression:
				if c.Operator != scimfilter.EQ {
					return invalidFilter()
				}
				s, ok := c.CompareValue.(string)
				if !ok {
					return invalidFilter()
				}
				switch {
				case strings.EqualFold(c.AttributePath.AttributeName, emailTypeAttr):
					v := s
					typ = &v
				case strings.EqualFold(c.AttributePath.AttributeName, emailValueAttr):
					v := s
					value = &v
				default:
					return invalidFilter()
				}
				return nil
			case *scimfilter.LogicalExpression:
				if c.Operator != scimfilter.AND {
					return invalidFilter()
				}
				if err := extract(c.Left); err != nil {
					return err
				}
				return extract(c.Right)
			default:
				return invalidFilter()
			}
		}
		if err := extract(e.ValueFilter); err != nil {
			return err
		}
		if typ == nil || value == nil {
			return invalidFilter()
		}
		opts.EmailTypeFilter = typ
		opts.EmailValueFilter = value
		return nil
	default:
		return invalidFilter()
	}
}

func applyUserPatchOperation(user *fleet.ScimUser, op scimlib.PatchOperation) error {
	opName := strings.ToLower(op.Op)
	if op.Path == nil {
		root, ok := op.Value.(map[string]interface{})
		if !ok {
			return invalidValue("value must be an object when path is omitted")
		}
		keys := make([]string, 0, len(root))
		for k := range root {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, key := range keys {
			path, err := scimfilter.ParsePath([]byte(key))
			if err != nil {
				return invalidPath()
			}
			if err := applyUserPatchPath(user, opName, &path, root[key]); err != nil {
				return err
			}
		}
		return nil
	}
	return applyUserPatchPath(user, opName, op.Path, op.Value)
}

func applyUserPatchPath(user *fleet.ScimUser, op string, path *scimfilter.Path, value interface{}) error {
	if path == nil {
		return invalidPath()
	}
	attr := path.AttributePath.AttributeName
	uri := path.AttributePath.URI()
	sub := path.AttributePath.SubAttributeName()
	if path.SubAttributeName() != "" {
		sub = path.SubAttributeName()
	}

	if strings.EqualFold(attr, departmentAttr) && (uri == "" || uri == enterpriseUserSchemaID) {
		if op == "remove" {
			user.Department = nil
			return nil
		}
		s, ok := value.(string)
		if !ok {
			return invalidValue("department must be a string")
		}
		user.Department = newStringPtr(s)
		return nil
	}

	if uri == enterpriseUserSchemaID {
		// Enterprise extension attributes that Fleet does not store are
		// accepted and ignored; IdPs routinely include them alongside
		// department in PATCH operations.
		return nil
	}
	if uri != "" && uri != scimschema.UserSchema {
		return invalidValue(fmt.Sprintf("unsupported attribute %q", path.String()))
	}

	switch {
	case strings.EqualFold(attr, userNameAttr):
		if op == "remove" {
			return invalidValue("userName is required")
		}
		s, ok := value.(string)
		if !ok {
			return invalidValue("userName must be a string")
		}
		if strings.TrimSpace(s) == "" {
			return invalidValue("userName is required")
		}
		user.UserName = s
		return nil

	case strings.EqualFold(attr, externalIDAttr):
		if op == "remove" {
			user.ExternalID = nil
			return nil
		}
		s, ok := value.(string)
		if !ok {
			return invalidValue("externalId must be a string")
		}
		user.ExternalID = newStringPtr(s)
		return nil

	case strings.EqualFold(attr, activeAttr):
		if op == "remove" {
			user.Active = nil
			return nil
		}
		b, ok := value.(bool)
		if !ok {
			return invalidValue("active must be a boolean")
		}
		user.Active = newBoolPtr(b)
		return nil

	case strings.EqualFold(attr, nameAttr):
		return applyUserNamePatch(user, op, sub, value, path)

	case strings.EqualFold(attr, emailsAttr):
		return applyUserEmailsPatch(user, op, path, value)

	default:
		return invalidValue(fmt.Sprintf("unsupported attribute %q", path.String()))
	}
}

func applyUserNamePatch(user *fleet.ScimUser, op, sub string, value interface{}, path *scimfilter.Path) error {
	if sub == "" {
		if op == "remove" {
			user.GivenName = nil
			user.FamilyName = nil
			return nil
		}
		m, ok := value.(map[string]interface{})
		if !ok {
			return invalidValue("name must be an object")
		}
		if op == "replace" {
			user.GivenName = nil
			user.FamilyName = nil
		}
		if v, ok := stringAttr(m, givenNameAttr); ok {
			user.GivenName = newStringPtr(v)
		}
		if v, ok := stringAttr(m, familyNameAttr); ok {
			user.FamilyName = newStringPtr(v)
		}
		return nil
	}

	switch {
	case strings.EqualFold(sub, givenNameAttr):
		if op == "remove" {
			user.GivenName = nil
			return nil
		}
		s, ok := value.(string)
		if !ok {
			return invalidValue("name.givenName must be a string")
		}
		user.GivenName = newStringPtr(s)
		return nil
	case strings.EqualFold(sub, familyNameAttr):
		if op == "remove" {
			user.FamilyName = nil
			return nil
		}
		s, ok := value.(string)
		if !ok {
			return invalidValue("name.familyName must be a string")
		}
		user.FamilyName = newStringPtr(s)
		return nil
	default:
		// Fleet does not store other name sub-attributes; ignore them.
		return nil
	}
}

func applyUserEmailsPatch(user *fleet.ScimUser, op string, path *scimfilter.Path, value interface{}) error {
	attrPath := path.AttributePath
	if attrPath.URI() != "" && attrPath.URI() != scimschema.UserSchema {
		return invalidValue(fmt.Sprintf("unsupported attribute %q", path.String()))
	}
	sub := attrPath.SubAttributeName()
	if path.SubAttributeName() != "" {
		sub = path.SubAttributeName()
	}

	filterType, filterValue, hasFilter := extractEmailPathFilter(path.ValueExpression)

	// Path targets the whole emails attribute (no value filter, no subattr).
	if !hasFilter && sub == "" {
		switch op {
		case "remove":
			if value == nil {
				user.Emails = nil
				return nil
			}
			targets, err := emailsFromValue(value)
			if err != nil {
				return err
			}
			kept := user.Emails[:0]
			for _, existing := range user.Emails {
				remove := false
				for _, target := range targets {
					if emailTargetMatches(existing, target) {
						remove = true
						break
					}
				}
				if !remove {
					kept = append(kept, existing)
				}
			}
			user.Emails = kept
			return nil
		case "replace":
			emails, err := emailsFromValue(value)
			if err != nil {
				return err
			}
			user.Emails = emails
			return nil
		case "add":
			emails, err := emailsFromValue(value)
			if err != nil {
				return err
			}
			for _, e := range emails {
				user.Emails = addOrUpdateEmail(user.Emails, e, true)
			}
			return nil
		default:
			return invalidValue("unsupported PATCH operation")
		}
	}

	// Path targets matching emails (e.g. emails[type eq "work"].value).
	matching := func(e fleet.ScimUserEmail) bool {
		if hasFilter {
			if filterType != nil && (e.Type == nil || !strings.EqualFold(*e.Type, *filterType)) {
				return false
			}
			if filterValue != nil && !strings.EqualFold(e.Email, *filterValue) {
				return false
			}
		}
		return true
	}

	indices := make([]int, 0, len(user.Emails))
	for i, e := range user.Emails {
		if matching(e) {
			indices = append(indices, i)
		}
	}

	if sub == "" {
		// Value path without sub-attribute, e.g. emails[type eq "work"].
		switch op {
		case "remove":
			if value == nil {
				removeEmailIndices(user, indices)
				return nil
			}
			targets, err := emailsFromValue(value)
			if err != nil {
				return err
			}
			kept := user.Emails[:0]
			for i, e := range user.Emails {
				if containsInt(indices, i) {
					removed := false
					for _, t := range targets {
						if emailTargetMatches(e, t) {
							removed = true
							break
						}
					}
					if removed {
						continue
					}
				}
				kept = append(kept, e)
			}
			user.Emails = kept
			return nil
		case "replace", "add":
			emails, err := emailsFromValue(value)
			if err != nil {
				return err
			}
			if len(indices) == 0 && hasFilter {
				if filterType != nil {
					for _, e := range emails {
						if e.Type == nil {
							t := *filterType
							e.Type = &t
						}
					}
				}
				for _, e := range emails {
					user.Emails = addOrUpdateEmail(user.Emails, e, false)
				}
				return nil
			}
			if op == "replace" && len(emails) == 0 {
				removeEmailIndices(user, indices)
				return nil
			}
			// Replace the matched entries with the provided values (or add them).
			if len(indices) > 0 {
				first := indices[0]
				// Remove all matched entries, then insert new values at the first position.
				removeEmailIndices(user, indices)
				if first > len(user.Emails) {
					first = len(user.Emails)
				}
				if filterType != nil {
					for _, e := range emails {
						if e.Type == nil {
							t := *filterType
							e.Type = &t
						}
					}
				}
				tail := append([]fleet.ScimUserEmail(nil), user.Emails[first:]...)
				user.Emails = append(append(user.Emails[:first], emails...), tail...)
				normalizePrimaryEmails(user.Emails)
				return nil
			}
			for _, e := range emails {
				user.Emails = addOrUpdateEmail(user.Emails, e, false)
			}
			return nil
		default:
			return invalidValue("unsupported PATCH operation")
		}
	}

	// Sub-attribute target: emails[...].value / .type / .primary.
	if op == "remove" {
		if len(indices) == 0 {
			return nil
		}
		for _, i := range indices {
			switch {
			case strings.EqualFold(sub, emailValueAttr):
				user.Emails[i].Email = ""
			case strings.EqualFold(sub, emailTypeAttr):
				user.Emails[i].Type = nil
			case strings.EqualFold(sub, emailPrimAttr):
				user.Emails[i].Primary = nil
			default:
				// ignore unsupported sub-attribute
			}
		}
		return nil
	}

	switch {
	case strings.EqualFold(sub, emailValueAttr):
		s, ok := value.(string)
		if !ok {
			return invalidValue("emails.value must be a string")
		}
		if len(indices) == 0 {
			e := fleet.ScimUserEmail{Email: s}
			if filterType != nil {
				t := *filterType
				e.Type = &t
			}
			if filterValue != nil && strings.EqualFold(s, *filterValue) {
				// replacing a value path that matched nothing
			}
			user.Emails = addOrUpdateEmail(user.Emails, e, op == "add")
			return nil
		}
		for _, i := range indices {
			user.Emails[i].Email = s
		}
		return nil

	case strings.EqualFold(sub, emailTypeAttr):
		s, ok := value.(string)
		if !ok {
			return invalidValue("emails.type must be a string")
		}
		if len(indices) == 0 {
			e := fleet.ScimUserEmail{Type: newStringPtr(s)}
			if filterValue != nil {
				e.Email = *filterValue
			}
			user.Emails = addOrUpdateEmail(user.Emails, e, op == "add")
			return nil
		}
		for _, i := range indices {
			user.Emails[i].Type = newStringPtr(s)
		}
		return nil

	case strings.EqualFold(sub, emailPrimAttr):
		b, ok := value.(bool)
		if !ok {
			return invalidValue("emails.primary must be a boolean")
		}
		if len(indices) == 0 {
			e := fleet.ScimUserEmail{Primary: newBoolPtr(b)}
			if filterType != nil {
				e.Type = newStringPtr(*filterType)
			}
			if filterValue != nil {
				e.Email = *filterValue
			}
			user.Emails = addOrUpdateEmail(user.Emails, e, op == "add")
			if b {
				normalizePrimaryEmails(user.Emails)
			}
			return nil
		}
		if b {
			for i := range user.Emails {
				user.Emails[i].Primary = newBoolPtr(false)
			}
		}
		for _, i := range indices {
			user.Emails[i].Primary = newBoolPtr(b)
		}
		return nil

	default:
		// Ignore unsupported email sub-attributes (e.g. display).
		return nil
	}
}

func extractEmailPathFilter(expr scimfilter.Expression) (typ, value *string, ok bool) {
	if expr == nil {
		return nil, nil, false
	}
	switch e := expr.(type) {
	case *scimfilter.AttributeExpression:
		if e.Operator != scimfilter.EQ {
			return nil, nil, false
		}
		s, isStr := e.CompareValue.(string)
		if !isStr {
			return nil, nil, false
		}
		switch {
		case strings.EqualFold(e.AttributePath.AttributeName, emailTypeAttr):
			return &s, nil, true
		case strings.EqualFold(e.AttributePath.AttributeName, emailValueAttr):
			return nil, &s, true
		default:
			return nil, nil, false
		}
	case *scimfilter.LogicalExpression:
		if e.Operator != scimfilter.AND {
			return nil, nil, false
		}
		t1, v1, ok1 := extractEmailPathFilter(e.Left)
		t2, v2, ok2 := extractEmailPathFilter(e.Right)
		if !ok1 || !ok2 {
			return nil, nil, false
		}
		if t1 == nil {
			t1 = t2
		}
		if v1 == nil {
			v1 = v2
		}
		return t1, v1, t1 != nil || v1 != nil
	default:
		return nil, nil, false
	}
}

func addOrUpdateEmail(emails []fleet.ScimUserEmail, e fleet.ScimUserEmail, add bool) []fleet.ScimUserEmail {
	key := e.GenerateComparisonKey()
	for i := range emails {
		if emails[i].GenerateComparisonKey() == key {
			if add {
				// identical value already present; keep as-is
				return emails
			}
			emails[i] = e
			return emails
		}
	}
	// If adding/replacing a primary email, demote any existing primary.
	if e.Primary != nil && *e.Primary {
		for i := range emails {
			emails[i].Primary = newBoolPtr(false)
		}
	}
	return append(emails, e)
}

func normalizePrimaryEmails(emails []fleet.ScimUserEmail) {
	seenPrimary := false
	for i := range emails {
		if emails[i].Primary != nil && *emails[i].Primary {
			if seenPrimary {
				emails[i].Primary = newBoolPtr(false)
			} else {
				seenPrimary = true
			}
		}
	}
}

func removeEmailIndices(user *fleet.ScimUser, indices []int) {
	if len(indices) == 0 {
		return
	}
	removed := make(map[int]struct{}, len(indices))
	for _, i := range indices {
		removed[i] = struct{}{}
	}
	kept := user.Emails[:0]
	for i, e := range user.Emails {
		if _, ok := removed[i]; !ok {
			kept = append(kept, e)
		}
	}
	user.Emails = kept
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// emailTargetMatches reports whether an existing email matches a target email
// object from a PATCH remove operation. Only fields supplied by the client are
// compared, so removing by value alone removes matching entries regardless of
// type/primary metadata.
func emailTargetMatches(existing, target fleet.ScimUserEmail) bool {
	if target.Email != "" && !strings.EqualFold(existing.Email, target.Email) {
		return false
	}
	if target.Type != nil && (existing.Type == nil || !strings.EqualFold(*existing.Type, *target.Type)) {
		return false
	}
	if target.Primary != nil {
		if existing.Primary == nil || *existing.Primary != *target.Primary {
			return false
		}
	}
	if target.Email == "" && target.Type == nil && target.Primary == nil {
		return false
	}
	return true
}

func isUserAttrPath(p scimfilter.AttributePath, attr string) bool {
	if !strings.EqualFold(p.AttributeName, attr) {
		return false
	}
	if p.URI() != "" && p.URI() != scimschema.UserSchema {
		return false
	}
	return p.SubAttributeName() == ""
}

func attrValue(m map[string]interface{}, name string) (interface{}, bool) {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return nil, false
}

func stringAttr(m map[string]interface{}, name string) (string, bool) {
	v, ok := attrValue(m, name)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func newStringPtr(s string) *string { return &s }

func newBoolPtr(b bool) *bool { return &b }

func id2str(id uint) string { return strconv.FormatUint(uint64(id), 10) }
