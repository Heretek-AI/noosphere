package scim

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"

	scimlib "github.com/elimity-com/scim"
	scimoptional "github.com/elimity-com/scim/optional"
	scimschema "github.com/elimity-com/scim/schema"
	scimfilter "github.com/scim2/filter-parser/v2"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

func groupSchema() scimschema.Schema {
	return scimschema.Schema{
		ID:          scimschema.GroupSchema,
		Name:        scimoptional.NewString("Group"),
		Description: scimoptional.NewString("SCIM Group"),
		Attributes: []scimschema.CoreAttribute{
			scimschema.SimpleCoreAttribute(scimschema.SimpleStringParams(scimschema.StringParams{
				Name:     displayNameAttr,
				Required: true,
			})),
			scimschema.ComplexCoreAttribute(scimschema.ComplexParams{
				Name:        membersAttr,
				MultiValued: true,
				SubAttributes: []scimschema.SimpleParams{
					scimschema.SimpleStringParams(scimschema.StringParams{
						Name: "value",
					}),
					scimschema.SimpleStringParams(scimschema.StringParams{
						Name:            "type",
						CanonicalValues: []string{"User", "Group"},
					}),
					scimschema.SimpleStringParams(scimschema.StringParams{
						Name: "$ref",
					}),
					scimschema.SimpleStringParams(scimschema.StringParams{
						Name: "display",
					}),
				},
			}),
		},
	}
}

type groupHandler struct {
	ds     fleet.Datastore
	svc    fleet.Service
	logger *slog.Logger
}

func groupID(id uint) string {
	return "group-" + strconv.FormatUint(uint64(id), 10)
}

func parseGroupID(id string) (uint, bool) {
	s := strings.TrimPrefix(id, "group-")
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint(n), true
}

func (h *groupHandler) Create(r *http.Request, attributes scimlib.ResourceAttributes) (scimlib.Resource, error) {
	ctx := r.Context()
	group, refs, err := groupFromResourceAttributes(attributes)
	if err != nil {
		return scimlib.Resource{}, err
	}
	users, groups, unknown, err := h.resolveMemberRefs(ctx, refs)
	if err != nil {
		return scimlib.Resource{}, err
	}
	if len(refs) > 0 && len(users)+len(groups) == 0 && len(unknown) > 0 {
		return scimlib.Resource{}, invalidValue("unknown member IDs: " + strings.Join(unknown, ", "))
	}
	if len(unknown) > 0 && h.logger != nil {
		h.logger.WarnContext(ctx, "scim: skipping unknown group members", "display_name", group.DisplayName, "unknown", unknown)
	}
	group.ScimUsers = users
	group.ChildGroups = groups

	id, err := h.ds.CreateScimGroup(ctx, group)
	if err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, "")
	}
	group.ID = id
	return groupResource(group, false), nil
}

func (h *groupHandler) Get(r *http.Request, id string) (scimlib.Resource, error) {
	ctx := r.Context()
	excludeMembers := excludesMembers(r)
	group, err := h.lookupGroup(ctx, id, excludeMembers)
	if err != nil {
		return scimlib.Resource{}, err
	}
	return groupResource(group, excludeMembers), nil
}

func (h *groupHandler) GetAll(r *http.Request, params scimlib.ListRequestParams) (scimlib.Page, error) {
	ctx := r.Context()
	excludeMembers := excludesMembers(r)
	opts := fleet.ScimGroupsListOptions{
		ScimListOptions: fleet.ScimListOptions{
			StartIndex: uint(params.StartIndex),
			PerPage:    uint(params.Count),
		},
		ExcludeUsers: excludeMembers,
	}
	if params.FilterValidator != nil {
		if err := applyGroupFilter(params.FilterValidator.GetFilter(), &opts); err != nil {
			return scimlib.Page{}, err
		}
	}
	countZero := params.Count == 0
	if countZero {
		opts.PerPage = 1
	}

	groups, total, err := h.ds.ListScimGroups(ctx, opts)
	if err != nil {
		return scimlib.Page{}, scimErrorFromError(ctx, h.logger, err, "")
	}
	if countZero {
		return scimlib.Page{TotalResults: int(total), Resources: nil}, nil
	}
	resources := make([]scimlib.Resource, 0, len(groups))
	for i := range groups {
		resources = append(resources, groupResource(&groups[i], excludeMembers))
	}
	return scimlib.Page{
		TotalResults: int(total),
		Resources:    resources,
	}, nil
}

func (h *groupHandler) Replace(r *http.Request, id string, attributes scimlib.ResourceAttributes) (scimlib.Resource, error) {
	ctx := r.Context()
	gid, err := h.resolveGroupID(ctx, id)
	if err != nil {
		return scimlib.Resource{}, err
	}
	group, refs, err := groupFromResourceAttributes(attributes)
	if err != nil {
		return scimlib.Resource{}, err
	}
	users, groups, unknown, err := h.resolveMemberRefs(ctx, refs)
	if err != nil {
		return scimlib.Resource{}, err
	}
	if len(refs) > 0 && len(users)+len(groups) == 0 && len(unknown) > 0 {
		return scimlib.Resource{}, invalidValue("unknown member IDs: " + strings.Join(unknown, ", "))
	}
	if len(unknown) > 0 && h.logger != nil {
		h.logger.WarnContext(ctx, "scim: skipping unknown group members", "display_name", group.DisplayName, "unknown", unknown)
	}
	group.ID = gid
	group.ScimUsers = users
	group.ChildGroups = groups
	if err := h.ds.ReplaceScimGroup(ctx, group); err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
	}
	return groupResource(group, false), nil
}

func (h *groupHandler) Delete(r *http.Request, id string) error {
	ctx := r.Context()
	gid, err := h.resolveGroupID(ctx, id)
	if err != nil {
		return err
	}
	if err := h.ds.DeleteScimGroup(ctx, gid); err != nil {
		return scimErrorFromError(ctx, h.logger, err, id)
	}
	return nil
}

func (h *groupHandler) Patch(r *http.Request, id string, operations []scimlib.PatchOperation) (scimlib.Resource, error) {
	ctx := r.Context()
	existing, err := h.lookupGroup(ctx, id, false)
	if err != nil {
		return scimlib.Resource{}, err
	}

	state := &groupPatchState{
		ctx:         ctx,
		group:       existing,
		displayName: existing.DisplayName,
		externalID:  existing.ExternalID,
		users:       make(map[uint]struct{}, len(existing.ScimUsers)),
		children:    make(map[uint]struct{}, len(existing.ChildGroups)),
	}
	for _, uid := range existing.ScimUsers {
		state.users[uid] = struct{}{}
	}
	for _, cid := range existing.ChildGroups {
		state.children[cid] = struct{}{}
	}

	// Verify referenced members exist once for the whole request instead of
	// once per PATCH operation.
	allAddedRefs := collectGroupPatchMemberRefs(operations)
	if len(allAddedRefs) > 0 {
		knownUsers, knownGroups, err := h.fetchKnownMemberIDs(ctx, allAddedRefs)
		if err != nil {
			return scimlib.Resource{}, err
		}
		state.knownUsers = knownUsers
		state.knownGroups = knownGroups
	} else {
		state.knownUsers = map[uint]struct{}{}
		state.knownGroups = map[uint]struct{}{}
	}

	for _, op := range operations {
		if err := h.applyGroupPatchOperation(state, op); err != nil {
			return scimlib.Resource{}, err
		}
	}

	if strings.TrimSpace(state.displayName) == "" {
		return scimlib.Resource{}, invalidValue("displayName is required")
	}
	if state.memberAddRefs > 0 && state.memberAddedKnown == 0 && len(state.unknownMembers) > 0 && !state.hasMemberRemove {
		return scimlib.Resource{}, invalidValue("unknown member IDs: " + strings.Join(state.unknownMembers, ", "))
	}
	if len(state.unknownMembers) > 0 && h.logger != nil {
		h.logger.WarnContext(ctx, "scim: skipping unknown group members", "group_id", groupID(existing.ID), "unknown", state.unknownMembers)
	}

	existingUsers := make(map[uint]struct{}, len(existing.ScimUsers))
	for _, uid := range existing.ScimUsers {
		existingUsers[uid] = struct{}{}
	}
	existingChildren := make(map[uint]struct{}, len(existing.ChildGroups))
	for _, cid := range existing.ChildGroups {
		existingChildren[cid] = struct{}{}
	}

	deltas := fleet.ScimGroupMemberDeltas{
		AddUsers:          setDiff(state.users, existingUsers),
		RemoveUsers:       setDiff(existingUsers, state.users),
		AddChildGroups:    setDiff(state.children, existingChildren),
		RemoveChildGroups: setDiff(existingChildren, state.children),
	}
	updated := &fleet.ScimGroup{
		ID:          existing.ID,
		DisplayName: state.displayName,
		ExternalID:  state.externalID,
	}
	if err := h.ds.ApplyScimGroupPatch(ctx, updated, deltas); err != nil {
		return scimlib.Resource{}, scimErrorFromError(ctx, h.logger, err, id)
	}

	updated.ScimUsers = sortedSetValues(state.users)
	updated.ChildGroups = sortedSetValues(state.children)
	return groupResource(updated, false), nil
}

type groupPatchState struct {
	ctx         context.Context
	group       *fleet.ScimGroup
	displayName string
	externalID  *string
	users       map[uint]struct{}
	children    map[uint]struct{}

	memberAddRefs    int
	memberAddedKnown int
	hasMemberRemove  bool
	unknownMembers   []string
	knownUsers       map[uint]struct{}
	knownGroups      map[uint]struct{}
}

// collectGroupPatchMemberRefs returns every member reference that the PATCH
// operations would try to add or replace, for one batched existence check.
func collectGroupPatchMemberRefs(operations []scimlib.PatchOperation) []memberRef {
	var refs []memberRef
	var collect func(op string, path *scimfilter.Path, value interface{})
	collect = func(op string, path *scimfilter.Path, value interface{}) {
		if op == "remove" {
			return
		}
		if path == nil {
			root, ok := value.(map[string]interface{})
			if !ok {
				return
			}
			for key, v := range root {
				p, err := scimfilter.ParsePath([]byte(key))
				if err != nil {
					continue
				}
				collect(op, &p, v)
			}
			return
		}
		if !strings.EqualFold(path.AttributePath.AttributeName, membersAttr) {
			return
		}
		sub := path.AttributePath.SubAttributeName()
		if path.SubAttributeName() != "" {
			sub = path.SubAttributeName()
		}
		if strings.EqualFold(sub, "value") {
			if s, ok := value.(string); ok {
				refs = append(refs, parseMemberRef(s, ""))
			}
			return
		}
		if sub != "" {
			return
		}
		refs = append(refs, parseMemberValue(value)...)
	}
	for _, op := range operations {
		collect(strings.ToLower(op.Op), op.Path, op.Value)
	}
	return refs
}

// fetchKnownMemberIDs returns the existing user and group IDs referenced by
// refs in a single lookup per kind.
func (h *groupHandler) fetchKnownMemberIDs(ctx context.Context, refs []memberRef) (users map[uint]struct{}, groups map[uint]struct{}, err error) {
	userIDs := make([]uint, 0, len(refs))
	groupIDs := make([]uint, 0, len(refs))
	for _, ref := range refs {
		if !ref.parsed {
			continue
		}
		if ref.group {
			groupIDs = append(groupIDs, ref.id)
		} else {
			userIDs = append(userIDs, ref.id)
		}
	}
	users = map[uint]struct{}{}
	groups = map[uint]struct{}{}
	if len(userIDs) > 0 {
		users, err = h.ds.ExistingScimUserIDs(ctx, uniqueUint(userIDs))
		if err != nil {
			return nil, nil, scimErrorFromError(ctx, h.logger, err, "")
		}
	}
	if len(groupIDs) > 0 {
		groups, err = h.ds.ExistingScimGroupIDs(ctx, uniqueUint(groupIDs))
		if err != nil {
			return nil, nil, scimErrorFromError(ctx, h.logger, err, "")
		}
	}
	return users, groups, nil
}

func (h *groupHandler) applyGroupPatchOperation(state *groupPatchState, op scimlib.PatchOperation) error {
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
			if err := h.applyGroupPatchPath(state, opName, &path, root[key]); err != nil {
				return err
			}
		}
		return nil
	}
	return h.applyGroupPatchPath(state, opName, op.Path, op.Value)
}

func (h *groupHandler) applyGroupPatchPath(state *groupPatchState, op string, path *scimfilter.Path, value interface{}) error {
	if path == nil {
		return invalidPath()
	}
	attr := path.AttributePath.AttributeName
	switch {
	case strings.EqualFold(attr, displayNameAttr):
		if op == "remove" {
			return invalidValue("displayName is required")
		}
		s, ok := value.(string)
		if !ok {
			return invalidValue("displayName must be a string")
		}
		state.displayName = s
		return nil
	case strings.EqualFold(attr, externalIDAttr):
		if op == "remove" {
			state.externalID = nil
			return nil
		}
		s, ok := value.(string)
		if !ok {
			return invalidValue("externalId must be a string")
		}
		state.externalID = newStringPtr(s)
		return nil
	case strings.EqualFold(attr, membersAttr):
		return h.applyGroupMembersPatch(state, op, path, value)
	default:
		return invalidValue(fmt.Sprintf("unsupported attribute %q", path.String()))
	}
}

func (h *groupHandler) applyGroupMembersPatch(state *groupPatchState, op string, path *scimfilter.Path, value interface{}) error {
	sub := path.AttributePath.SubAttributeName()
	if path.SubAttributeName() != "" {
		sub = path.SubAttributeName()
	}
	var targetRef *memberRef
	if path.ValueExpression != nil {
		raw, ok := extractMemberPathFilter(path.ValueExpression)
		if !ok {
			return invalidFilter()
		}
		ref := parseMemberRef(raw, "")
		targetRef = &ref
	}

	switch op {
	case "remove":
		state.hasMemberRemove = true
		if targetRef != nil {
			removeMemberRef(state, *targetRef)
			return nil
		}
		if value == nil {
			clear(state.users)
			clear(state.children)
			return nil
		}
		refs := parseMemberValue(value)
		for _, ref := range refs {
			removeMemberRef(state, ref)
		}
		return nil

	case "add":
		var refs []memberRef
		if targetRef != nil {
			if sub != "" && sub != "value" {
				// Updating display/$ref on a member is not stored.
				return nil
			}
			if sub == "value" {
				if s, ok := value.(string); ok {
					ref := parseMemberRef(s, "")
					refs = append(refs, ref)
					removeMemberRef(state, *targetRef)
				}
			}
		}
		if len(refs) == 0 {
			refs = parseMemberValue(value)
		}
		return h.addGroupMemberRefs(state, refs)

	case "replace":
		if targetRef != nil {
			if sub != "" && sub != "value" {
				// Updating display/$ref on a member is not stored.
				return nil
			}
			if sub == "value" {
				s, ok := value.(string)
				if !ok {
					return invalidValue("members.value must be a string")
				}
				removeMemberRef(state, *targetRef)
				return h.addGroupMemberRefs(state, []memberRef{parseMemberRef(s, "")})
			}
			removeMemberRef(state, *targetRef)
			return h.addGroupMemberRefs(state, parseMemberValue(value))
		}

		// Replace the whole membership list.
		refs := parseMemberValue(value)
		clear(state.users)
		clear(state.children)
		return h.addGroupMemberRefs(state, refs)

	default:
		return invalidValue("unsupported PATCH operation")
	}
}

func (h *groupHandler) addGroupMemberRefs(state *groupPatchState, refs []memberRef) error {
	state.memberAddRefs += len(refs)
	if len(refs) == 0 {
		return nil
	}
	for _, ref := range refs {
		if !ref.parsed {
			state.unknownMembers = append(state.unknownMembers, ref.raw)
			continue
		}
		if ref.group {
			if _, ok := state.knownGroups[ref.id]; ok {
				state.children[ref.id] = struct{}{}
				state.memberAddedKnown++
			} else {
				state.unknownMembers = append(state.unknownMembers, ref.raw)
			}
		} else {
			if _, ok := state.knownUsers[ref.id]; ok {
				state.users[ref.id] = struct{}{}
				state.memberAddedKnown++
			} else {
				state.unknownMembers = append(state.unknownMembers, ref.raw)
			}
		}
	}
	return nil
}

func removeMemberRef(state *groupPatchState, ref memberRef) {
	if !ref.parsed {
		return
	}
	if ref.group {
		delete(state.children, ref.id)
	} else {
		delete(state.users, ref.id)
	}
}

func (h *groupHandler) lookupGroup(ctx context.Context, id string, excludeUsers bool) (*fleet.ScimGroup, error) {
	if gid, ok := parseGroupID(id); ok {
		group, err := h.ds.ScimGroupByID(ctx, gid, excludeUsers)
		if err != nil {
			return nil, scimErrorFromError(ctx, h.logger, err, id)
		}
		return group, nil
	}
	// Older SCIM clients addressed groups by display name.
	group, err := h.ds.ScimGroupByDisplayName(ctx, id)
	if err != nil {
		return nil, scimErrorFromError(ctx, h.logger, err, id)
	}
	if excludeUsers {
		group.ScimUsers = nil
		group.ChildGroups = nil
	}
	return group, nil
}

func (h *groupHandler) resolveGroupID(ctx context.Context, id string) (uint, error) {
	if gid, ok := parseGroupID(id); ok {
		return gid, nil
	}
	group, err := h.ds.ScimGroupByDisplayName(ctx, id)
	if err != nil {
		return 0, scimErrorFromError(ctx, h.logger, err, id)
	}
	return group.ID, nil
}

func groupFromResourceAttributes(attributes scimlib.ResourceAttributes) (*fleet.ScimGroup, []memberRef, error) {
	group := &fleet.ScimGroup{}
	displayName, ok := stringAttr(attributes, displayNameAttr)
	if !ok || strings.TrimSpace(displayName) == "" {
		return nil, nil, invalidValue("displayName is required")
	}
	group.DisplayName = displayName
	if ext, ok := attrValue(attributes, externalIDAttr); ok {
		s, ok := ext.(string)
		if !ok {
			return nil, nil, invalidValue("externalId must be a string")
		}
		group.ExternalID = newStringPtr(s)
	}
	var refs []memberRef
	if membersRaw, ok := attrValue(attributes, membersAttr); ok {
		refs = parseMemberValue(membersRaw)
	}
	return group, refs, nil
}

func groupResource(group *fleet.ScimGroup, excludeMembers bool) scimlib.Resource {
	attrs := scimlib.ResourceAttributes{
		displayNameAttr: group.DisplayName,
	}
	if !excludeMembers {
		members := make([]interface{}, 0, len(group.ScimUsers)+len(group.ChildGroups))
		for _, uid := range group.ScimUsers {
			members = append(members, map[string]interface{}{
				"value": userID(uid),
				"type":  "User",
			})
		}
		for _, cid := range group.ChildGroups {
			members = append(members, map[string]interface{}{
				"value": groupID(cid),
				"type":  "Group",
			})
		}
		attrs[membersAttr] = members
	}
	res := scimlib.Resource{
		ID:         groupID(group.ID),
		Attributes: attrs,
	}
	if group.ExternalID != nil {
		res.ExternalID = scimoptional.NewString(*group.ExternalID)
	}
	return res
}

func applyGroupFilter(expr scimfilter.Expression, opts *fleet.ScimGroupsListOptions) error {
	e, ok := expr.(*scimfilter.AttributeExpression)
	if !ok || e.Operator != scimfilter.EQ {
		return invalidFilter()
	}
	if !strings.EqualFold(e.AttributePath.AttributeName, displayNameAttr) {
		return invalidFilter()
	}
	if uri := e.AttributePath.URI(); uri != "" && uri != scimschema.GroupSchema {
		return invalidFilter()
	}
	value, ok := e.CompareValue.(string)
	if !ok {
		return invalidFilter()
	}
	opts.DisplayNameFilter = &value
	return nil
}

func excludesMembers(r *http.Request) bool {
	for _, raw := range r.URL.Query()["excludedAttributes"] {
		for _, attr := range strings.Split(raw, ",") {
			if strings.EqualFold(strings.TrimSpace(attr), membersAttr) {
				return true
			}
		}
	}
	return false
}

func extractMemberPathFilter(expr scimfilter.Expression) (string, bool) {
	e, ok := expr.(*scimfilter.AttributeExpression)
	if !ok || e.Operator != scimfilter.EQ {
		return "", false
	}
	if !strings.EqualFold(e.AttributePath.AttributeName, "value") {
		return "", false
	}
	value, ok := e.CompareValue.(string)
	return value, ok
}

type memberRef struct {
	raw    string
	id     uint
	group  bool
	parsed bool
}

func parseMemberRef(raw string, typ string) memberRef {
	ref := memberRef{raw: raw}
	s := strings.TrimSpace(raw)
	if s == "" {
		return ref
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "group-") {
		if n, err := strconv.ParseUint(s[len("group-"):], 10, 64); err == nil && n > 0 {
			ref.id = uint(n)
			ref.group = true
			ref.parsed = true
		}
		return ref
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 {
		return ref
	}
	ref.id = uint(n)
	ref.group = strings.EqualFold(typ, "Group")
	ref.parsed = true
	return ref
}

func parseMemberValue(value interface{}) []memberRef {
	var items []interface{}
	switch v := value.(type) {
	case []interface{}:
		items = v
	case map[string]interface{}:
		items = []interface{}{v}
	case nil:
		return nil
	default:
		return nil
	}
	refs := make([]memberRef, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		raw, _ := stringAttr(m, "value")
		typ, _ := stringAttr(m, "type")
		refs = append(refs, parseMemberRef(raw, typ))
	}
	return refs
}

func (h *groupHandler) resolveMemberRefs(ctx context.Context, refs []memberRef) (users []uint, groups []uint, unknown []string, err error) {
	if len(refs) == 0 {
		return nil, nil, nil, nil
	}
	userIDs := make([]uint, 0, len(refs))
	groupIDs := make([]uint, 0, len(refs))
	for _, ref := range refs {
		if !ref.parsed {
			continue
		}
		if ref.group {
			groupIDs = append(groupIDs, ref.id)
		} else {
			userIDs = append(userIDs, ref.id)
		}
	}

	var existingUsers, existingGroups map[uint]struct{}
	if len(userIDs) > 0 {
		existingUsers, err = h.ds.ExistingScimUserIDs(ctx, uniqueUint(userIDs))
		if err != nil {
			return nil, nil, nil, scimErrorFromError(ctx, h.logger, err, "")
		}
	}
	if len(groupIDs) > 0 {
		existingGroups, err = h.ds.ExistingScimGroupIDs(ctx, uniqueUint(groupIDs))
		if err != nil {
			return nil, nil, nil, scimErrorFromError(ctx, h.logger, err, "")
		}
	}

	seenUsers := make(map[uint]struct{})
	seenGroups := make(map[uint]struct{})
	for _, ref := range refs {
		if !ref.parsed {
			unknown = append(unknown, ref.raw)
			continue
		}
		if ref.group {
			if _, ok := existingGroups[ref.id]; ok {
				if _, dup := seenGroups[ref.id]; !dup {
					seenGroups[ref.id] = struct{}{}
					groups = append(groups, ref.id)
				}
			} else {
				unknown = append(unknown, ref.raw)
			}
		} else {
			if _, ok := existingUsers[ref.id]; ok {
				if _, dup := seenUsers[ref.id]; !dup {
					seenUsers[ref.id] = struct{}{}
					users = append(users, ref.id)
				}
			} else {
				unknown = append(unknown, ref.raw)
			}
		}
	}
	return users, groups, unknown, nil
}

func uniqueUint(in []uint) []uint {
	seen := make(map[uint]struct{}, len(in))
	out := make([]uint, 0, len(in))
	for _, id := range in {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func setDiff(a, b map[uint]struct{}) []uint {
	out := make([]uint, 0)
	for id := range a {
		if _, ok := b[id]; !ok {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func sortedSetValues(set map[uint]struct{}) []uint {
	out := make([]uint, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
