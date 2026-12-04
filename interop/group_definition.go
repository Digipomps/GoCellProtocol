// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// A group definition: which group a node carries, who founds it, which key
// the vault signs with, which identity owns the cells, what the cells are
// called and how the group words its sentences. Mirrors GroupDefinition.swift.

import (
	"bytes"
	"encoding/base64"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // the verdict on a time zone must not depend on the host's files
)

// GroupDefinitionError reason codes.
const (
	GroupNotAnObject                = "not_an_object"
	GroupUnknownKey                 = "unknown_key"
	GroupUndecodable                = "undecodable"
	GroupInvalidNames               = "invalid_names"
	GroupInvalidDisplayName         = "invalid_display_name"
	GroupInvalidCredentialType      = "invalid_credential_type"
	GroupInvalidDate                = "invalid_date"
	GroupInvalidTimeZone            = "invalid_time_zone"
	GroupInvalidPurposePrefix       = "invalid_purpose_prefix"
	GroupInvalidRoleCatalogue       = "invalid_role_catalogue"
	GroupDuplicateRoleLabel         = "duplicate_role_label"
	GroupInvalidLocale              = "invalid_locale"
	GroupInvalidOwnerRoleID         = "invalid_owner_role_id"
	GroupInvalidMessages            = "invalid_messages"
	GroupInvalidKeyDescriptor       = "invalid_key_descriptor"
	GroupUnknownOwnershipTemplate   = "unknown_ownership_template"
	GroupOwnershipTemplateUnmet     = "ownership_template_unmet"
	GroupTooManyFounders            = "too_many_founders"
	GroupDuplicateFounder           = "duplicate_founder"
	GroupDuplicateFounderKey        = "duplicate_founder_key"
	GroupCustodianIsCellOwner       = "custodian_is_cell_owner"
	GroupFounderIsGroupIdentity     = "founder_is_group_identity"
	GroupNoFounders                 = "no_founders"
	GroupGenesisWindowNotAllowed    = "genesis_window_not_allowed"
	GroupNullValue                  = "null_value"
	GroupConflictAnchor             = "duplicate_anchor"
	GroupConflictCellName           = "duplicate_cell_name"
	GroupConflictGroupKey           = "duplicate_group_key"
	GroupConflictFounderIsGroupID   = "founder_is_group_identity"
	GroupConflictDisplayName        = "display_name_taken"
	KeyCustodyNonExportableRequired = "nonExportableRequired"
	KeyCustodySoftwareTestKey       = "softwareTestKeyAllowed"
)

const (
	GroupMaximumDisplayNameLength    = 120
	GroupMaximumCredentialTypeLength = 128
	GroupMaximumPurposePrefixLength  = 200
	GroupMaximumFounders             = 64
	GroupMaximumKeyUUIDLength        = 128
	GroupMaximumTimeZoneIDLength     = 64
	GroupMaximumRoles                = 64
	GroupMaximumRoleIDLength         = GroupIdentifierLength
	GroupMaximumRoleLabelLength      = 120
	GroupMaximumLabelsPerRole        = 16
	GroupPurposeScheme               = "purpose://"
	GroupDefinitionHashTag           = "haven.group.definition.v1\n"
)

// ---- Role catalogue ------------------------------------------------------------------

// GroupRole is one role a group gives. The id means nothing
// (GroupIdentifier); the labels, one per language tag, are only for
// recognising it. They are group state outside the policy hash.
type GroupRole struct {
	ID     string
	Labels map[string]string
}

// GroupRoleCatalogue is closed (a list of roles) or open.
type GroupRoleCatalogue struct {
	Open  bool
	Roles []GroupRole
}

func (*GroupRoleCatalogue) ExcludedFromSignature() []string { return nil }

func (c GroupRoleCatalogue) wire() map[string]any {
	if c.Open {
		return map[string]any{"mode": "open"}
	}
	roles := make([]any, len(c.Roles))
	for i, role := range c.Roles {
		labels := map[string]any{}
		for locale, label := range role.Labels {
			labels[locale] = label
		}
		roles[i] = map[string]any{"id": role.ID, "labels": labels}
	}
	return map[string]any{"mode": "closed", "roles": roles}
}

// Allows is true when a role with this id may be proposed under the catalogue.
func (c GroupRoleCatalogue) Allows(roleID string) bool {
	if c.Open {
		return IsValidGroupRoleID(roleID)
	}
	for _, role := range c.Roles {
		if role.ID == roleID {
			return true
		}
	}
	return false
}

// Role is the role with this id, when the catalogue is closed and lists it.
func (c GroupRoleCatalogue) Role(roleID string) (GroupRole, bool) {
	if c.Open {
		return GroupRole{}, false
	}
	for _, role := range c.Roles {
		if role.ID == roleID {
			return role, true
		}
	}
	return GroupRole{}, false
}

// IsValidGroupRoleID: a role id is a GroupIdentifier, checked as given.
func IsValidGroupRoleID(id string) bool { return IsValidGroupIdentifier(id) }

// Validate: every id is well formed and used once; every role has at least
// one label, each under a well-formed language tag and one that can be
// shown; no two roles are shown with the same label in any language,
// compared as display names are. Uniqueness is checked on what ResolveText
// shows for every language that makes a difference (each key, its base
// language, and a language no role has), after every label is checked.
func (c GroupRoleCatalogue) Validate() error {
	if c.Open {
		return nil
	}
	if len(c.Roles) > GroupMaximumRoles {
		return fail(GroupInvalidRoleCatalogue)
	}
	seen := map[string]bool{}
	localeSet := map[string]bool{}
	for _, role := range c.Roles {
		if !IsValidGroupRoleID(role.ID) || seen[role.ID] || len(role.Labels) == 0 || len(role.Labels) > GroupMaximumLabelsPerRole {
			return fail(GroupInvalidRoleCatalogue)
		}
		seen[role.ID] = true
		locales := make([]string, 0, len(role.Labels))
		for locale := range role.Labels {
			locales = append(locales, locale)
		}
		sort.Strings(locales)
		for _, locale := range locales {
			label := role.Labels[locale]
			folded := FoldGroupDisplayName(label)
			if !IsValidGroupLabelLocale(locale) || label != trimWhite(label) || label == "" ||
				groupTextLength(label) > GroupMaximumRoleLabelLength || hasUnprintableInDisplayText(label) || folded == "" {
				return fail(GroupInvalidRoleCatalogue)
			}
			localeSet[locale] = true
			for _, piece := range strings.Split(locale, "-") {
				if piece != "" {
					localeSet[piece] = true
					break
				}
			}
		}
	}
	// "": a language no role has, shown through the fallback order.
	requested := make([]string, 0, len(localeSet)+1)
	for locale := range localeSet {
		requested = append(requested, locale)
	}
	sort.Strings(requested)
	requested = append([]string{""}, requested...)
	for _, locale := range requested {
		shown := map[string]bool{}
		for _, role := range c.Roles {
			resolved, ok := ResolveText(role.Labels, locale)
			if !ok {
				return fail(GroupInvalidRoleCatalogue)
			}
			folded := FoldGroupDisplayName(resolved.Value)
			if shown[folded] {
				return fail(GroupDuplicateRoleLabel)
			}
			shown[folded] = true
		}
	}
	return nil
}

// DecodeGroupRoleCatalogue decodes the wire form and validates it.
func DecodeGroupRoleCatalogue(data []byte) (GroupRoleCatalogue, error) {
	value, err := DecodeJSON(data)
	if err != nil {
		return GroupRoleCatalogue{}, fail(GroupUndecodable)
	}
	return catalogueFromWire(value)
}

func catalogueFromWire(value any) (GroupRoleCatalogue, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return GroupRoleCatalogue{}, fail(GroupUndecodable)
	}
	var catalogue GroupRoleCatalogue
	_, hasRoles := object["roles"]
	switch object["mode"] {
	case "open":
		if hasRoles {
			return GroupRoleCatalogue{}, fail(GroupUndecodable)
		}
		catalogue.Open = true
	case "closed":
		roles, ok := decodeRoles(object["roles"])
		if !ok {
			return GroupRoleCatalogue{}, fail(GroupUndecodable)
		}
		catalogue.Roles = roles
	default:
		return GroupRoleCatalogue{}, fail(GroupUndecodable)
	}
	if err := catalogue.Validate(); err != nil {
		return GroupRoleCatalogue{}, err
	}
	return catalogue, nil
}

func decodeRoles(value any) ([]GroupRole, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	roles := make([]GroupRole, 0, len(items))
	for _, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		id, okID := object["id"].(string)
		rawLabels, okLabels := object["labels"].(map[string]any)
		if !okID || !okLabels {
			return nil, false
		}
		labels := map[string]string{}
		for locale, raw := range rawLabels {
			label, ok := raw.(string)
			if !ok {
				return nil, false
			}
			labels[locale] = label
		}
		roles = append(roles, GroupRole{ID: id, Labels: labels})
	}
	return roles, true
}

// ---- Definition --------------------------------------------------------------------

// GroupTrust says what makes this the group: a start-time file (pinned, with
// an optional genesis window) or the node ledger.
type GroupTrust struct {
	NodeLedger       bool
	GenesisOpenUntil *string
}

// GroupDefinition is a checked definition.
type GroupDefinition struct {
	Anchor              GroupAnchor
	Names               GroupNames
	DisplayName         string
	CredentialType      string
	OwnershipTemplateID string
	// OwnerRoleID is the role the founders hold in policy version 1, and so
	// the policy's ownerRoleID. An id that means nothing.
	OwnerRoleID   string
	SealedAt      string
	TimeZoneID    string
	InitialRoles  GroupRoleCatalogue
	PurposePrefix string
	Founders      []IdentityPublicKeyDescriptor
	CustodianKey  IdentityPublicKeyDescriptor
	CellOwnerKey  IdentityPublicKeyDescriptor
	KeyCustody    string
	Messages      GroupMessageTable
	// Locale is the language the group's surfaces speak; nil is en-US.
	// Outside the definition hash.
	Locale *string
	Trust  GroupTrust
}

// DisplayLocale is the language labels are shown in.
func (d *GroupDefinition) DisplayLocale() string {
	if d.Locale != nil {
		return *d.Locale
	}
	return GroupLabelLocaleNeutral
}

// GroupDefinitionDraft is a definition before it is checked. Names nil gives
// the names derived from the anchor.
type GroupDefinitionDraft struct {
	GroupDefinition
	DerivedNames bool
}

func ownershipAgreement(templateID string) (OwnershipAgreement, bool) {
	for _, agreement := range OwnershipAgreementList {
		if agreement.TemplateID == templateID {
			return agreement, true
		}
	}
	return OwnershipAgreement{}, false
}

func groupDate(text string) (time.Time, bool) { return ParseISO8601(text) }

func isUsableGroupKey(descriptor IdentityPublicKeyDescriptor) bool {
	return descriptor.UUID != "" && groupTextLength(descriptor.UUID) <= GroupMaximumKeyUUIDLength &&
		!hasUnprintable(descriptor.UUID) && len(descriptor.PublicKey) > 0
}

// IsGroupTimeZoneID: UTC, or an IANA name of two or three parts in ASCII
// letters, digits, `_`, `+` and `-`, a letter first, at most 64 long.
func IsGroupTimeZoneID(id string) bool {
	if id == "UTC" {
		return true
	}
	if groupTextLength(id) > GroupMaximumTimeZoneIDLength {
		return false
	}
	parts := strings.Split(id, "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || !isASCIILetter([]rune(parts[0])[0]) {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if !isASCIILetter(r) && !isASCIIDigit(r) && r != '_' && r != '+' && r != '-' {
				return false
			}
		}
	}
	return true
}

func hasTimeZone(id string) bool {
	_, err := time.LoadLocation(id)
	return err == nil
}

func isGroupToken(text string, maximum int) bool {
	return text != "" && groupTextLength(text) <= maximum && !hasUnprintable(text) && !strings.ContainsFunc(text, isWhite)
}

// ValidateGroupDefinition is GroupDefinition(validating:).
func ValidateGroupDefinition(draft GroupDefinitionDraft) (*GroupDefinition, error) {
	d := draft.GroupDefinition
	if d.DisplayName != trimWhite(d.DisplayName) || d.DisplayName == "" ||
		groupTextLength(d.DisplayName) > GroupMaximumDisplayNameLength ||
		hasUnprintableInDisplayText(d.DisplayName) || FoldGroupDisplayName(d.DisplayName) == "" {
		return nil, fail(GroupInvalidDisplayName)
	}
	if !isGroupToken(d.CredentialType, GroupMaximumCredentialTypeLength) {
		return nil, fail(GroupInvalidCredentialType)
	}
	if _, ok := groupDate(d.SealedAt); !ok {
		return nil, fail(GroupInvalidDate, "sealedAt")
	}
	if !d.Trust.NodeLedger && d.Trust.GenesisOpenUntil != nil {
		if _, ok := groupDate(*d.Trust.GenesisOpenUntil); !ok {
			return nil, fail(GroupInvalidDate, "genesisOpenUntil")
		}
	}
	if !IsGroupTimeZoneID(d.TimeZoneID) || !hasTimeZone(d.TimeZoneID) {
		return nil, fail(GroupInvalidTimeZone)
	}
	if !strings.HasPrefix(d.PurposePrefix, GroupPurposeScheme) ||
		groupTextLength(d.PurposePrefix) <= groupTextLength(GroupPurposeScheme) ||
		!isGroupToken(d.PurposePrefix, GroupMaximumPurposePrefixLength) {
		return nil, fail(GroupInvalidPurposePrefix)
	}
	if err := d.InitialRoles.Validate(); err != nil {
		return nil, err
	}
	if d.Locale != nil && !IsValidGroupLabelLocale(*d.Locale) {
		return nil, fail(GroupInvalidLocale)
	}
	if !IsValidGroupIdentifier(d.OwnerRoleID) {
		return nil, fail(GroupInvalidOwnerRoleID)
	}
	agreement, ok := ownershipAgreement(d.OwnershipTemplateID)
	if !ok {
		return nil, fail(GroupUnknownOwnershipTemplate, d.OwnershipTemplateID)
	}
	if len(d.Founders) > GroupMaximumFounders {
		return nil, fail(GroupTooManyFounders)
	}
	if !isUsableGroupKey(d.CustodianKey) {
		return nil, fail(GroupInvalidKeyDescriptor, "custodianKey")
	}
	if !isUsableGroupKey(d.CellOwnerKey) {
		return nil, fail(GroupInvalidKeyDescriptor, "cellOwnerKey")
	}
	uuids := map[string]bool{}
	keys := map[string]bool{}
	for _, founder := range d.Founders {
		if !isUsableGroupKey(founder) {
			return nil, fail(GroupInvalidKeyDescriptor, "founders")
		}
		if uuids[founder.UUID] {
			return nil, fail(GroupDuplicateFounder, founder.UUID)
		}
		uuids[founder.UUID] = true
		if keys[string(founder.PublicKey)] {
			return nil, fail(GroupDuplicateFounderKey, founder.UUID)
		}
		keys[string(founder.PublicKey)] = true
	}
	if d.CustodianKey.UUID == d.CellOwnerKey.UUID || bytes.Equal(d.CustodianKey.PublicKey, d.CellOwnerKey.PublicKey) {
		return nil, fail(GroupCustodianIsCellOwner)
	}
	for _, group := range []IdentityPublicKeyDescriptor{d.CustodianKey, d.CellOwnerKey} {
		if uuids[group.UUID] || keys[string(group.PublicKey)] {
			return nil, fail(GroupFounderIsGroupIdentity, group.UUID)
		}
	}
	if len(d.Founders) > 0 {
		if _, err := agreement.SigningRules(len(d.Founders), d.OwnerRoleID, nil); err != nil {
			return nil, fail(GroupOwnershipTemplateUnmet)
		}
	}
	if draft.DerivedNames {
		d.Names = DerivedGroupNames(d.Anchor)
	}
	if d.Messages.Sentences == nil {
		d.Messages.Sentences = map[string]string{}
	}
	return &d, nil
}

// IssuerDID is the did:key of the custodian key.
func (d *GroupDefinition) IssuerDID() (string, error) { return DIDKey(d.CustodianKey) }

// WithTrust is the same definition under another trust anchor.
func (d *GroupDefinition) WithTrust(trust GroupTrust) (*GroupDefinition, error) {
	next := *d
	next.Trust = trust
	return ValidateGroupDefinition(GroupDefinitionDraft{GroupDefinition: next})
}

// ---- File format ---------------------------------------------------------------------

var (
	groupFileKeys = []string{"anchorID", "names", "displayName", "credentialType", "founders", "custodianKey",
		"cellOwnerKey", "ownershipTemplateID", "ownerRoleID", "sealedAt", "timeZoneID", "initialRoles", "purposePrefix",
		"keyCustody", "messages", "locale", "genesisOpenUntil"}
	groupDescriptorKeys = []string{"uuid", "displayName", "publicKey", "algorithm", "curveType"}
	groupNamesKeys      = []string{"group", "vault"}
	groupCatalogueKeys  = []string{"mode", "roles"}
	groupRoleKeys       = []string{"id", "labels"}
	curveAlgorithms     = []string{"ECDSA", "EdDSA", "ECIES", "EEECC", "ECDH", "X25519", "FHMQV"}
	curveTypes          = []string{"secp256k1", "P-256", "Curve25519"}
)

// DecodeGroupDefinition is GroupDefinition.decode: a start-time file, pinned.
func DecodeGroupDefinition(data []byte) (*GroupDefinition, error) {
	return decodeGroupDefinition(data, false)
}

// DecodeRecordedGroupDefinition is GroupDefinition.decodeRecorded: from a
// ledger record, no genesis window, anchored in the ledger.
func DecodeRecordedGroupDefinition(data []byte) (*GroupDefinition, error) {
	return decodeGroupDefinition(data, true)
}

// GroupDefinitionVerdict is "valid" or the reason code a file is refused with.
func GroupDefinitionVerdict(data []byte) string {
	_, err := DecodeGroupDefinition(data)
	return VerdictOf(err)
}

func holdsNull(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case map[string]any:
		for _, item := range v {
			if holdsNull(item) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if holdsNull(item) {
				return true
			}
		}
	}
	return false
}

func refuseUnknownKeys(value any, allowed []string, path string) error {
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !contains(allowed, key) {
			if path != "" {
				key = path + "." + key
			}
			return fail(GroupUnknownKey, key)
		}
	}
	return nil
}

// decodeDescriptorStrict is JSONDecoder on IdentityPublicKeyDescriptor.
func decodeDescriptorStrict(value any) (IdentityPublicKeyDescriptor, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return IdentityPublicKeyDescriptor{}, false
	}
	uuid, okUUID := object["uuid"].(string)
	key, okKey := object["publicKey"].(string)
	algorithm, okAlgorithm := object["algorithm"].(string)
	curve, okCurve := object["curveType"].(string)
	if !okUUID || !okKey || !okAlgorithm || !okCurve || !contains(curveAlgorithms, algorithm) || !contains(curveTypes, curve) {
		return IdentityPublicKeyDescriptor{}, false
	}
	publicKey, err := base64.StdEncoding.Strict().DecodeString(key)
	if err != nil {
		return IdentityPublicKeyDescriptor{}, false
	}
	descriptor := IdentityPublicKeyDescriptor{UUID: uuid, PublicKey: publicKey, Algorithm: algorithm, CurveType: curve}
	if raw, present := object["displayName"]; present && raw != nil {
		name, ok := raw.(string)
		if !ok {
			return IdentityPublicKeyDescriptor{}, false
		}
		descriptor.DisplayName = &name
	}
	if descriptor.PublicKey == nil {
		descriptor.PublicKey = []byte{}
	}
	return descriptor, true
}

func decodeGroupDefinition(data []byte, recorded bool) (*GroupDefinition, error) {
	value, err := DecodeJSON(data)
	top, ok := value.(map[string]any)
	if err != nil || !ok {
		return nil, fail(GroupNotAnObject)
	}
	if holdsNull(top) {
		return nil, fail(GroupNullValue)
	}
	if err := refuseUnknownKeys(top, groupFileKeys, ""); err != nil {
		return nil, err
	}
	if founders, ok := top["founders"].([]any); ok {
		for _, founder := range founders {
			if err := refuseUnknownKeys(founder, groupDescriptorKeys, "founders"); err != nil {
				return nil, err
			}
		}
	}
	for _, field := range []string{"custodianKey", "cellOwnerKey"} {
		if err := refuseUnknownKeys(top[field], groupDescriptorKeys, field); err != nil {
			return nil, err
		}
	}
	if err := refuseUnknownKeys(top["names"], groupNamesKeys, "names"); err != nil {
		return nil, err
	}
	if catalogue, ok := top["initialRoles"].(map[string]any); ok {
		if err := refuseUnknownKeys(catalogue, groupCatalogueKeys, "initialRoles"); err != nil {
			return nil, err
		}
		roles, _ := catalogue["roles"].([]any)
		for _, role := range roles {
			if err := refuseUnknownKeys(role, groupRoleKeys, "initialRoles.roles"); err != nil {
				return nil, err
			}
		}
	}
	if _, present := top["genesisOpenUntil"]; recorded && present {
		return nil, fail(GroupGenesisWindowNotAllowed)
	}

	// JSONDecoder on the file: every required key present and of its type.
	undecodable := fail(GroupUndecodable)
	text := func(key string) (string, bool) { s, ok := top[key].(string); return s, ok }
	var file struct {
		anchorID, displayName, credentialType, ownershipTemplateID, ownerRoleID, sealedAt, timeZoneID, purposePrefix, keyCustody string
		names                                                                                                                    *GroupNames
		founders                                                                                                                 []IdentityPublicKeyDescriptor
		custodianKey, cellOwnerKey                                                                                               IdentityPublicKeyDescriptor
		mode                                                                                                                     string
		roles                                                                                                                    []GroupRole
		hasRoles                                                                                                                 bool
		messages                                                                                                                 map[string]string
		genesisOpenUntil                                                                                                         *string
		locale                                                                                                                   *string
	}
	for key, target := range map[string]*string{"anchorID": &file.anchorID, "displayName": &file.displayName,
		"credentialType": &file.credentialType, "ownershipTemplateID": &file.ownershipTemplateID, "ownerRoleID": &file.ownerRoleID, "sealedAt": &file.sealedAt,
		"timeZoneID": &file.timeZoneID, "purposePrefix": &file.purposePrefix, "keyCustody": &file.keyCustody} {
		s, ok := text(key)
		if !ok {
			return nil, undecodable
		}
		*target = s
	}
	if raw, present := top["names"]; present {
		object, ok := raw.(map[string]any)
		group, okGroup := object["group"].(string)
		vault, okVault := object["vault"].(string)
		if !ok || !okGroup || !okVault {
			return nil, undecodable
		}
		file.names = &GroupNames{Group: group, Vault: vault}
	}
	founders, ok := top["founders"].([]any)
	if !ok {
		return nil, undecodable
	}
	for _, raw := range founders {
		founder, ok := decodeDescriptorStrict(raw)
		if !ok {
			return nil, undecodable
		}
		file.founders = append(file.founders, founder)
	}
	if file.custodianKey, ok = decodeDescriptorStrict(top["custodianKey"]); !ok {
		return nil, undecodable
	}
	if file.cellOwnerKey, ok = decodeDescriptorStrict(top["cellOwnerKey"]); !ok {
		return nil, undecodable
	}
	catalogue, ok := top["initialRoles"].(map[string]any)
	if !ok {
		return nil, undecodable
	}
	if file.mode, ok = catalogue["mode"].(string); !ok {
		return nil, undecodable
	}
	if raw, present := catalogue["roles"]; present {
		if file.roles, ok = decodeRoles(raw); !ok {
			return nil, undecodable
		}
		file.hasRoles = true
	}
	if raw, present := top["messages"]; present {
		object, ok := raw.(map[string]any)
		if !ok {
			return nil, undecodable
		}
		file.messages = map[string]string{}
		for key, item := range object {
			sentence, ok := item.(string)
			if !ok {
				return nil, undecodable
			}
			file.messages[key] = sentence
		}
	}
	if raw, present := top["genesisOpenUntil"]; present {
		until, ok := raw.(string)
		if !ok {
			return nil, undecodable
		}
		file.genesisOpenUntil = &until
	}
	if raw, present := top["locale"]; present {
		locale, ok := raw.(string)
		if !ok {
			return nil, undecodable
		}
		file.locale = &locale
	}

	anchor, err := ParseGroupAnchor(file.anchorID)
	if err != nil {
		return nil, fail(GroupInvalidAnchor)
	}
	draft := GroupDefinitionDraft{DerivedNames: file.names == nil}
	if file.names != nil {
		names, err := ValidateGroupNames(file.names.Group, file.names.Vault)
		if err != nil {
			return nil, fail(GroupInvalidNames, VerdictOf(err))
		}
		draft.Names = names
	}
	switch {
	case file.mode == "open" && !file.hasRoles:
		draft.InitialRoles = GroupRoleCatalogue{Open: true}
	case file.mode == "closed" && file.hasRoles:
		draft.InitialRoles = GroupRoleCatalogue{Roles: file.roles}
	default:
		return nil, fail(GroupInvalidRoleCatalogue)
	}
	if file.keyCustody != KeyCustodyNonExportableRequired && file.keyCustody != KeyCustodySoftwareTestKey {
		return nil, undecodable
	}
	messages, err := ValidateGroupMessageTable(file.messages)
	if err != nil {
		return nil, fail(GroupInvalidMessages, VerdictOf(err))
	}
	draft.Anchor = anchor
	draft.DisplayName = file.displayName
	draft.CredentialType = file.credentialType
	draft.OwnershipTemplateID = file.ownershipTemplateID
	draft.OwnerRoleID = file.ownerRoleID
	draft.Locale = file.locale
	draft.SealedAt = file.sealedAt
	draft.TimeZoneID = file.timeZoneID
	draft.PurposePrefix = file.purposePrefix
	draft.Founders = file.founders
	draft.CustodianKey = file.custodianKey
	draft.CellOwnerKey = file.cellOwnerKey
	draft.KeyCustody = file.keyCustody
	draft.Messages = messages
	draft.Trust = GroupTrust{NodeLedger: recorded, GenesisOpenUntil: file.genesisOpenUntil}
	return ValidateGroupDefinition(draft)
}

func descriptorWire(d IdentityPublicKeyDescriptor) map[string]any {
	wire, _ := ToWire(&d)
	return wire
}

func descriptorsWire(list []IdentityPublicKeyDescriptor) []any {
	out := make([]any, len(list))
	for i, d := range list {
		out[i] = descriptorWire(d)
	}
	return out
}

func (d *GroupDefinition) fileWire() map[string]any {
	messages := map[string]any{}
	for code, sentence := range d.Messages.Sentences {
		messages[code] = sentence
	}
	wire := map[string]any{
		"anchorID":            d.Anchor.ID,
		"names":               map[string]any{"group": d.Names.Group, "vault": d.Names.Vault},
		"displayName":         d.DisplayName,
		"credentialType":      d.CredentialType,
		"founders":            descriptorsWire(d.Founders),
		"custodianKey":        descriptorWire(d.CustodianKey),
		"cellOwnerKey":        descriptorWire(d.CellOwnerKey),
		"ownershipTemplateID": d.OwnershipTemplateID,
		"ownerRoleID":         d.OwnerRoleID,
		"sealedAt":            d.SealedAt,
		"timeZoneID":          d.TimeZoneID,
		"initialRoles":        d.InitialRoles.wire(),
		"purposePrefix":       d.PurposePrefix,
		"keyCustody":          d.KeyCustody,
		"messages":            messages,
	}
	if d.Locale != nil {
		wire["locale"] = *d.Locale
	}
	if !d.Trust.NodeLedger && d.Trust.GenesisOpenUntil != nil {
		wire["genesisOpenUntil"] = *d.Trust.GenesisOpenUntil
	}
	return wire
}

// CanonicalFileData is the definition as one fixed sequence of bytes.
func (d *GroupDefinition) CanonicalFileData() ([]byte, error) {
	return CanonicalJSON(d.fileWire(), FoundationOrder)
}

// DefinitionHashInput is the tag and the canonical fields without the
// initial roles, the sentences, the language and the trust anchor.
func (d *GroupDefinition) DefinitionHashInput() ([]byte, error) {
	wire := d.fileWire()
	delete(wire, "initialRoles")
	delete(wire, "messages")
	delete(wire, "locale")
	delete(wire, "genesisOpenUntil")
	canonical, err := CanonicalJSON(wire, FoundationOrder)
	if err != nil {
		return nil, err
	}
	return append([]byte(GroupDefinitionHashTag), canonical...), nil
}

// DefinitionHash is SHA-256 of DefinitionHashInput.
func (d *GroupDefinition) DefinitionHash() ([]byte, error) {
	input, err := d.DefinitionHashInput()
	if err != nil {
		return nil, err
	}
	return SHA256(input), nil
}

// InitialPolicy is policy version 1: the founders are the owners.
func (d *GroupDefinition) InitialPolicy() (*GovernancePolicy, error) {
	if len(d.Founders) == 0 {
		return nil, fail(GroupNoFounders)
	}
	agreement, ok := ownershipAgreement(d.OwnershipTemplateID)
	if !ok {
		return nil, fail(GroupUnknownOwnershipTemplate, d.OwnershipTemplateID)
	}
	return OwnerGroup{PolicyID: d.Anchor.ID, Version: 1, Owners: d.Founders, Agreement: agreement,
		OwnerRoleID: d.OwnerRoleID, ValidFrom: d.SealedAt}.Policy()
}

// UnsignedSeal is the seal the founders sign, without signatures.
func (d *GroupDefinition) UnsignedSeal() (*OrganizationGenesisSeal, error) {
	policy, err := d.InitialPolicy()
	if err != nil {
		return nil, err
	}
	hash, err := policy.PolicyHash()
	if err != nil {
		return nil, err
	}
	return &OrganizationGenesisSeal{Version: 1, Kind: "organization", AnchorID: d.Anchor.ID, DisplayName: d.DisplayName,
		InitialPolicyHash: hash, CustodianKey: d.CustodianKey, Founders: d.Founders, SealedAt: d.SealedAt,
		Signatures: []OrganizationFounderSignature{}}, nil
}

// ExpectedSealHash is the seal hash a stored vault must match.
func (d *GroupDefinition) ExpectedSealHash() ([]byte, error) {
	seal, err := d.UnsignedSeal()
	if err != nil {
		return nil, err
	}
	return seal.SealHash()
}

// GenesisIsOpen is true while a pinned definition's own window is open.
func (d *GroupDefinition) GenesisIsOpen(now time.Time) bool {
	if len(d.Founders) == 0 || d.Trust.NodeLedger || d.Trust.GenesisOpenUntil == nil {
		return false
	}
	until, ok := groupDate(*d.Trust.GenesisOpenUntil)
	return ok && now.Before(until)
}

// FoldedDisplayName is the display name in the form it is compared in.
func (d *GroupDefinition) FoldedDisplayName() string { return FoldGroupDisplayName(d.DisplayName) }

// GroupIdentityContext is one identity a group needs in the host's identity vault.
type GroupIdentityContext struct {
	Anchor  GroupAnchor
	Context string
	Role    string // "cellOwner" or "custodian"
	Key     IdentityPublicKeyDescriptor
}

// GroupIdentityContexts: for each definition its cell owner, then its custodian.
func GroupIdentityContexts(definitions []*GroupDefinition) []GroupIdentityContext {
	var out []GroupIdentityContext
	for _, d := range definitions {
		out = append(out,
			GroupIdentityContext{Anchor: d.Anchor, Context: d.Anchor.OwnerContext(), Role: "cellOwner", Key: d.CellOwnerKey},
			GroupIdentityContext{Anchor: d.Anchor, Context: d.Anchor.CustodianContext(), Role: "custodian", Key: d.CustodianKey})
	}
	return out
}

func shareKey(a, b []IdentityPublicKeyDescriptor) bool {
	for _, x := range a {
		for _, y := range b {
			if x.UUID == y.UUID || bytes.Equal(x.PublicKey, y.PublicKey) {
				return true
			}
		}
	}
	return false
}

// Conflict is what other shares with d that two groups on one node may not, or "".
func (d *GroupDefinition) Conflict(other *GroupDefinition) string {
	if d.Anchor == other.Anchor {
		return GroupConflictAnchor
	}
	for _, mine := range d.Names.FoldedNames() {
		if contains(other.Names.FoldedNames(), mine) {
			return GroupConflictCellName
		}
	}
	mine := []IdentityPublicKeyDescriptor{d.CellOwnerKey, d.CustodianKey}
	theirs := []IdentityPublicKeyDescriptor{other.CellOwnerKey, other.CustodianKey}
	if shareKey(mine, theirs) {
		return GroupConflictGroupKey
	}
	if shareKey(mine, other.Founders) || shareKey(theirs, d.Founders) {
		return GroupConflictFounderIsGroupID
	}
	if d.FoldedDisplayName() == other.FoldedDisplayName() {
		return GroupConflictDisplayName
	}
	return ""
}

// FirstGroupConflict is the first pair that may not be on one node together.
func FirstGroupConflict(definitions []*GroupDefinition) (first, second GroupAnchor, conflict string) {
	for i, d := range definitions {
		for _, other := range definitions[i+1:] {
			if c := d.Conflict(other); c != "" {
				return d.Anchor, other.Anchor, c
			}
		}
	}
	return GroupAnchor{}, GroupAnchor{}, ""
}
