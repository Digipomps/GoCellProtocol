// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// The keys, grants and codes a group's two cells and the node directory share
// with their callers (GroupEntityContract.swift, GroupDirectoryCell+Access.swift),
// the `groupRole` Agreement condition a consumer publishes
// (GroupRoleCondition.swift), and the contract object group.contract holds.

import (
	"encoding/base64"
	"encoding/json"
	"sort"
	"strconv"
)

// The group cell.
const (
	GroupContractLabel        = "group"
	GroupReadPermission       = "r---"
	GroupWritePermission      = "-w--"
	GroupNodeOwnerMutation    = "-w-s"
	GroupUnknownPurpose       = "purpose://prompt.unknown"
	VaultContractLabel        = "vault"
	VaultOperatorAdmission    = "admission.operator"
	DirectoryContractLabel    = "groups"
	DirectoryAdmissionKeypath = "target.admission.admitted"
)

var (
	GroupOpenKeys  = []string{"admission.admitted", "identity.describe", "credentials.mine", "status.list"}
	GroupReadKeys  = []string{"state", "log", "genesis.seal"}
	GroupWriteKeys = []string{"genesis.create", "proposal.create", "proposal.challenge", "proposal.approve",
		"proposal.reject", "owner.propose", "agreement.propose", "agreement.template.set", "role.revoke", "role.new",
		"newRole.recipient.set", "newRole.validUntil.set", "newRole.role.set", "newRole.cohort.set", "newRole.submit",
		"newRole.cancel", "catalogue.propose"}
	GroupPurposeNames = []string{"owns-cells", "vault", "genesis", "owners", "roles", "revoke", "approve",
		"owner-surface", "ownership-agreement", "owner-onboarding"}

	VaultOwnerOnlyReads     = []string{"state", "ledger"}
	VaultOwnerOnlyMutations = []string{"genesis", "propose", "sign"}
	VaultOperatorKeys       = []string{"operate.state", "operate.stop", "operate.resume"}

	DirectoryOpenKeys       = []string{"admission.admitted", "identity.describe"}
	DirectoryReadKeys       = []string{"groups.mine", "groups.policy", "groups.head"}
	DirectoryWriteKeys      = []string{"groups.verify"}
	DirectoryCreationKeys   = []string{"create.prepare", "create.confirm", "create.cancel"}
	DirectoryNodeOwnerReads = []string{"operate.state"}
	DirectoryNodeOwnerWrite = []string{"declare.prepare", "declare.confirm", "genesis.open", "operate.stop",
		"operate.resume", "trust.list"}

	// GroupEntityRefusalCodes in Swift's order.
	GroupEntityRefusalCodes = []string{"deployment_missing", "cell_owner_unavailable", "cell_owner_not_expected",
		"custodian_unavailable", "custodian_key_not_expected", "software_key_not_allowed", "snapshot_missing",
		"snapshot_undecodable", "snapshot_schema_unsupported", "seal_not_expected", "credential_type_not_expected",
		"policy_chain_invalid", "journal_invalid", "status_list_invalid", "credentials_invalid",
		"custodian_key_mismatch", "restore_failed", "cell_storage_missing", "cell_storage_unavailable",
		"cell_restore_rejected", "log_undecodable", "vault_behind_group_log", "vault_unreachable",
		"group_binding_mismatch", "not_registered", "definition_conflict", "vault_binding_mismatch",
		"storage_missing", "ledger_unavailable", "ledger_invalid", "key_store_not_durable", "creation_closed",
		"creation_limit", "display_name_taken", "owner_descriptor_label_differs", "host_already_attached",
		"catalogue_invalid"}
)

// GroupAcceptedPurposes is every purpose name under a definition's prefix.
func GroupAcceptedPurposes(prefix string) []string {
	out := make([]string, len(GroupPurposeNames))
	for i, name := range GroupPurposeNames {
		out[i] = prefix + name
	}
	return out
}

// GroupCreationPolicy is how a node lets groups be created at runtime:
// "closed", "nodeOwnerApproval" or "credential".
type GroupCreationPolicy struct {
	Kind                string
	CredentialType      string
	TrustContext        string
	MaxGroupsPerCreator int
}

func (p GroupCreationPolicy) IsClosed() bool { return p.Kind == "closed" }

// DirectoryAdmissionPolicy: automatic while creation is closed, the node
// owner's approval otherwise.
func DirectoryAdmissionPolicy(creation GroupCreationPolicy) string {
	if creation.IsClosed() {
		return "automaticWhenConditionsMet"
	}
	return "ownerApprovalRequired"
}

// DirectoryTemplateGrants is `<keypath>:<permission>` for each grant of the
// directory's template.
func DirectoryTemplateGrants(creation GroupCreationPolicy) []string {
	var grants []string
	for _, key := range DirectoryReadKeys {
		grants = append(grants, key+":"+GroupReadPermission)
	}
	writes := append([]string{}, DirectoryWriteKeys...)
	if !creation.IsClosed() {
		writes = append(writes, DirectoryCreationKeys...)
	}
	for _, key := range writes {
		grants = append(grants, key+":"+GroupWritePermission)
	}
	return grants
}

func strings_(list []string) []any {
	out := make([]any, len(list))
	for i, item := range list {
		out[i] = item
	}
	return out
}

func sortedStrings(list []string) []any {
	copied := append([]string{}, list...)
	sort.Strings(copied)
	return strings_(copied)
}

func directoryContractObject() map[string]any {
	row := func(method, permission, access string) map[string]any {
		return map[string]any{"method": method, "permission": permission, "access": access}
	}
	keys := map[string]any{}
	for _, key := range DirectoryOpenKeys {
		keys[key] = row("get", GroupReadPermission, "open")
	}
	for _, key := range DirectoryReadKeys {
		keys[key] = row("get", GroupReadPermission, "agreement")
	}
	for _, key := range DirectoryWriteKeys {
		keys[key] = row("set", GroupWritePermission, "agreement")
	}
	for _, key := range DirectoryCreationKeys {
		keys[key] = row("set", GroupWritePermission, "agreementWhileCreationOpen")
	}
	for _, key := range DirectoryNodeOwnerReads {
		keys[key] = row("get", GroupReadPermission, "nodeOwner")
	}
	for _, key := range DirectoryNodeOwnerWrite {
		keys[key] = row("set", GroupNodeOwnerMutation, "nodeOwner")
	}
	admission := map[string]any{}
	for name, policy := range map[string]GroupCreationPolicy{
		"closed":            {Kind: "closed"},
		"nodeOwnerApproval": {Kind: "nodeOwnerApproval", MaxGroupsPerCreator: 5},
		"credential":        {Kind: "credential", CredentialType: "CreatorCredential", TrustContext: "group-creators", MaxGroupsPerCreator: 5},
	} {
		admission[name] = map[string]any{"policy": DirectoryAdmissionPolicy(policy), "grants": sortedStrings(DirectoryTemplateGrants(policy))}
	}
	return map[string]any{
		"label":              DirectoryContractLabel,
		"cellName":           GroupDirectoryCellName,
		"keys":               keys,
		"admissionCondition": map[string]any{"type": "lookup", "keypath": DirectoryAdmissionKeypath, "expectedValue": true},
		"admission":          admission,
	}
}

func groupLedgerContractObject() map[string]any {
	var withHashes []string
	for _, kind := range GroupLedgerKinds {
		if groupLedgerCarriesHashes(kind) {
			withHashes = append(withHashes, kind)
		}
	}
	return map[string]any{
		"recordHashTag":               GroupLedgerRecordHashTag,
		"headSigningTag":              GroupLedgerHeadSignTag,
		"originTag":                   GroupLedgerOriginTag,
		"originHashBase64":            base64Std(GroupLedgerOriginHash),
		"kinds":                       strings_(GroupLedgerKinds),
		"kindsWithHashes":             strings_(withHashes),
		"verdicts":                    strings_(GroupLedgerVerdicts),
		"appendRefusals":              strings_(GroupLedgerAppendRefusals),
		"receiptVerdicts":             strings_(GroupReceiptVerdicts),
		"maximumReservationSeconds":   GroupLedgerMaximumReservationSeconds,
		"maximumGenesisWindowSeconds": GroupLedgerMaximumGenesisWindowSeconds,
		"reasonLength":                []any{GroupLedgerMinimumReasonLength, GroupLedgerMaximumReasonLength},
		"maximumCellUUIDLength":       GroupLedgerMaximumCellUUIDLength,
	}
}

func hexRune(r rune) string { return strconv.FormatInt(int64(r), 16) }

// GroupContractObject is group.contract: what the code says, not what a file says.
// tableDigest is GroupTextRulesDigest(), passed in because it reads all of Unicode.
func GroupContractObject(tableDigest string) map[string]any {
	messageCodes := map[string]any{}
	for _, code := range GroupMessageCodes() {
		entry := map[string]any{
			"placeholders":         strings_(GroupMessagePlaceholders(code)),
			"requiredPlaceholders": strings_(GroupMessageRequiredPlaceholders(code)),
			"kind":                 GroupMessageKind(code),
			"neutralEnglish":       GroupMessageNeutralEnglish(code),
		}
		if surface := GroupMessageSurface(code); surface != "" {
			entry["surface"] = surface
		}
		if code == GroupMessageValidUntilHint {
			entry["unwordedIsLowercased"] = GroupMessageDateFormat
		}
		if wider := GroupMessageUnwordedFallsBackTo(code); wider != "" {
			entry["unwordedFallsBackTo"] = wider
		}
		messageCodes[code] = entry
	}
	ranges := make([]any, len(GroupInvisibleRanges))
	for i, span := range GroupInvisibleRanges {
		ranges[i] = []any{hexRune(span[0]), hexRune(span[1])}
	}
	joiners := make([]any, len(GroupJoiners))
	for i, r := range GroupJoiners {
		joiners[i] = hexRune(r)
	}
	return map[string]any{
		"group": map[string]any{
			"label": GroupContractLabel, "open": strings_(GroupOpenKeys), "read": strings_(GroupReadKeys),
			"write": strings_(GroupWriteKeys), "readPermission": GroupReadPermission,
			"writePermission": GroupWritePermission, "purposeNames": strings_(GroupPurposeNames),
			"unknownPurpose": GroupUnknownPurpose,
		},
		"vault": map[string]any{
			"label": VaultContractLabel, "ownerOnlyReads": sortedStrings(VaultOwnerOnlyReads),
			"ownerOnlyMutations": sortedStrings(VaultOwnerOnlyMutations), "operatorAdmission": VaultOperatorAdmission,
			"operator": strings_(VaultOperatorKeys),
		},
		"refusalCodes":      strings_(GroupEntityRefusalCodes),
		"nonceRefusalCodes": strings_(GroupNonceRefusalCodes),
		"approval": map[string]any{
			"domainSeparator": GroupApprovalDomainSeparator, "maximumAgeSeconds": GroupApprovalMaximumAgeSeconds,
			"nonceLength": GroupApprovalNonceLength, "maximumOutstanding": GroupNonceMaximumOutstanding,
			"maximumOutstandingPerApprover": GroupNonceMaximumPerApprover,
		},
		"messageCodes": messageCodes,
		"textRules": map[string]any{
			"lengthUnit":               "unicode-scalar",
			"maximumUnicodeAge":        GroupMaximumUnicodeAge,
			"refusedGeneralCategories": strings_([]string{"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"}),
			"invisibleRangesHex":       ranges,
			"joinersHex":               joiners,
			"tableSHA256Hex":           tableDigest,
			"limits": map[string]any{
				"displayName": GroupMaximumDisplayNameLength, "credentialType": GroupMaximumCredentialTypeLength,
				"purposePrefix": GroupMaximumPurposePrefixLength, "keyUUID": GroupMaximumKeyUUIDLength,
				"timeZoneID": GroupMaximumTimeZoneIDLength, "founders": GroupMaximumFounders,
				"roles": GroupMaximumRoles, "roleID": GroupMaximumRoleIDLength, "roleLabel": GroupMaximumRoleLabelLength,
				"sentence": GroupMaximumSentenceLength, "separator": GroupMaximumSeparatorLength,
				"keyNoteLetters": GroupMinimumKeyNoteLetters,
			},
		},
		"proposalEventKinds": sortedStrings(GroupProposalEventKinds),
		"ledger":             groupLedgerContractObject(),
		"directory":          directoryContractObject(),
	}
}

// ---- The groupRole condition -------------------------------------------------------------

// Role condition faults, in Swift's order.
const (
	GroupRoleInvalidAnchor        = "invalid_anchor"
	GroupRoleIssuerNotDIDKey      = "issuer_not_did_key"
	GroupRoleRoleMissing          = "role_missing"
	GroupRoleRoleInvalid          = "role_invalid"
	GroupRoleKeypathNotRequesters = "keypath_not_requesters"
	GroupRoleTrustContextMissing  = "trust_context_missing"
	GroupRoleConditionType        = "groupRole"
)

// GroupRoleCondition is the condition a consumer's Agreement template carries:
// the requester presents a role credential of this group.
type GroupRoleCondition struct {
	UUID                 string  `wire:"uuid"`
	Name                 string  `wire:"name"`
	OrganizationAnchorID string  `wire:"organizationAnchorID"`
	IssuerDID            string  `wire:"issuerDID"`
	Role                 string  `wire:"role"`
	CredentialType       *string `wire:"credentialType,opt"`
	CredentialKeypath    string  `wire:"credentialKeypath"`
	TrustContextID       string  `wire:"trustContextID"`
}

func (*GroupRoleCondition) ExcludedFromSignature() []string { return nil }

// Fault is the first reason the condition cannot be checked, or "".
func (c *GroupRoleCondition) Fault() string {
	if _, err := ParseGroupAnchor(c.OrganizationAnchorID); err != nil {
		return GroupRoleInvalidAnchor
	}
	if rest, ok := characterPrefix(c.IssuerDID, "did:key:"); !ok || rest == "" {
		return GroupRoleIssuerNotDIDKey
	}
	if c.Role == "" {
		return GroupRoleRoleMissing
	}
	// The id as given, not trimmed: a role is a GroupIdentifier.
	if !IsValidGroupIdentifier(c.Role) {
		return GroupRoleRoleInvalid
	}
	if _, ok := c.CredentialPath(); !ok {
		return GroupRoleKeypathNotRequesters
	}
	if trimWhite(c.TrustContextID) == "" {
		return GroupRoleTrustContextMissing
	}
	return ""
}

// CredentialPath is the trimmed keypath after `identity.`: where the
// requester's own identity holds the credential.
func (c *GroupRoleCondition) CredentialPath() (string, bool) {
	rest, ok := characterPrefix(trimWhite(c.CredentialKeypath), "identity.")
	return rest, ok && rest != ""
}

// GroupRoleRequirement is what a checkable condition asks of a credential.
type GroupRoleRequirement struct {
	Anchor         GroupAnchor
	IssuerDID      string
	Role           string
	CredentialType *string
}

// Requirement is nil when the condition has a fault.
func (c *GroupRoleCondition) Requirement() *GroupRoleRequirement {
	if c.Fault() != "" {
		return nil
	}
	anchor, _ := ParseGroupAnchor(c.OrganizationAnchorID)
	requirement := &GroupRoleRequirement{Anchor: anchor, IssuerDID: c.IssuerDID, Role: c.Role}
	if c.CredentialType != nil {
		if trimmed := trimWhite(*c.CredentialType); trimmed != "" {
			requirement.CredentialType = &trimmed
		}
	}
	return requirement
}

// GroupRoleTemplate is an Agreement template whose conditions are read as
// `groupRole` conditions. The rest of the Agreement is kept as written.
type GroupRoleTemplate struct {
	wire       map[string]any
	Conditions []GroupRoleCondition
}

// DecodeGroupRoleTemplate decodes an Agreement template the way a runtime
// does: undecodable unless it is an Agreement whose conditions are all
// `groupRole` and decode.
func DecodeGroupRoleTemplate(data []byte) (*GroupRoleTemplate, error) {
	undecodable := fail(GroupUndecodable)
	value, err := DecodeJSON(data)
	object, ok := value.(map[string]any)
	if err != nil || !ok {
		return nil, undecodable
	}
	// Agreement(from:): name and owner are required; the lists are lists.
	if _, ok := object["name"].(string); !ok {
		return nil, undecodable
	}
	if _, ok := object["owner"].(map[string]any); !ok {
		return nil, undecodable
	}
	for _, key := range []string{"signatories", "grants"} {
		if raw, present := object[key]; present {
			if _, ok := raw.([]any); !ok {
				return nil, undecodable
			}
		}
	}
	if raw, present := object["uuid"]; present && raw != nil {
		if _, ok := raw.(string); !ok {
			return nil, undecodable
		}
	}
	if raw, present := object["duration"]; present && raw != nil {
		number, ok := raw.(json.Number)
		if !ok {
			return nil, undecodable
		}
		if _, err := number.Int64(); err != nil {
			return nil, undecodable
		}
	}
	raw, _ := object["conditions"].([]any)
	if len(raw) == 0 {
		return nil, undecodable
	}
	template := &GroupRoleTemplate{wire: object}
	for _, item := range raw {
		typed, ok := item.(map[string]any)
		if !ok || typed["type"] != GroupRoleConditionType {
			return nil, undecodable
		}
		var condition GroupRoleCondition
		if err := FromWire(typed["condition"], &condition); err != nil {
			return nil, undecodable
		}
		template.Conditions = append(template.Conditions, condition)
	}
	return template, nil
}

// Verdict is the first condition's fault, or "valid".
func (t *GroupRoleTemplate) Verdict() string {
	for i := range t.Conditions {
		if fault := t.Conditions[i].Fault(); fault != "" {
			return fault
		}
	}
	return "valid"
}

// Encoded is the template encoded again (sorted keys), each condition from
// its decoded form.
func (t *GroupRoleTemplate) Encoded() ([]byte, error) {
	copied := make(map[string]any, len(t.wire))
	for key, value := range t.wire {
		copied[key] = value
	}
	conditions := make([]any, len(t.Conditions))
	for i := range t.Conditions {
		wire, err := ToWire(&t.Conditions[i])
		if err != nil {
			return nil, err
		}
		conditions[i] = map[string]any{"type": GroupRoleConditionType, "condition": wire}
	}
	copied["conditions"] = conditions
	return CanonicalJSON(copied, FoundationOrder)
}

// GroupRoleTemplateVerdict is "valid", a fault code or "undecodable".
func GroupRoleTemplateVerdict(data []byte) string {
	template, err := DecodeGroupRoleTemplate(data)
	if err != nil {
		return VerdictOf(err)
	}
	return template.Verdict()
}

func base64Std(data []byte) string { return base64.StdEncoding.EncodeToString(data) }
