// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// purpose://candidate.medlemsbevis-gruppe.national-id-admits.one-per-number
//
// The group keeps an HMAC of a national identity number under its own key,
// never the number. Whoever holds the key can try every number, so the key
// must stay secret. A second nationality, a D-nummer that became a
// fødselsnummer, or a new number after a change of legal gender are different
// numbers and so different pseudonyms.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// NationalIDPseudonymDomain separates this HMAC from any other use of the key.
const NationalIDPseudonymDomain = "haven.group-national-id-pseudonym.v1"

// GroupNationalIDPseudonym is GroupNationalIDPseudonym.derive: hex
// HMAC-SHA256 under key of the domain, group anchor id, country and number
// (spaces removed), each as a 4-byte big-endian length and its UTF-8 bytes.
// Only country "NO" is supported.
func GroupNationalIDPseudonym(key []byte, groupAnchorID, country, number string) (string, error) {
	if len(key) < 32 {
		return "", fail("keyTooShort")
	}
	if country != "NO" {
		return "", fail("unknownCountry", country)
	}
	digits := strings.ReplaceAll(number, " ", "")
	if len(digits) != 11 {
		return "", fail("malformedNumber")
	}
	for _, ch := range digits {
		if ch < '0' || ch > '9' {
			return "", fail("malformedNumber")
		}
	}
	mac := hmac.New(sha256.New, key)
	for _, field := range []string{NationalIDPseudonymDomain, groupAnchorID, country, digits} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		mac.Write(length[:])
		mac.Write([]byte(field))
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// ---- The membership cell (iteration 6, access-in-agreement) --------------------------
//
// Moderators admit and remove members through a cell of their own, with its
// own Agreement template; the group cell stays for owners only. A holder of
// a credential the group issued reads its own roles there too (label
// myRole, key state: «Mine roller»): the template's condition
// (admission.agreement) admits a moderator or such a holder, and every
// moderator key asks admission.admitted again. Mirrors
// GroupEntityContract.swift (GroupMembershipContract) and
// GovernancePolicy+Access.swift.

const (
	MembershipContractLabel = "membership"
	// GroupMembershipCellSuffix is GroupNames.membershipSuffix: the
	// membership cell is named after the group cell.
	GroupMembershipCellSuffix = "-membership"
	// GroupAdmissionKeypath is the group cell template's one condition.
	GroupAdmissionKeypath = "target.admission.admitted"
	// MembershipAgreementKeypath is the membership cell template's one
	// condition: a moderator, or a holder of a credential the group issued
	// to the requester's key.
	MembershipAgreementKeypath = "target.admission.agreement"
	// MembershipModeratorCheck is the key every moderator key of the
	// membership cell asks again at every call.
	MembershipModeratorCheck = "admission.admitted"
	// MembershipHolderLabel is the label «Mine roller» reads the
	// membership cell by: myRole.state.roles.
	MembershipHolderLabel = "myRole"
)

var (
	MembershipOpenKeys          = []string{"admission.admitted", "admission.agreement"}
	MembershipReadKeys          = []string{"proposals.mine", "state"}
	MembershipWriteKeys         = []string{"admit.propose", "revoke.propose", "proposal.challenge", "proposal.approve", "proposal.reject"}
	MembershipPurposeNames      = []string{"access-in-agreement"}
	MembershipCellActionClasses = append([]string{}, MembershipActions...)
)

// MembershipCellName is the name of a group's membership cell.
func (n GroupNames) MembershipCellName() string { return n.Group + GroupMembershipCellSuffix }

func anyRoleIn(roles []string, wanted map[string]bool) bool {
	for _, role := range roles {
		if wanted[role] {
			return true
		}
	}
	return false
}

func rolesOf(rules []SigningRule) map[string]bool {
	out := map[string]bool{}
	for _, role := range clauseRoles(rules) {
		out[role] = true
	}
	return out
}

// DecidingRules is GovernancePolicy.decidingRules: the amendment rule alone
// for policy.amend, every rule covering the class otherwise.
func (p *GovernancePolicy) DecidingRules(actionClass string) []SigningRule {
	if actionClass == ActionPolicyAmend {
		var out []SigningRule
		for _, rule := range p.Rules {
			if rule.RuleID == p.AmendmentRuleID {
				out = append(out, rule)
			}
		}
		return out
	}
	return p.RulesCovering(actionClass)
}

// MemberActingOn is GovernancePolicy.member(_:actingOn:): the member whose
// key presented has (uuid, key, algorithm, curve; never the display name),
// holding a role a rule deciding actionClass requires.
func (p *GovernancePolicy) MemberActingOn(presented IdentityPublicKeyDescriptor, actionClass string) *OrganizationMember {
	roles := rolesOf(p.DecidingRules(actionClass))
	if len(roles) == 0 {
		return nil
	}
	for i := range p.Members {
		if sameKeyMaterial(p.Members[i].Identity, presented) && anyRoleIn(p.Members[i].Roles, roles) {
			return &p.Members[i]
		}
	}
	return nil
}

// MembershipCellRoles are the roles a rule naming membership.admit or
// membership.revoke requires. A wildcard rule names neither.
func (p *GovernancePolicy) MembershipCellRoles() map[string]bool {
	var rules []SigningRule
	for _, rule := range p.Rules {
		for _, class := range rule.ActionClasses {
			if contains(MembershipCellActionClasses, class) {
				rules = append(rules, rule)
				break
			}
		}
	}
	return rolesOf(rules)
}

// MembershipCellMember is the membership cell's condition: the member whose
// key presented has, holding a role a rule for membership.* names, in a
// policy that names its member role. nil for everyone else.
func (p *GovernancePolicy) MembershipCellMember(presented IdentityPublicKeyDescriptor) *OrganizationMember {
	if p.MemberRoleID == nil {
		return nil
	}
	roles := p.MembershipCellRoles()
	if len(roles) == 0 {
		return nil
	}
	for i := range p.Members {
		if sameKeyMaterial(p.Members[i].Identity, presented) && anyRoleIn(p.Members[i].Roles, roles) {
			return &p.Members[i]
		}
	}
	return nil
}

// IssuedSubjectIDs is the credentialSubject.id of each credential, where it
// is a string (Swift GroupMembershipContract.issuedSubjectIDs).
func IssuedSubjectIDs(credentials []map[string]any) []string {
	var out []string
	for _, credential := range credentials {
		subject, ok := credential["credentialSubject"].(map[string]any)
		if !ok {
			continue
		}
		if id, ok := subject["id"].(string); ok {
			out = append(out, id)
		}
	}
	return out
}

// MembershipHolder is the holder check the membership cell's state and its
// template's condition ask (Swift GroupMembershipContract.isHolder): the
// did:key of presented's key is the subject of a credential the group
// issued, revoked or not. The key decides; the uuid and the label take no
// part. False for a key that has no did:key.
func MembershipHolder(presented IdentityPublicKeyDescriptor, issuedSubjects []string) bool {
	did, err := DIDKey(presented)
	if err != nil {
		return false
	}
	for _, subject := range issuedSubjects {
		if subject == did {
			return true
		}
	}
	return false
}

// MembershipAgreementAdmits is admission.agreement, the membership cell
// template's one condition, in a ready group: a moderator
// (MembershipCellMember) or a holder (MembershipHolder). Swift
// GroupMembershipContract.agreementAdmits.
func (p *GovernancePolicy) MembershipAgreementAdmits(presented IdentityPublicKeyDescriptor, issuedSubjects []string) bool {
	return p.MembershipCellMember(presented) != nil || MembershipHolder(presented, issuedSubjects)
}

// GroupCellOwner is the group cell's condition in a ready group: the owner
// (a member holding ownerRoleID) whose key presented has.
func (p *GovernancePolicy) GroupCellOwner(presented IdentityPublicKeyDescriptor) *IdentityPublicKeyDescriptor {
	for _, owner := range p.Owners() {
		if sameKeyMaterial(owner, presented) {
			found := owner
			return &found
		}
	}
	return nil
}

// sameKeyMaterial is GroupKeyMaterial.same: uuid, key, algorithm and curve,
// with a non-empty uuid and key.
func sameKeyMaterial(a, b IdentityPublicKeyDescriptor) bool {
	return a.UUID != "" && len(a.PublicKey) > 0 && a.SameKey(b)
}

// GroupMembershipContractObject is the membership and group sections of
// group.membership-contract.json: what the code says now.
func GroupMembershipContractObject() map[string]any {
	conditions := []any{map[string]any{"keypath": GroupAdmissionKeypath, "expectedValue": true}}
	membershipConditions := []any{map[string]any{"keypath": MembershipAgreementKeypath, "expectedValue": true}}
	return map[string]any{
		"membership": map[string]any{
			"label":           MembershipContractLabel,
			"holderLabel":     MembershipHolderLabel,
			"moderatorCheck":  MembershipModeratorCheck,
			"open":            stringsAny(MembershipOpenKeys),
			"read":            stringsAny(MembershipReadKeys),
			"write":           stringsAny(MembershipWriteKeys),
			"readPermission":  "r---",
			"writePermission": "-w--",
			"purposeNames":    stringsAny(MembershipPurposeNames),
			"actionClasses":   stringsAny(MembershipCellActionClasses),
			"cellNameSuffix":  GroupMembershipCellSuffix,
			"template":        map[string]any{"admission": "automaticWhenConditionsMet", "conditions": membershipConditions},
		},
		"group": map[string]any{"label": GroupContractLabel, "conditions": conditions},
	}
}

func stringsAny(list []string) []any {
	out := make([]any, len(list))
	for i, item := range list {
		out[i] = item
	}
	return out
}
