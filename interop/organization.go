// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// Organizations owned by a group, as CellProtocol Swift does it.
//
// An organization is sealed to a signed GovernancePolicy that names its
// owners. Which actions one owner may take alone and which need more is an
// ownership agreement, and it is data: the agreement only builds the policy's
// signing rules. Changing owners or the agreement is a new policy version in a
// hash chain, approved under the previous version's amendment rule.
//
// Owners approve a concrete OrganizationActionProposal with their own keys.
// The organization key signs role credentials and status lists only once
// Evaluate says a rule holds. A node checks a role credential locally against
// a mirrored, signed status list; a missing or stale mirror gives "unknown",
// which fails closed.
//
// Codes are the Swift case names, compared case by case with
// fixtures/interop/v1/org.* (testdata/v1 here).
//
// Swift sources (CellProtocol Sources/CellBase/Organization):
// GovernancePolicy.swift, GovernancePolicyEvaluator.swift,
// OrganizationApproval.swift, OwnershipAgreement.swift,
// OrganizationGenesis.swift, OrganizationRoles.swift; the role access check
// follows VerifiableCredentials/TrustedIssuerCell.swift.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

const (
	ActionRoleIssue         = "role.issue"
	ActionRoleRevoke        = "role.revoke"
	ActionRoleStatusPublish = "role.status.publish"
	ActionPolicyAmend       = "policy.amend"
	ActionWildcard          = "*"

	// Admit or revoke a member (the policy's memberRoleID) and nothing else,
	// so a moderator cannot give any other role.
	// purpose://candidate.medlemsbevis-gruppe.moderator-admits
	ActionMembershipAdmit  = "membership.admit"
	ActionMembershipRevoke = "membership.revoke"
	membershipActionPrefix = "membership."

	// Only membership credentials (role memberRoleID) carry admittedVia, so
	// an Agreement condition on it can only be met by a member. The
	// credential never carries the national-ID pseudonym.
	RoleFieldRole              = roleFieldRole
	RoleFieldAdmittedVia       = "admittedVia"
	AdmittedByModerator        = "moderator"
	AdmittedByNationalIDNorway = "national-id:NO"

	AgreementEvidenceKind = "ownershipAgreement"
	GenericRoleCredential = "OrganizationRoleCredential"
	DefaultMirrorMaxAge   = 600 * time.Second
	roleFieldOrganization = "organization"
	roleFieldRole         = "role"
	roleFieldCohort       = "cohort"
	roleFieldValidUntil   = "validUntil"
	roleFieldPolicyHash   = "policyHash"
	statusUnknown         = "unknown"
	statusRevoked         = "revoked"
	statusValid           = "valid"
)

// RoleActions are the action classes the roles rule governs.
var RoleActions = []string{ActionRoleIssue, ActionRoleRevoke, ActionRoleStatusPublish}

// MembershipActions are the action classes the membership rule governs.
var MembershipActions = []string{ActionMembershipAdmit, ActionMembershipRevoke}

// AdmissionRoutes are the admittedVia values a membership credential may
// carry. What a person is shown for one is a label (admitted-via.<value>
// in group-labels.v1.json).
var AdmissionRoutes = []string{AdmittedByModerator, AdmittedByNationalIDNorway}

// ---- Ids that mean nothing (GroupIdentifier) ---------------------------------------

// purpose://candidate.informasjonssystemer-gruppeentitet.role-node
//
// A role, a rule or a template a group or a template makes is pointed at by
// an id that means nothing: ASCII [a-z0-9-], exactly GroupIdentifierLength
// bytes, checked as given. No code knows a role by its word; the policy says
// which role owns the group and which a membership credential carries.
const (
	GroupIdentifierLength   = 12
	GroupIdentifierAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789-"
)

// IsValidGroupIdentifier is GroupIdentifier.isValid: exactly 12 bytes, each in the alphabet.
func IsValidGroupIdentifier(id string) bool {
	if len(id) != GroupIdentifierLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		if strings.IndexByte(GroupIdentifierAlphabet, id[i]) < 0 {
			return false
		}
	}
	return true
}

// RandomGroupIdentifier is GroupIdentifier.random: letters and digits only.
func RandomGroupIdentifier() string {
	const pool = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, GroupIdentifierLength)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
		if err != nil {
			panic(err)
		}
		out[i] = pool[n.Int64()]
	}
	return string(out)
}

// ---- Policy --------------------------------------------------------------------

type MonetaryAmount struct {
	MinorUnits int64  `wire:"minorUnits"`
	Currency   string `wire:"currency"`
}

type ActionLimits struct {
	MaxAmount *MonetaryAmount `wire:"maxAmount,opt"`
}

type RoleCount struct {
	Role    string `wire:"role"`
	Minimum int64  `wire:"minimum"`
}

type ApprovalClause struct {
	Requirements    []RoleCount `wire:"requirements"`
	DistinctPersons bool        `wire:"distinctPersons"`
}

type SigningRule struct {
	RuleID            string           `wire:"ruleID"`
	AnyOf             []ApprovalClause `wire:"anyOf"`
	ActionClasses     []string         `wire:"actionClasses"`
	ExcludedActions   []string         `wire:"excludedActions"`
	Limits            *ActionLimits    `wire:"limits,opt"`
	RequiresFreshAuth bool             `wire:"requiresFreshAuth"`
}

type PolicyEvidenceReference struct {
	Kind      string `wire:"kind"`
	Reference string `wire:"reference"`
}

type OrganizationMember struct {
	Identity   IdentityPublicKeyDescriptor `wire:"identity"`
	Roles      []string                    `wire:"roles"`
	ValidFrom  string                      `wire:"validFrom"`
	ValidUntil *string                     `wire:"validUntil,opt"`
}

type GovernancePolicy struct {
	PolicyID           string                    `wire:"policyID"`
	Version            int64                     `wire:"version"`
	PreviousPolicyHash []byte                    `wire:"previousPolicyHash,opt"`
	Members            []OrganizationMember      `wire:"members"`
	Rules              []SigningRule             `wire:"rules"`
	AmendmentRuleID    string                    `wire:"amendmentRuleID"`
	OwnerRoleID        string                    `wire:"ownerRoleID"`
	MemberRoleID       *string                   `wire:"memberRoleID,opt"`
	Evidence           []PolicyEvidenceReference `wire:"evidence"`
	ValidFrom          string                    `wire:"validFrom"`
}

func (*GovernancePolicy) ExcludedFromSignature() []string { return nil }

// PolicyHash is SHA-256 of the canonical bytes.
func (p *GovernancePolicy) PolicyHash() ([]byte, error) { return hashOf(p) }

// Owners are the members holding the policy's ownerRoleID.
func (p *GovernancePolicy) Owners() []IdentityPublicKeyDescriptor {
	var out []IdentityPublicKeyDescriptor
	for _, member := range p.Members {
		if contains(member.Roles, p.OwnerRoleID) {
			out = append(out, member.Identity)
		}
	}
	return out
}

// Rule is the rule with this id. Ids are unique in a valid policy.
func (p *GovernancePolicy) Rule(id string) *SigningRule {
	for i := range p.Rules {
		if p.Rules[i].RuleID == id {
			return &p.Rules[i]
		}
	}
	return nil
}

// Covers is GovernancePolicyEvaluator.covers: the rule names the class or the wildcard.
func Covers(rule SigningRule, actionClass string) bool {
	return contains(rule.ActionClasses, actionClass) || contains(rule.ActionClasses, ActionWildcard)
}

// RulesCovering is every rule that covers actionClass, in policy order.
func (p *GovernancePolicy) RulesCovering(actionClass string) []SigningRule {
	var out []SigningRule
	for _, rule := range p.Rules {
		if Covers(rule, actionClass) {
			out = append(out, rule)
		}
	}
	return out
}

func namesMembershipClass(rule SigningRule) bool {
	for _, class := range rule.ActionClasses {
		if strings.HasPrefix(class, membershipActionPrefix) {
			return true
		}
	}
	return false
}

// CoversMembership is true when a rule names a membership.* action class.
// A wildcard rule does not count.
func (p *GovernancePolicy) CoversMembership() bool {
	for _, rule := range p.Rules {
		if namesMembershipClass(rule) {
			return true
		}
	}
	return false
}

func clauseRoles(rules []SigningRule) []string {
	var out []string
	for _, rule := range rules {
		for _, clause := range rule.AnyOf {
			for _, requirement := range clause.Requirements {
				out = append(out, requirement.Role)
			}
		}
	}
	return out
}

// ModeratorRoleIDs: every role other than ownerRoleID that a rule for
// membership.* requires, sorted.
func (p *GovernancePolicy) ModeratorRoleIDs() []string {
	var rules []SigningRule
	for _, rule := range p.Rules {
		if namesMembershipClass(rule) {
			rules = append(rules, rule)
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, role := range clauseRoles(rules) {
		if role != p.OwnerRoleID && !seen[role] {
			seen[role] = true
			out = append(out, role)
		}
	}
	sort.Strings(out)
	return out
}

// Moderators are the members holding a moderator role.
func (p *GovernancePolicy) Moderators() []IdentityPublicKeyDescriptor {
	moderatorRoles := p.ModeratorRoleIDs()
	var out []IdentityPublicKeyDescriptor
	for _, member := range p.Members {
		for _, role := range member.Roles {
			if contains(moderatorRoles, role) {
				out = append(out, member.Identity)
				break
			}
		}
	}
	return out
}

// GovernancePolicyValidationError case names (the org.policy-validate.* verdicts).
const (
	PolicyInvalidRoleID                       = "invalidRoleID"
	PolicyOwnerRoleNotHeld                    = "ownerRoleNotHeld"
	PolicyInvalidRuleID                       = "invalidRuleID"
	PolicyDuplicateRuleID                     = "duplicateRuleID"
	PolicyAmendmentRuleMissing                = "amendmentRuleMissing"
	PolicyOwnerRoleNotRequiredByAmendmentRule = "ownerRoleNotRequiredByAmendmentRule"
	PolicyMemberRoleMissing                   = "memberRoleMissing"
	PolicyMemberRoleIsOwnerRole               = "memberRoleIsOwnerRole"
	PolicyMemberRoleApproves                  = "memberRoleApproves"
)

// Validate is GovernancePolicy.validate: fails closed on a policy that does
// not say, in ids of the right format, who owns the group and which role a
// member holds. The checks run in Swift's order.
func (p *GovernancePolicy) Validate() error {
	for _, member := range p.Members {
		for _, role := range member.Roles {
			if !IsValidGroupIdentifier(role) {
				return fail(PolicyInvalidRoleID, role)
			}
		}
	}
	counted := clauseRoles(p.Rules)
	for _, role := range counted {
		if !IsValidGroupIdentifier(role) {
			return fail(PolicyInvalidRoleID, role)
		}
	}
	if !IsValidGroupIdentifier(p.OwnerRoleID) {
		return fail(PolicyInvalidRoleID, p.OwnerRoleID)
	}
	ruleIDs := map[string]bool{}
	for _, rule := range p.Rules {
		if !IsValidGroupIdentifier(rule.RuleID) {
			return fail(PolicyInvalidRuleID, rule.RuleID)
		}
		if ruleIDs[rule.RuleID] {
			return fail(PolicyDuplicateRuleID, rule.RuleID)
		}
		ruleIDs[rule.RuleID] = true
	}
	held := false
	for _, member := range p.Members {
		if contains(member.Roles, p.OwnerRoleID) {
			held = true
			break
		}
	}
	if !held {
		return fail(PolicyOwnerRoleNotHeld)
	}
	amendment := p.Rule(p.AmendmentRuleID)
	if amendment == nil {
		return fail(PolicyAmendmentRuleMissing)
	}
	if !contains(clauseRoles([]SigningRule{*amendment}), p.OwnerRoleID) {
		return fail(PolicyOwnerRoleNotRequiredByAmendmentRule)
	}
	if p.MemberRoleID == nil {
		if p.CoversMembership() {
			return fail(PolicyMemberRoleMissing)
		}
		return nil
	}
	member := *p.MemberRoleID
	if !IsValidGroupIdentifier(member) {
		return fail(PolicyInvalidRoleID, member)
	}
	if member == p.OwnerRoleID {
		return fail(PolicyMemberRoleIsOwnerRole)
	}
	if contains(counted, member) {
		return fail(PolicyMemberRoleApproves)
	}
	return nil
}

// SoleProprietorshipRuleID is the one rule of SoleProprietorship.
const SoleProprietorshipRuleID = "n4tdhqbhkxc3"

// SoleProprietorship is GovernancePolicy.soleProprietorship: the owner alone binds.
func SoleProprietorship(policyID string, owner IdentityPublicKeyDescriptor, ownerRoleID, validFrom string) (*GovernancePolicy, error) {
	policy := &GovernancePolicy{
		PolicyID: policyID, Version: 1,
		Members: []OrganizationMember{{Identity: owner, Roles: []string{ownerRoleID}, ValidFrom: validFrom}},
		Rules: []SigningRule{{RuleID: SoleProprietorshipRuleID, AnyOf: []ApprovalClause{{Requirements: []RoleCount{{ownerRoleID, 1}}, DistinctPersons: true}},
			ActionClasses: []string{ActionWildcard}, ExcludedActions: []string{}}},
		AmendmentRuleID: SoleProprietorshipRuleID, OwnerRoleID: ownerRoleID, Evidence: []PolicyEvidenceReference{}, ValidFrom: validFrom,
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	return policy, nil
}

func hashOf(model Model) ([]byte, error) {
	data, err := SignedBytes(model)
	if err != nil {
		return nil, err
	}
	return SHA256(data), nil
}

func contains(list []string, item string) bool {
	for _, entry := range list {
		if entry == item {
			return true
		}
	}
	return false
}

// SameDescriptor is Swift's == on IdentityPublicKeyDescriptor (display name included).
func SameDescriptor(a, b IdentityPublicKeyDescriptor) bool {
	if !a.SameKey(b) {
		return false
	}
	if (a.DisplayName == nil) != (b.DisplayName == nil) {
		return false
	}
	return a.DisplayName == nil || *a.DisplayName == *b.DisplayName
}

func containsDescriptor(list []IdentityPublicKeyDescriptor, item IdentityPublicKeyDescriptor) bool {
	for _, entry := range list {
		if SameDescriptor(entry, item) {
			return true
		}
	}
	return false
}

// ---- Ownership agreement -------------------------------------------------------------

// OwnerQuorum is "one", "all" or "atLeast" Minimum owners.
type OwnerQuorum struct {
	Kind    string
	Minimum int
}

// Required is the number of owners needed among ownerCount, or -1 when it cannot be met.
func (q OwnerQuorum) Required(ownerCount int) int {
	if ownerCount < 1 {
		return -1
	}
	switch q.Kind {
	case "one":
		return 1
	case "all":
		return ownerCount
	case "atLeast":
		if q.Minimum < 1 || q.Minimum > ownerCount {
			return -1
		}
		return q.Minimum
	}
	return -1
}

type OwnershipAgreement struct {
	TemplateID string
	Roles      OwnerQuorum
	Governance OwnerQuorum
}

// purpose://candidate.informasjonssystemer-gruppeentitet.quorum-per-access
//
// Rule and template ids mean nothing (GroupIdentifier). They only point at a
// rule (amendmentRuleID) or record which template built a policy. What a
// rule requires is read from its action classes and role counts. These are
// OwnershipAgreement's fixed ids in Swift, copied as they are.
const (
	// AgreementRolesRuleID is OwnershipAgreement.rolesRuleID (role.*).
	AgreementRolesRuleID = "zjvs21ajbrx8"
	// AgreementGovernanceRuleID is OwnershipAgreement.governanceRuleID
	// (policy.amend), the policy's amendmentRuleID.
	AgreementGovernanceRuleID = "irp22kteeet5"
	// AgreementMembershipRuleID is OwnershipAgreement.membershipRuleID
	// (membership.*), only in a policy that admits members.
	AgreementMembershipRuleID = "4ctzes9n47n8"
)

var (
	QuorumOne              = OwnerQuorum{Kind: "one"}
	QuorumAll              = OwnerQuorum{Kind: "all"}
	RolesOneGovernanceAll  = OwnershipAgreement{"t5mldasy6an7", QuorumOne, QuorumAll}
	AllTwo                 = OwnershipAgreement{"u0g9tw6zabro", QuorumAtLeast(2), QuorumAtLeast(2)}
	OneAlone               = OwnershipAgreement{"1h147n3qo0gx", QuorumOne, QuorumOne}
	TwoOfThree             = OwnershipAgreement{"zvwnkzsnj4e7", QuorumAtLeast(2), QuorumAtLeast(2)}
	OwnershipAgreementList = []OwnershipAgreement{RolesOneGovernanceAll, AllTwo, OneAlone, TwoOfThree}
)

func QuorumAtLeast(minimum int) OwnerQuorum { return OwnerQuorum{Kind: "atLeast", Minimum: minimum} }

// SigningRules are the rules the agreement stands for, for ownerCount owners
// holding ownerRoleID. With a moderatorRoleID a third rule lets one
// moderator, or the owners by the roles quorum, admit and revoke members.
// The role ids are the caller's: no template knows a role by its word.
func (a OwnershipAgreement) SigningRules(ownerCount int, ownerRoleID string, moderatorRoleID *string) ([]SigningRule, error) {
	roles := a.Roles.Required(ownerCount)
	if roles < 0 {
		return nil, fail("quorumCannotBeMet", AgreementRolesRuleID)
	}
	governance := a.Governance.Required(ownerCount)
	if governance < 0 {
		return nil, fail("quorumCannotBeMet", AgreementGovernanceRuleID)
	}
	rules := []SigningRule{
		{RuleID: AgreementRolesRuleID, AnyOf: []ApprovalClause{{Requirements: []RoleCount{{ownerRoleID, int64(roles)}}, DistinctPersons: true}},
			ActionClasses: append([]string{}, RoleActions...), ExcludedActions: []string{}},
		{RuleID: AgreementGovernanceRuleID, AnyOf: []ApprovalClause{{Requirements: []RoleCount{{ownerRoleID, int64(governance)}}, DistinctPersons: true}},
			ActionClasses: []string{ActionPolicyAmend}, ExcludedActions: []string{}},
	}
	if moderatorRoleID != nil {
		rules = append(rules, SigningRule{RuleID: AgreementMembershipRuleID, AnyOf: []ApprovalClause{
			{Requirements: []RoleCount{{*moderatorRoleID, 1}}, DistinctPersons: true},
			{Requirements: []RoleCount{{ownerRoleID, int64(roles)}}, DistinctPersons: true},
		}, ActionClasses: append([]string{}, MembershipActions...), ExcludedActions: []string{}})
	}
	return rules, nil
}

// OwnerGroup is what GovernancePolicy.ownerGroup takes. The role ids come
// from the caller (the definition or the catalogue). A group that admits
// members (AdmitsMembers, or any moderator) needs ModeratorRoleID and
// MemberRoleID.
type OwnerGroup struct {
	PolicyID           string
	Version            int64
	PreviousPolicyHash []byte
	Owners             []IdentityPublicKeyDescriptor
	Agreement          OwnershipAgreement
	OwnerRoleID        string
	ModeratorRoleID    *string
	MemberRoleID       *string
	ValidFrom          string
	Moderators         []IdentityPublicKeyDescriptor
	AdmitsMembers      bool
	// Evidence is added after the template's own evidence.
	Evidence []PolicyEvidenceReference
}

// Policy is GovernancePolicy.ownerGroup. An owner who is also a moderator is
// one member with both roles. The policy is validated; a refusal is
// invalidPolicy with the validation case as detail.
func (g OwnerGroup) Policy() (*GovernancePolicy, error) {
	if len(g.Owners) == 0 {
		return nil, fail("noOwners")
	}
	version := g.Version
	if version == 0 {
		version = 1
	}
	seen := map[string]bool{}
	for _, owner := range g.Owners {
		if seen[owner.UUID] {
			return nil, fail("duplicateOwner", owner.UUID)
		}
		seen[owner.UUID] = true
	}
	moderatorIDs := map[string]bool{}
	for _, moderator := range g.Moderators {
		if moderatorIDs[moderator.UUID] {
			return nil, fail("duplicateModerator", moderator.UUID)
		}
		moderatorIDs[moderator.UUID] = true
	}
	var moderatorRole, memberRole *string
	if g.AdmitsMembers || len(g.Moderators) > 0 {
		if g.ModeratorRoleID == nil || g.MemberRoleID == nil {
			return nil, fail("membershipRolesMissing")
		}
		if *g.ModeratorRoleID == g.OwnerRoleID {
			return nil, fail("moderatorRoleIsOwnerRole")
		}
		moderatorRole, memberRole = g.ModeratorRoleID, g.MemberRoleID
	}
	members := make([]OrganizationMember, 0, len(g.Owners)+len(g.Moderators))
	for _, owner := range g.Owners {
		roles := []string{g.OwnerRoleID}
		if moderatorRole != nil && moderatorIDs[owner.UUID] {
			roles = append(roles, *moderatorRole)
		}
		members = append(members, OrganizationMember{Identity: owner, Roles: roles, ValidFrom: g.ValidFrom})
	}
	if moderatorRole != nil {
		for _, moderator := range g.Moderators {
			if !seen[moderator.UUID] {
				members = append(members, OrganizationMember{Identity: moderator, Roles: []string{*moderatorRole}, ValidFrom: g.ValidFrom})
			}
		}
	}
	rules, err := g.Agreement.SigningRules(len(g.Owners), g.OwnerRoleID, moderatorRole)
	if err != nil {
		return nil, err
	}
	policy := &GovernancePolicy{
		PolicyID: g.PolicyID, Version: version, PreviousPolicyHash: g.PreviousPolicyHash, Members: members, Rules: rules,
		AmendmentRuleID: AgreementGovernanceRuleID, OwnerRoleID: g.OwnerRoleID, MemberRoleID: memberRole,
		Evidence:  append([]PolicyEvidenceReference{{Kind: AgreementEvidenceKind, Reference: g.Agreement.TemplateID}}, g.Evidence...),
		ValidFrom: g.ValidFrom,
	}
	if err := policy.Validate(); err != nil {
		return nil, fail("invalidPolicy", VerdictOf(err))
	}
	return policy, nil
}

// ---- Proposals and approvals ------------------------------------------------------

type OrganizationActionProposal struct {
	Version              int64                       `wire:"version"`
	ProposalID           string                      `wire:"proposalID"`
	OrganizationAnchorID string                      `wire:"organizationAnchorID"`
	PolicyHash           []byte                      `wire:"policyHash"`
	ActionClass          string                      `wire:"actionClass"`
	PayloadHash          []byte                      `wire:"payloadHash"`
	PayloadSummary       string                      `wire:"payloadSummary"`
	Amount               *MonetaryAmount             `wire:"amount,opt"`
	Audience             string                      `wire:"audience"`
	CreatedAt            string                      `wire:"createdAt"`
	ExpiresAt            string                      `wire:"expiresAt"`
	Nonce                []byte                      `wire:"nonce"`
	Proposer             IdentityPublicKeyDescriptor `wire:"proposer"`
}

func (*OrganizationActionProposal) ExcludedFromSignature() []string { return nil }

func (p *OrganizationActionProposal) ProposalHash() ([]byte, error) { return hashOf(p) }

type OrganizationApproval struct {
	Version           int64                          `wire:"version"`
	ProposalHash      []byte                         `wire:"proposalHash"`
	Approver          IdentityPublicKeyDescriptor    `wire:"approver"`
	Role              string                         `wire:"role"`
	Decision          string                         `wire:"decision"`
	ApprovedAt        string                         `wire:"approvedAt"`
	FreshAuthEvidence *IdentityLinkFreshAuthEvidence `wire:"freshAuthEvidence,opt"`
	Signature         []byte                         `wire:"signature,opt"`
}

func (*OrganizationApproval) ExcludedFromSignature() []string { return []string{"signature"} }

func (a *OrganizationApproval) SignatureIsValid() bool {
	payload, err := SignedBytes(a)
	return err == nil && VerifySignature(a.Signature, payload, a.Approver)
}

// SignApproval approves proposal as approver, holding role (a role id of the policy).
func SignApproval(proposal *OrganizationActionProposal, approver IdentityPublicKeyDescriptor, role string,
	sign func([]byte) ([]byte, error), approvedAt string) (*OrganizationApproval, error) {
	hash, err := proposal.ProposalHash()
	if err != nil {
		return nil, err
	}
	approval := &OrganizationApproval{Version: 1, ProposalHash: hash, Approver: approver, Role: role, Decision: "approve", ApprovedAt: approvedAt}
	payload, err := SignedBytes(approval)
	if err != nil {
		return nil, err
	}
	if approval.Signature, err = sign(payload); err != nil {
		return nil, err
	}
	return approval, nil
}

type ApprovalBundle struct {
	Proposal  OrganizationActionProposal `wire:"proposal"`
	Approvals []OrganizationApproval     `wire:"approvals"`
}

func (*ApprovalBundle) ExcludedFromSignature() []string { return nil }

// ---- Evaluator (GovernancePolicyEvaluator): pure, fails closed ---------------------------

type GovernanceEvaluation struct {
	RuleID        string
	ClauseIndex   int
	ApproverUUIDs []string
}

func (e GovernanceEvaluation) Verdict() string {
	return fmt.Sprintf("met:%s:%d", e.RuleID, e.ClauseIndex)
}

func orgDate(text string) (time.Time, error) {
	moment, ok := ParseISO8601(text)
	if !ok {
		return time.Time{}, fail("malformedTimestamp", text)
	}
	return moment, nil
}

type validApproval struct {
	member   OrganizationMember
	approval OrganizationApproval
}

// Evaluate is GovernancePolicyEvaluator.evaluate: every rule covering the
// action is a candidate. Nonce replay and fresh-auth evidence verification
// belong to the vault, not here.
func Evaluate(policy *GovernancePolicy, bundle *ApprovalBundle, now time.Time) (*GovernanceEvaluation, error) {
	return evaluateAmong(policy, bundle, now, policy.Rules)
}

// EvaluateUnderRule is GovernancePolicyEvaluator.evaluate(underRule:): the
// same checks with ruleID as the only candidate rule. A policy amendment
// binds only under the rule amendmentRuleID names, however many other rules
// also cover policy.amend.
// purpose://candidate.informasjonssystemer-gruppeentitet.quorum-per-access
func EvaluateUnderRule(policy *GovernancePolicy, bundle *ApprovalBundle, ruleID string, now time.Time) (*GovernanceEvaluation, error) {
	var rules []SigningRule
	for _, rule := range policy.Rules {
		if rule.RuleID == ruleID {
			rules = append(rules, rule)
		}
	}
	return evaluateAmong(policy, bundle, now, rules)
}

// Decide is GovernancePolicyEvaluator.decide: a policy.amend under the
// policy's amendmentRuleID, any other action under every rule covering it.
func Decide(policy *GovernancePolicy, bundle *ApprovalBundle, now time.Time) (*GovernanceEvaluation, error) {
	if bundle.Proposal.ActionClass == ActionPolicyAmend {
		return EvaluateUnderRule(policy, bundle, policy.AmendmentRuleID, now)
	}
	return Evaluate(policy, bundle, now)
}

func evaluateAmong(policy *GovernancePolicy, bundle *ApprovalBundle, now time.Time, rules []SigningRule) (*GovernanceEvaluation, error) {
	proposal := &bundle.Proposal
	policyHash, err := policy.PolicyHash()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(policyHash, proposal.PolicyHash) {
		return nil, fail("policyHashMismatch")
	}
	created, err := orgDate(proposal.CreatedAt)
	if err != nil {
		return nil, err
	}
	if created.After(now) {
		return nil, fail("proposalNotYetValid")
	}
	expires, err := orgDate(proposal.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if now.After(expires) {
		return nil, fail("proposalExpired")
	}
	proposalHash, err := proposal.ProposalHash()
	if err != nil {
		return nil, err
	}
	var valid []validApproval
	for i := range bundle.Approvals {
		approval := bundle.Approvals[i]
		who := approval.Approver.UUID
		if !bytes.Equal(approval.ProposalHash, proposalHash) {
			return nil, fail("approvalForOtherProposal", who)
		}
		if !approval.SignatureIsValid() {
			return nil, fail("approvalSignatureInvalid", who)
		}
		var member *OrganizationMember
		for j := range policy.Members {
			if SameDescriptor(policy.Members[j].Identity, approval.Approver) {
				member = &policy.Members[j]
				break
			}
		}
		if member == nil {
			return nil, fail("approverNotMember", who)
		}
		if !contains(member.Roles, approval.Role) {
			return nil, fail("approverLacksRole", who)
		}
		approvedAt, err := orgDate(approval.ApprovedAt)
		if err != nil {
			return nil, err
		}
		from, err := orgDate(member.ValidFrom)
		if err != nil {
			return nil, err
		}
		inside := !from.After(approvedAt)
		if member.ValidUntil != nil {
			until, err := orgDate(*member.ValidUntil)
			if err != nil {
				return nil, err
			}
			inside = inside && !approvedAt.After(until)
		}
		if !inside {
			return nil, fail("approverNotValidAt", who)
		}
		if approval.Decision == "reject" {
			return nil, fail("rejected", who)
		}
		valid = append(valid, validApproval{*member, approval})
	}

	var candidates []SigningRule
	for _, rule := range rules {
		if Covers(rule, proposal.ActionClass) {
			candidates = append(candidates, rule)
		}
	}
	if len(candidates) == 0 {
		return nil, fail("noRuleCoversAction", proposal.ActionClass)
	}
	var firstGate, first error
	for _, rule := range candidates {
		evaluation, err := evaluateRule(rule, proposal, valid)
		if err == nil {
			return evaluation, nil
		}
		if VerdictOf(err) != "clauseNotSatisfied" && firstGate == nil {
			firstGate = err
		}
		if first == nil {
			first = err
		}
	}
	if firstGate != nil {
		return nil, firstGate
	}
	return nil, first
}

func evaluateRule(rule SigningRule, proposal *OrganizationActionProposal, approvals []validApproval) (*GovernanceEvaluation, error) {
	// One vote per person per role. A person approving twice counts once.
	rolesByPerson := map[string]map[string]bool{}
	for _, entry := range approvals {
		uuid := entry.member.Identity.UUID
		if rolesByPerson[uuid] == nil {
			rolesByPerson[uuid] = map[string]bool{}
		}
		rolesByPerson[uuid][entry.approval.Role] = true
	}
	matchIndex := -1
	var people []string
	for index, clause := range rule.AnyOf {
		if used, ok := satisfiers(clause, rolesByPerson); ok {
			matchIndex, people = index, used
			break
		}
	}
	if matchIndex < 0 {
		return nil, fail("clauseNotSatisfied", rule.RuleID)
	}
	if contains(rule.ExcludedActions, proposal.ActionClass) {
		return nil, fail("actionExcluded", rule.RuleID)
	}
	if rule.Limits != nil && rule.Limits.MaxAmount != nil {
		limit, amount := rule.Limits.MaxAmount, proposal.Amount
		if amount == nil || amount.Currency != limit.Currency || amount.MinorUnits > limit.MinorUnits {
			return nil, fail("amountExceedsLimit", rule.RuleID)
		}
	}
	if rule.RequiresFreshAuth {
		for _, entry := range approvals {
			if entry.approval.FreshAuthEvidence == nil {
				return nil, fail("freshAuthRequired", entry.approval.Approver.UUID)
			}
		}
	}
	sort.Strings(people)
	return &GovernanceEvaluation{RuleID: rule.RuleID, ClauseIndex: matchIndex, ApproverUUIDs: people}, nil
}

func satisfiers(clause ApprovalClause, rolesByPerson map[string]map[string]bool) ([]string, bool) {
	var slots []string
	for _, requirement := range clause.Requirements {
		if requirement.Minimum < 1 {
			return nil, false
		}
		for i := int64(0); i < requirement.Minimum; i++ {
			slots = append(slots, requirement.Role)
		}
	}
	persons := make([]string, 0, len(rolesByPerson))
	for person := range rolesByPerson {
		persons = append(persons, person)
	}
	sort.Strings(persons)
	used := map[string]bool{}
	var fill func(int) bool
	fill = func(index int) bool {
		if index == len(slots) {
			return true
		}
		for _, person := range persons {
			if !rolesByPerson[person][slots[index]] {
				continue
			}
			if clause.DistinctPersons && used[person] {
				continue
			}
			inserted := !used[person]
			used[person] = true
			if fill(index + 1) {
				return true
			}
			if inserted {
				delete(used, person)
			}
		}
		return false
	}
	if !fill(0) {
		return nil, false
	}
	out := make([]string, 0, len(used))
	for person := range used {
		out = append(out, person)
	}
	return out, true
}

// BundleVerdict is "met:<rule>:<clause>" or the refusal's Swift case name,
// for the decision every runtime takes (Decide).
func BundleVerdict(policy *GovernancePolicy, bundle *ApprovalBundle, now time.Time) string {
	evaluation, err := Decide(policy, bundle, now)
	if err != nil {
		return VerdictOf(err)
	}
	return evaluation.Verdict()
}

// ---- Genesis and the policy chain ---------------------------------------------------

type OrganizationFounderSignature struct {
	Founder   IdentityPublicKeyDescriptor `wire:"founder"`
	SignedAt  string                      `wire:"signedAt"`
	Signature []byte                      `wire:"signature"`
}

type OrganizationGenesisSeal struct {
	Version           int64                          `wire:"version"`
	Kind              string                         `wire:"kind"`
	AnchorID          string                         `wire:"anchorID"`
	DisplayName       string                         `wire:"displayName"`
	LegalIdentifier   *string                        `wire:"legalIdentifier,opt"`
	InitialPolicyHash []byte                         `wire:"initialPolicyHash"`
	CustodianKey      IdentityPublicKeyDescriptor    `wire:"custodianKey"`
	Founders          []IdentityPublicKeyDescriptor  `wire:"founders"`
	SealedAt          string                         `wire:"sealedAt"`
	Signatures        []OrganizationFounderSignature `wire:"signatures"`
}

func (*OrganizationGenesisSeal) ExcludedFromSignature() []string { return []string{"signatures"} }

func (s *OrganizationGenesisSeal) SealHash() ([]byte, error) { return hashOf(s) }

// Sign adds founder's signature, replacing an earlier one.
func (s *OrganizationGenesisSeal) Sign(founder IdentityPublicKeyDescriptor, sign func([]byte) ([]byte, error), signedAt string) error {
	if !containsDescriptor(s.Founders, founder) {
		return fail("unexpectedSigner", founder.UUID)
	}
	payload, err := SignedBytes(s)
	if err != nil {
		return err
	}
	signature, err := sign(payload)
	if err != nil {
		return err
	}
	kept := s.Signatures[:0:0]
	for _, entry := range s.Signatures {
		if !SameDescriptor(entry.Founder, founder) {
			kept = append(kept, entry)
		}
	}
	s.Signatures = append(kept, OrganizationFounderSignature{Founder: founder, SignedAt: signedAt, Signature: signature})
	return nil
}

// Verify is OrganizationGenesisSeal.verify(initialPolicy:). Fails closed.
func (s *OrganizationGenesisSeal) Verify(initial *GovernancePolicy) error {
	if s.Kind != "organization" || len(s.Founders) == 0 {
		return fail("noFounders")
	}
	if initial.Version != 1 {
		return fail("initialPolicyMustBeVersionOne")
	}
	if initial.PreviousPolicyHash != nil {
		return fail("initialPolicyHasPredecessor")
	}
	hash, err := initial.PolicyHash()
	if err != nil {
		return err
	}
	if !bytes.Equal(hash, s.InitialPolicyHash) {
		return fail("policyHashMismatch")
	}
	if err := initial.Validate(); err != nil {
		return fail("invalidPolicy", VerdictOf(err))
	}
	owners := initial.Owners()
	for _, founder := range s.Founders {
		if !containsDescriptor(owners, founder) {
			return fail("founderNotOwner", founder.UUID)
		}
	}
	for _, owner := range owners {
		if !containsDescriptor(s.Founders, owner) {
			return fail("ownerNotFounder", owner.UUID)
		}
	}
	payload, err := SignedBytes(s)
	if err != nil {
		return err
	}
	for _, entry := range s.Signatures {
		if !containsDescriptor(s.Founders, entry.Founder) {
			return fail("unexpectedSigner", entry.Founder.UUID)
		}
	}
	for _, founder := range s.Founders {
		var entry *OrganizationFounderSignature
		for i := range s.Signatures {
			if SameDescriptor(s.Signatures[i].Founder, founder) {
				entry = &s.Signatures[i]
				break
			}
		}
		if entry == nil {
			return fail("founderSignatureMissing", founder.UUID)
		}
		if !VerifySignature(entry.Signature, payload, founder) {
			return fail("founderSignatureInvalid", founder.UUID)
		}
	}
	return nil
}

func agreementOf(policy *GovernancePolicy) *string {
	for _, evidence := range policy.Evidence {
		if evidence.Kind == AgreementEvidenceKind {
			reference := evidence.Reference
			return &reference
		}
	}
	return nil
}

// AmendmentSummary is GovernancePolicyAmendment.summary: a language-neutral
// code (SummaryPolicyAmend) that names every change, built from the two
// policies only. Arguments, each present only when something changed
// (except the versions): from, to; granted and withdrawn ("<roleID> <uuid>"
// sorted); membersChanged (uuids whose terms change while their roles do
// not); membershipRule (added, removed, changed); actions (every action
// class whose rules change); amendmentRuleID, ownerRoleID, memberRoleID (""
// when removed); template; rolesAdded, rolesRemoved.
func AmendmentSummary(current, next *GovernancePolicy) string {
	args := map[string]SummaryArgument{
		"from": SummaryText(fmt.Sprint(current.Version)),
		"to":   SummaryText(fmt.Sprint(next.Version)),
	}
	put := func(name string, set map[string]bool) {
		if len(set) == 0 {
			return
		}
		list := make([]string, 0, len(set))
		for item := range set {
			list = append(list, item)
		}
		sort.Strings(list)
		args[name] = SummaryList(list)
	}
	grants := func(policy *GovernancePolicy) map[string]bool {
		out := map[string]bool{}
		for _, member := range policy.Members {
			for _, role := range member.Roles {
				out[role+" "+member.Identity.UUID] = true
			}
		}
		return out
	}
	minus := func(a, b map[string]bool) map[string]bool {
		out := map[string]bool{}
		for item := range a {
			if !b[item] {
				out[item] = true
			}
		}
		return out
	}
	before, after := grants(current), grants(next)
	put("granted", minus(after, before))
	put("withdrawn", minus(before, after))

	currentMembers := map[string]OrganizationMember{}
	for _, member := range current.Members {
		if _, seen := currentMembers[member.Identity.UUID]; !seen {
			currentMembers[member.Identity.UUID] = member
		}
	}
	changed := map[string]bool{}
	for _, member := range next.Members {
		// Whether or not the roles change too: a new key or new terms are
		// named on their own, never hidden behind a grant or a withdrawal.
		old, ok := currentMembers[member.Identity.UUID]
		if !ok {
			continue
		}
		if !sameStringSet(old.Roles, member.Roles) {
			old.Roles = append([]string(nil), member.Roles...)
		}
		if !sameModel(&old, &member) {
			changed[member.Identity.UUID] = true
		}
	}
	put("membersChanged", changed)

	membershipRules := func(policy *GovernancePolicy) []SigningRule {
		var out []SigningRule
		for _, rule := range policy.Rules {
			if namesMembershipClass(rule) {
				out = append(out, rule)
			}
		}
		return out
	}
	membershipBefore, membershipAfter := membershipRules(current), membershipRules(next)
	switch {
	case len(membershipBefore) == 0 && len(membershipAfter) > 0:
		args["membershipRule"] = SummaryText("added")
	case len(membershipBefore) > 0 && len(membershipAfter) == 0:
		args["membershipRule"] = SummaryText("removed")
	case !sameRules(membershipBefore, membershipAfter):
		args["membershipRule"] = SummaryText("changed")
	}

	// A rule changes when it is added, removed or differs under its id.
	rulesBy := func(policy *GovernancePolicy) map[string]*SigningRule {
		out := map[string]*SigningRule{}
		for i := range policy.Rules {
			if _, seen := out[policy.Rules[i].RuleID]; !seen {
				out[policy.Rules[i].RuleID] = &policy.Rules[i]
			}
		}
		return out
	}
	rulesBefore, rulesAfter := rulesBy(current), rulesBy(next)
	actions := map[string]bool{}
	ids := map[string]bool{}
	for id := range rulesBefore {
		ids[id] = true
	}
	for id := range rulesAfter {
		ids[id] = true
	}
	for id := range ids {
		left, right := rulesBefore[id], rulesAfter[id]
		if left != nil && right != nil && sameModel(left, right) {
			continue
		}
		for _, rule := range []*SigningRule{left, right} {
			if rule != nil {
				for _, class := range rule.ActionClasses {
					actions[class] = true
				}
			}
		}
	}
	put("actions", actions)

	if next.AmendmentRuleID != current.AmendmentRuleID {
		args["amendmentRuleID"] = SummaryText(next.AmendmentRuleID)
	}
	if next.OwnerRoleID != current.OwnerRoleID {
		args["ownerRoleID"] = SummaryText(next.OwnerRoleID)
	}
	if !sameOptionalString(next.MemberRoleID, current.MemberRoleID) {
		member := ""
		if next.MemberRoleID != nil {
			member = *next.MemberRoleID
		}
		args["memberRoleID"] = SummaryText(member)
	}
	agreementBefore, agreementAfter := agreementOf(current), agreementOf(next)
	if agreementAfter != nil && (agreementBefore == nil || *agreementBefore != *agreementAfter) {
		args["template"] = SummaryText(*agreementAfter)
	}
	put("rolesAdded", minus(next.roleIDs(), current.roleIDs()))
	put("rolesRemoved", minus(current.roleIDs(), next.roleIDs()))
	return OrganizationSummary{Code: SummaryPolicyAmend, Args: args}.Encoded()
}

// roleIDs is every role id the policy names: held by a member, counted by a
// rule, or named as owner or member role.
func (p *GovernancePolicy) roleIDs() map[string]bool {
	out := map[string]bool{p.OwnerRoleID: true}
	for _, member := range p.Members {
		for _, role := range member.Roles {
			out[role] = true
		}
	}
	for _, role := range clauseRoles(p.Rules) {
		out[role] = true
	}
	if p.MemberRoleID != nil {
		out[*p.MemberRoleID] = true
	}
	return out
}

func sameStringSet(a, b []string) bool {
	left, right := map[string]bool{}, map[string]bool{}
	for _, item := range a {
		left[item] = true
	}
	for _, item := range b {
		right[item] = true
	}
	if len(left) != len(right) {
		return false
	}
	for item := range left {
		if !right[item] {
			return false
		}
	}
	return true
}

func sameOptionalString(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// sameModel compares two values as Swift's Equatable does: field by field,
// which for these wire types is the same as equal wire JSON.
func sameModel(a, b any) bool {
	left, errA := EncodedJSON(a)
	right, errB := EncodedJSON(b)
	return errA == nil && errB == nil && bytes.Equal(left, right)
}

func sameRules(a, b []SigningRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameModel(&a[i], &b[i]) {
			return false
		}
	}
	return true
}

// AmendmentProposal is GovernancePolicyAmendment.proposal(replacing:with:...).
func AmendmentProposal(current, next *GovernancePolicy, anchorID, proposalID string, proposer IdentityPublicKeyDescriptor,
	createdAt, expiresAt string, nonce []byte) (*OrganizationActionProposal, error) {
	currentHash, err := current.PolicyHash()
	if err != nil {
		return nil, err
	}
	nextHash, err := next.PolicyHash()
	if err != nil {
		return nil, err
	}
	return &OrganizationActionProposal{
		Version: 1, ProposalID: proposalID, OrganizationAnchorID: anchorID, PolicyHash: currentHash,
		ActionClass: ActionPolicyAmend, PayloadHash: nextHash, PayloadSummary: AmendmentSummary(current, next),
		Audience: anchorID, CreatedAt: createdAt, ExpiresAt: expiresAt, Nonce: nonce, Proposer: proposer,
	}, nil
}

func decisionTime(bundle *ApprovalBundle) time.Time {
	var latest time.Time
	found := false
	for _, approval := range bundle.Approvals {
		if moment, ok := ParseISO8601(approval.ApprovedAt); ok && (!found || moment.After(latest)) {
			latest, found = moment, true
		}
	}
	if found {
		return latest
	}
	if moment, ok := ParseISO8601(bundle.Proposal.CreatedAt); ok {
		return moment
	}
	return time.Time{}
}

// VerifyAmendment is GovernancePolicyChain.verify(step:replacing:organizationAnchorID:).
func VerifyAmendment(current, next *GovernancePolicy, bundle *ApprovalBundle, anchorID string) error {
	proposal := &bundle.Proposal
	if next.PolicyID != current.PolicyID {
		return fail("policyIDChanged")
	}
	if next.Version != current.Version+1 {
		return fail("versionNotNext")
	}
	currentHash, err := current.PolicyHash()
	if err != nil {
		return err
	}
	if !bytes.Equal(next.PreviousPolicyHash, currentHash) {
		return fail("previousHashMismatch")
	}
	if proposal.OrganizationAnchorID != anchorID {
		return fail("proposalNotForThisOrganization")
	}
	if proposal.ActionClass != ActionPolicyAmend {
		return fail("proposalIsNotAnAmendment", proposal.ActionClass)
	}
	if !bytes.Equal(proposal.PolicyHash, currentHash) {
		return fail("proposalNotUnderPreviousPolicy")
	}
	nextHash, err := next.PolicyHash()
	if err != nil {
		return err
	}
	if !bytes.Equal(proposal.PayloadHash, nextHash) {
		return fail("payloadIsNotTheNewPolicy")
	}
	if err := next.Validate(); err != nil {
		return fail("invalidPolicy", VerdictOf(err))
	}
	// Evaluated at the newest approval, and only under the rule
	// amendmentRuleID names: another rule that also covers policy.amend
	// neither adopts a version nor hides the one that does.
	evaluation, err := EvaluateUnderRule(current, bundle, current.AmendmentRuleID, decisionTime(bundle))
	if err != nil {
		return fail("approvalsRefused", VerdictOf(err))
	}
	// Holds by construction; kept so a change to the evaluator fails closed.
	if evaluation.RuleID != current.AmendmentRuleID {
		return fail("amendmentRuleNotUsed", evaluation.RuleID)
	}
	return nil
}

// ---- Role credentials and status lists ------------------------------------------------

// UnsignedRoleCredential is OrganizationRoleCredential.unsigned: what the
// owners approve. memberRoleID is the policy's: a credential carries
// admittedVia (non-empty) exactly when its role is that id. Without a member
// role nothing can carry admittedVia.
func UnsignedRoleCredential(anchorID, credentialType string, custodian, subject IdentityPublicKeyDescriptor,
	role string, cohort *string, validUntil string, policyHash []byte, issuedAt time.Time, claimUUID string,
	memberRoleID *string, admittedVia string) (*VCClaim, error) {
	if admittedVia != "" && !contains(AdmissionRoutes, admittedVia) {
		return nil, fail("unknownAdmissionRoute", admittedVia)
	}
	if (memberRoleID != nil && role == *memberRoleID) != (admittedVia != "") {
		return nil, fail("admittedViaOnlyOnMembership")
	}
	issuerDID, err := DIDKey(custodian)
	if err != nil {
		return nil, err
	}
	subjectDID, err := DIDKey(subject)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		roleFieldOrganization: anchorID,
		roleFieldRole:         role,
		roleFieldValidUntil:   validUntil,
		roleFieldPolicyHash:   base64.StdEncoding.EncodeToString(policyHash),
		"id":                  subjectDID,
	}
	if cohort != nil {
		body[roleFieldCohort] = *cohort
	}
	if admittedVia != "" {
		body[RoleFieldAdmittedVia] = admittedVia
	}
	issued := ISO8601(issuedAt.Truncate(time.Second))
	return &VCClaim{
		Context:           append([]string{}, vcContext...),
		ID:                "cell:///identity/" + subject.UUID + "/claims/" + claimUUID,
		Type:              []string{"VerifiableCredential", GenericRoleCredential, credentialType},
		Issuer:            issuerDID,
		IssuanceDate:      issued,
		CredentialSubject: body,
		Proof:             VCProof{Type: ProofTypeFor(custodian), Created: issued, ProofPurpose: "assertionMethod", VerificationMethod: custodian.UUID},
	}, nil
}

// RolePayloadHash is the hash the owners approve: SHA-256 of the claim without proof.
func RolePayloadHash(claim *VCClaim) ([]byte, error) {
	data, err := claim.UnsignedBytes()
	if err != nil {
		return nil, err
	}
	return SHA256(data), nil
}

// RoleSummary is OrganizationRoleCredential.summary: what the owner
// approves, derived only from the credential, as a language-neutral code
// (SummaryRoleIssue) with its ids. A missing field is "?".
func RoleSummary(claim *VCClaim, displayName string) string {
	subject, _ := claim.subjectObject()
	text := func(key string) (string, bool) {
		value, ok := subject[key].(string)
		return value, ok
	}
	orUnknown := func(key string) string {
		if value, ok := text(key); ok {
			return value
		}
		return "?"
	}
	args := map[string]SummaryArgument{
		"group":      SummaryText(displayName),
		"holder":     SummaryText(orUnknown("id")),
		"role":       SummaryText(orUnknown(roleFieldRole)),
		"validUntil": SummaryText(orUnknown(roleFieldValidUntil)),
	}
	if cohort, ok := text(roleFieldCohort); ok {
		args["cohort"] = SummaryText(cohort)
	}
	if via, ok := text(RoleFieldAdmittedVia); ok {
		args["admittedVia"] = SummaryText(via)
	}
	return OrganizationSummary{Code: SummaryRoleIssue, Args: args}.Encoded()
}

// RoleOf is the role a credential carries, if any.
func RoleOf(claim *VCClaim) (string, bool) {
	subject, _ := claim.subjectObject()
	role, ok := subject[roleFieldRole].(string)
	return role, ok
}

// IsMembership is OrganizationRoleCredential.isMembership: the credential's
// role is the policy's memberRoleID. False when the policy names none.
func IsMembership(claim *VCClaim, memberRoleID *string) bool {
	role, ok := RoleOf(claim)
	return ok && memberRoleID != nil && role == *memberRoleID
}

func descriptorFromDID(did string) (IdentityPublicKeyDescriptor, bool) {
	curve, key, err := PublicKeyFromDIDKey(did)
	if err != nil {
		return IdentityPublicKeyDescriptor{}, false
	}
	algorithm := map[string]string{"Curve25519": "EdDSA", "P256": "ECDSA"}[curve]
	if algorithm == "" {
		return IdentityPublicKeyDescriptor{}, false
	}
	return IdentityPublicKeyDescriptor{UUID: did, PublicKey: key, Algorithm: algorithm, CurveType: curve}, true
}

// VerifyRoleCredential is VCClaim.verify(): the key comes from the issuer's did:key.
func VerifyRoleCredential(claim *VCClaim) bool {
	issuer, ok := claim.Issuer.(string)
	if !ok {
		return false
	}
	descriptor, ok := descriptorFromDID(issuer)
	if !ok {
		return false
	}
	if claim.Proof.ProofPurpose != "assertionMethod" || len(claim.Proof.SignatureData) == 0 ||
		len(claim.Proof.SignatureData) > 512 || claim.Proof.Type != ProofTypeFor(descriptor) {
		return false
	}
	data, err := claim.UnsignedBytes()
	return err == nil && VerifySignature(claim.Proof.SignatureData, data, descriptor)
}

type OrganizationRoleStatusList struct {
	Version              int64    `wire:"version"`
	OrganizationAnchorID string   `wire:"organizationAnchorID"`
	IssuerDID            string   `wire:"issuerDID"`
	Sequence             int64    `wire:"sequence"`
	IssuedAt             string   `wire:"issuedAt"`
	RevokedCredentialIDs []string `wire:"revokedCredentialIDs"`
	Signature            []byte   `wire:"signature,opt"`
}

func (*OrganizationRoleStatusList) ExcludedFromSignature() []string { return []string{"signature"} }

// NewStatusList is the Swift initializer: revoked ids deduplicated and sorted.
func NewStatusList(anchorID, issuerDID string, sequence int64, issuedAt string, revoked []string) *OrganizationRoleStatusList {
	seen := map[string]bool{}
	ids := []string{}
	for _, id := range revoked {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return &OrganizationRoleStatusList{Version: 1, OrganizationAnchorID: anchorID, IssuerDID: issuerDID,
		Sequence: sequence, IssuedAt: issuedAt, RevokedCredentialIDs: ids}
}

func (l *OrganizationRoleStatusList) SignatureIsValid() bool {
	descriptor, ok := descriptorFromDID(l.IssuerDID)
	if !ok {
		return false
	}
	payload, err := SignedBytes(l)
	return err == nil && VerifySignature(l.Signature, payload, descriptor)
}

// Summary is what the owners approve when a revocation is proposed: a
// language-neutral code (SummaryRoleRevoke) with the ids it revokes.
func (l *OrganizationRoleStatusList) Summary(displayName string, newlyRevoked []string) string {
	sorted := append([]string{}, newlyRevoked...)
	sort.Strings(sorted)
	return OrganizationSummary{Code: SummaryRoleRevoke, Args: map[string]SummaryArgument{
		"group":       SummaryText(displayName),
		"count":       SummaryText(fmt.Sprint(len(sorted))),
		"credentials": SummaryList(sorted),
		"sequence":    SummaryText(fmt.Sprint(l.Sequence)),
	}}.Encoded()
}

func sameStatusList(a, b *OrganizationRoleStatusList) bool {
	left, errA := EncodedJSON(a)
	right, errB := EncodedJSON(b)
	return errA == nil && errB == nil && bytes.Equal(left, right)
}

type statusMirror struct {
	list        *OrganizationRoleStatusList
	refreshedAt time.Time
}

// CredentialStatusRegistry is the node's mirror of each issuer's latest list. Checks are local.
type CredentialStatusRegistry struct {
	mirrors map[string]statusMirror
}

func NewCredentialStatusRegistry() *CredentialStatusRegistry {
	return &CredentialStatusRegistry{mirrors: map[string]statusMirror{}}
}

// Accept takes a newer signed list, or refreshes the mirror time for the same list.
func (r *CredentialStatusRegistry) Accept(list *OrganizationRoleStatusList, now time.Time) error {
	if !list.SignatureIsValid() {
		return fail("signatureInvalid")
	}
	if current, ok := r.mirrors[list.IssuerDID]; ok {
		if sameStatusList(current.list, list) {
			r.mirrors[list.IssuerDID] = statusMirror{current.list, now}
			return nil
		}
		if list.Sequence <= current.list.Sequence {
			return fail("sequenceNotNewer", fmt.Sprintf("%d>=%d", current.list.Sequence, list.Sequence))
		}
	}
	r.mirrors[list.IssuerDID] = statusMirror{list, now}
	return nil
}

func (r *CredentialStatusRegistry) HasMirror(issuerDID string) bool {
	_, ok := r.mirrors[issuerDID]
	return ok
}

// Status is "valid", "revoked" or "unknown" (no mirror, or older than maxAge).
func (r *CredentialStatusRegistry) Status(issuerDID, credentialID string, now time.Time, maxAge time.Duration) string {
	mirror, ok := r.mirrors[issuerDID]
	if !ok || now.Sub(mirror.refreshedAt) > maxAge {
		return statusUnknown
	}
	if contains(mirror.list.RevokedCredentialIDs, credentialID) {
		return statusRevoked
	}
	return statusValid
}

// ---- Role access (the TrustedIssuer checks a role condition depends on) -----------------

var roleAccessHardFailures = map[string]bool{
	"issuer_not_registered_or_inactive": true,
	"issuer_context_not_allowed":        true,
	"vc_type_missing":                   true,
	"vc_issuer_mismatch":                true,
	"vc_credential_subject_missing":     true,
	"revocation_check_failed":           true,
	"revocation_check_unsupported":      true,
	"revocation_status_unknown":         true,
	"vc_subject_validity_expired":       true,
	"claim_subject_path_missing":        true,
	"claim_predicate_not_met":           true,
	"subject_binding_missing":           true,
	"subject_binding_mismatch":          true,
	"vc_signature_invalid":              true,
}

// SubjectValidUntil reads credentialSubject.validUntil. present=false when
// absent; ok=false when present but unreadable (fails closed). A plain date
// means the end of that day in UTC.
func SubjectValidUntil(subject map[string]any) (until time.Time, present, ok bool) {
	raw, present := subject[roleFieldValidUntil]
	if !present {
		return time.Time{}, false, false
	}
	text, isText := raw.(string)
	if !isText {
		return time.Time{}, true, false
	}
	if moment, parsed := ParseISO8601(text); parsed {
		return moment, true, true
	}
	if len(text) == 10 {
		if day, err := time.Parse("2006-01-02", text); err == nil {
			return day.UTC().Add(86_399 * time.Second), true, true
		}
	}
	return time.Time{}, true, false
}

// RoleAccessRequest is what a node knows when a role condition is checked.
type RoleAccessRequest struct {
	TrustedIssuers         map[string][]string // issuer DID -> contexts
	ContextID              string
	RequesterDID           string
	RequiredType           string
	ExpectedRole           string
	Registry               *CredentialStatusRegistry
	Now                    time.Time
	RequireRevocationCheck bool
	// SubjectPath is the credentialSubject field compared with ExpectedRole.
	// Empty means "role"; RoleFieldAdmittedVia asks for a way of admission,
	// which only membership credentials carry.
	SubjectPath string
}

// RoleAccessDecision is "trusted" or "untrusted", with TrustedIssuer reason codes.
type RoleAccessDecision struct {
	Decision string
	Reasons  []string
}

// RoleAccess decides whether claim opens a cell whose Agreement condition asks
// for ExpectedRole, with the checks TrustedIssuerCell makes for a
// ProvedClaimCondition and the same reason codes. Any hard failure refuses.
func RoleAccess(claim *VCClaim, request RoleAccessRequest) RoleAccessDecision {
	issuer, _ := claim.Issuer.(string)
	contexts, registered := request.TrustedIssuers[issuer]
	if issuer == "" || !registered {
		return RoleAccessDecision{"untrusted", []string{"issuer_not_registered_or_inactive"}}
	}
	if !contains(contexts, request.ContextID) {
		return RoleAccessDecision{"untrusted", []string{"issuer_context_not_allowed"}}
	}
	var reasons []string
	if !contains(claim.Type, request.RequiredType) {
		reasons = append(reasons, "vc_type_missing")
	}
	subject, _ := claim.subjectObject()
	if until, present, ok := SubjectValidUntil(subject); present {
		if ok && !until.Before(request.Now) {
			reasons = append(reasons, "vc_subject_validity_ok")
		} else {
			reasons = append(reasons, "vc_subject_validity_expired")
		}
	}
	if request.RequireRevocationCheck {
		if request.Registry != nil && request.Registry.HasMirror(issuer) && claim.ID != "" {
			switch request.Registry.Status(issuer, claim.ID, request.Now, DefaultMirrorMaxAge) {
			case statusValid:
				reasons = append(reasons, "revocation_status_valid")
			case statusRevoked:
				reasons = append(reasons, "revocation_check_failed")
			default:
				reasons = append(reasons, "revocation_status_unknown")
			}
		} else {
			reasons = append(reasons, "revocation_check_unsupported")
		}
	}
	path := request.SubjectPath
	if path == "" {
		path = roleFieldRole
	}
	if role, present := subject[path]; !present {
		reasons = append(reasons, "claim_subject_path_missing")
	} else if text, _ := role.(string); text != request.ExpectedRole {
		reasons = append(reasons, "claim_predicate_not_met")
	}
	if id, _ := subject["id"].(string); id == "" {
		reasons = append(reasons, "subject_binding_missing")
	} else if id != request.RequesterDID {
		reasons = append(reasons, "subject_binding_mismatch")
	}
	if VerifyRoleCredential(claim) {
		reasons = append(reasons, "vc_signature_valid")
	} else {
		reasons = append(reasons, "vc_signature_invalid")
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		if roleAccessHardFailures[reason] {
			return RoleAccessDecision{"untrusted", reasons}
		}
	}
	return RoleAccessDecision{"trusted", reasons}
}

// NewOrganizationModel returns an empty model for an org.* fixture type.
func NewOrganizationModel(typeName string) (Model, error) {
	switch typeName {
	case "GovernancePolicy":
		return &GovernancePolicy{}, nil
	case "OrganizationGenesisSeal":
		return &OrganizationGenesisSeal{}, nil
	case "OrganizationActionProposal":
		return &OrganizationActionProposal{}, nil
	case "OrganizationApproval":
		return &OrganizationApproval{}, nil
	case "ApprovalBundle":
		return &ApprovalBundle{}, nil
	case "OrganizationRoleStatusList":
		return &OrganizationRoleStatusList{}, nil
	case "VCClaim":
		return &VCClaim{}, nil
	}
	return nil, fmt.Errorf("interop: unknown organization type %s", typeName)
}
