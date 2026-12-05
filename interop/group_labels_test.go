// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// Iteration 6 in Go: labels per language (localized-labels), the membership
// cell's condition (access-in-agreement), and role, rule and template ids
// that mean nothing (role-node, quorum-per-access, ids-before-genesis).

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// groupSummaryTextCanonical is the shown text of a GroupSummaryText case as
// canonical JSON, as InteropFixturesV1Tests.groupSummaryTextCanonical makes it.
func groupSummaryTextCanonical(encoded []byte) ([]byte, error) {
	value, err := DecodeJSON(encoded)
	if err != nil {
		return nil, err
	}
	input := value.(map[string]any)
	catalogue, err := catalogueFromWire(input["catalogue"])
	if err != nil {
		return nil, err
	}
	policyOf := func(key string) (*GovernancePolicy, error) {
		raw, ok := input[key]
		if !ok {
			return nil, nil
		}
		var policy GovernancePolicy
		if err := FromWire(raw, &policy); err != nil {
			return nil, err
		}
		return &policy, nil
	}
	context := GroupSummaryContext{
		Locale: input["locale"].(string), Catalogue: catalogue, Names: map[string]string{},
		Credentials: map[string]GroupSummaryCredential{}, TimeZoneID: input["timeZoneID"].(string),
	}
	context.Now, _ = input["now"].(string)
	context.Journal, _ = input["journal"].(bool)
	if context.Policy, err = policyOf("policy"); err != nil {
		return nil, err
	}
	if context.NextPolicy, err = policyOf("nextPolicy"); err != nil {
		return nil, err
	}
	if raw, ok := input["previousCatalogue"]; ok {
		previous, err := catalogueFromWire(raw)
		if err != nil {
			return nil, err
		}
		context.PreviousCatalogue = &previous
	}
	for id, name := range input["names"].(map[string]any) {
		context.Names[id] = name.(string)
	}
	for id, raw := range input["credentials"].(map[string]any) {
		object := raw.(map[string]any)
		roleID, _ := object["roleID"].(string)
		holder, _ := object["holder"].(string)
		context.Credentials[id] = GroupSummaryCredential{RoleID: roleID, Holder: holder}
	}
	shown := ShippedGroupLabels.Render(input["payloadSummary"].(string), context)
	gaps := make([]any, len(shown.Gaps))
	for i, gap := range shown.Gaps {
		var shownLocale any
		if gap.ShownLocale != nil {
			shownLocale = *gap.ShownLocale
		}
		gaps[i] = map[string]any{"kind": gap.Kind, "id": gap.ID, "locale": gap.Locale, "shownLocale": shownLocale}
	}
	var code any
	if shown.Code != nil {
		code = *shown.Code
	}
	return CanonicalJSON(map[string]any{
		"code": code, "text": shown.Text, "display": shown.Display, "fingerprint": shown.Fingerprint, "gaps": gaps,
	}, FoundationOrder)
}

func wireObject(t *testing.T, model Model) any {
	t.Helper()
	data, err := SignedBytes(model)
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// membershipConditionPolicies are the four policies of
// group.membership-contract, built in Go.
func membershipConditionPolicies(t *testing.T, parties map[string]IdentityPublicKeyDescriptor) map[string]*GovernancePolicy {
	t.Helper()
	const since, anchorID = "2026-10-01T00:00:00Z", "entity:interop-membership"
	alice := []IdentityPublicKeyDescriptor{parties["alice"]}
	moderator, member := testRoleModerator, testRoleMember
	build := func(group OwnerGroup) *GovernancePolicy {
		t.Helper()
		group.PolicyID, group.Owners, group.Agreement, group.OwnerRoleID, group.ValidFrom = anchorID, alice, RolesOneGovernanceAll, testRoleOwner, since
		policy, err := group.Policy()
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	ownersOnly := build(OwnerGroup{})
	wildcard := build(OwnerGroup{})
	for i := range wildcard.Rules {
		wildcard.Rules[i].ActionClasses = []string{ActionWildcard}
	}
	return map[string]*GovernancePolicy{
		"owners-only": ownersOnly,
		"moderated": build(OwnerGroup{ModeratorRoleID: &moderator, MemberRoleID: &member,
			Moderators: []IdentityPublicKeyDescriptor{parties["carol"]}}),
		"no-moderators": build(OwnerGroup{ModeratorRoleID: &moderator, MemberRoleID: &member, AdmitsMembers: true}),
		"wildcard":      wildcard,
	}
}

func membershipPresented(parties map[string]IdentityPublicKeyDescriptor) map[string]IdentityPublicKeyDescriptor {
	moderator := parties["carol"]
	otherUUID := moderator
	otherUUID.UUID = parties["bob"].UUID
	otherKey := moderator
	otherKey.PublicKey, otherKey.Algorithm, otherKey.CurveType = parties["mallory"].PublicKey, parties["mallory"].Algorithm, parties["mallory"].CurveType
	relabelled := moderator
	relabelled.DisplayName = strPtr("Carol the Moderator")
	holderOtherKey := parties["bob"]
	holderOtherKey.PublicKey, holderOtherKey.Algorithm, holderOtherKey.CurveType = parties["mallory"].PublicKey, parties["mallory"].Algorithm, parties["mallory"].CurveType
	return map[string]IdentityPublicKeyDescriptor{
		"owner": parties["alice"], "moderator": moderator, "stranger": parties["mallory"],
		"moderator-other-uuid": otherUUID, "moderator-other-key": otherKey, "moderator-relabelled": relabelled,
		"holder": parties["bob"], "holder-other-key": holderOtherKey,
	}
}

// membershipIssued is what the group issued in group.membership-contract,
// built in Go: Bob's credential, and Carol's, revoked.
func membershipIssued(t *testing.T, parties map[string]IdentityPublicKeyDescriptor) []map[string]any {
	t.Helper()
	did := func(name string) string {
		value, err := DIDKey(parties[name])
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	return []map[string]any{
		{"credentialSubject": map[string]any{"id": did("bob")}, "revoked": false},
		{"credentialSubject": map[string]any{"id": did("carol")}, "revoked": true},
	}
}

// goMembershipContractObject is group.membership-contract as Go makes it:
// the contract from the code, the policies built in Go, and both cells'
// conditions decided in Go for each (policy, presented) row Swift lists.
func goMembershipContractObject(t *testing.T, encoded []byte) map[string]any {
	t.Helper()
	f := loadGroupFixtures(t)
	value, err := DecodeJSON(encoded)
	if err != nil {
		t.Fatal(err)
	}
	swift := value.(map[string]any)
	policies := membershipConditionPolicies(t, f.parties)
	presented := membershipPresented(f.parties)
	object := GroupMembershipContractObject()
	policyObjects := map[string]any{}
	for name, policy := range policies {
		hash, _ := policy.PolicyHash()
		policyObjects[name] = map[string]any{"policy": wireObject(t, policy), "policyHashBase64": base64Std(hash)}
	}
	object["policies"] = policyObjects
	presentedObjects := map[string]any{}
	for name, descriptor := range presented {
		presentedObjects[name] = descriptorWire(descriptor)
	}
	object["presented"] = presentedObjects
	issued := membershipIssued(t, f.parties)
	issuedObjects := make([]any, len(issued))
	for i, credential := range issued {
		issuedObjects[i] = credential
	}
	object["issued"] = issuedObjects
	subjects := IssuedSubjectIDs(issued)
	var rows []any
	for _, raw := range swift["verdicts"].([]any) {
		row := raw.(map[string]any)
		policy, descriptor := policies[row["policy"].(string)], presented[row["presented"].(string)]
		if policy == nil {
			t.Fatalf("unknown policy %v", row["policy"])
		}
		rows = append(rows, map[string]any{
			"policy": row["policy"], "presented": row["presented"],
			"membershipAdmitted": policy.MembershipCellMember(descriptor) != nil,
			"groupAdmitted":      policy.GroupCellOwner(descriptor) != nil,
			"holder":             MembershipHolder(descriptor, subjects),
			"agreementAdmitted":  policy.MembershipAgreementAdmits(descriptor, subjects),
		})
	}
	object["verdicts"] = rows
	return object
}

func TestGroupLabelsAreTheFixtureFileByteForByte(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "v1", "group-labels.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(GroupLabelsJSON(), fixture) {
		t.Fatal("interop/group-labels.v1.json differs from testdata/v1/group-labels.v1.json: copy it again")
	}
	if len(ShippedGroupLabels.Messages) == 0 {
		t.Fatal("the shipped labels do not parse")
	}
	// Every key has both languages CellBase ships.
	for key, values := range ShippedGroupLabels.Messages {
		if values["nb-NO"] == "" || values["en-US"] == "" {
			t.Errorf("%s lacks nb-NO or en-US", key)
		}
	}
}

func TestResolveTextReadsKeysInSortedOrder(t *testing.T) {
	// " nb-NO" and "nb-NO" normalize to the same language; the key that
	// sorts first wins, on every run.
	for i := 0; i < 20; i++ {
		got, ok := ResolveText(map[string]string{"nb-NO": "second", " nb-NO": "first"}, "nb-NO")
		if !ok || got.Value != "first" || got.ResolvedLocale != "nb-NO" {
			t.Fatalf("got %+v", got)
		}
	}
	if got, _ := ResolveText(map[string]string{"en-US": "x", "nb": "y"}, "nb-NO"); got.Value != "y" || got.ResolvedLocale != "nb" {
		t.Errorf("base language: %+v", got)
	}
	if got, _ := ResolveText(map[string]string{"de": "z", "fr": "w"}, "sv-SE"); got.Value != "z" || got.ResolvedLocale != "de" {
		t.Errorf("first sorted when nothing matches: %+v", got)
	}
	if _, ok := ResolveText(map[string]string{"nb-NO": "  "}, "nb-NO"); ok {
		t.Error("a blank text resolves")
	}
	for tag, valid := range map[string]bool{"nb-NO": true, "en": true, "nb_NO": false, "norsk": false, "n": false, "nb-": false, "zh-Hant-TW": true, "nb-NOå": false} {
		if IsValidGroupLabelLocale(tag) != valid {
			t.Errorf("%q valid = %v", tag, !valid)
		}
	}
}

func TestGroupIdentifiers(t *testing.T) {
	for id, valid := range map[string]bool{"q7f2k9m4x1ta": true, "owner": false, "q7f2k9m4x1tå": false, " h4j9s2d7l3e": false,
		"Q7F2K9M4X1TA": false, "q7f2k9m4x1t-": true, "q7f2k9m4x1tab": false, "": false} {
		if IsValidGroupIdentifier(id) != valid {
			t.Errorf("%q valid = %v", id, !valid)
		}
	}
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := RandomGroupIdentifier()
		if !IsValidGroupIdentifier(id) || strings.Contains(id, "-") || seen[id] {
			t.Fatalf("random id %q", id)
		}
		seen[id] = true
	}
	// The fixed ids of the templates and rules are ids, and differ.
	ids := []string{AgreementRolesRuleID, AgreementGovernanceRuleID, AgreementMembershipRuleID, SoleProprietorshipRuleID}
	for _, agreement := range OwnershipAgreementList {
		ids = append(ids, agreement.TemplateID)
	}
	unique := map[string]bool{}
	for _, id := range ids {
		if !IsValidGroupIdentifier(id) || unique[id] {
			t.Errorf("fixed id %q", id)
		}
		unique[id] = true
	}
}

// ids-before-genesis: templates built with random ids for the owner,
// moderator and member roles reach the same verdicts as the Swift fixtures,
// and every fixture verdict holds with the roles renamed.
func TestRandomRoleIDsGiveTheSameVerdicts(t *testing.T) {
	f := loadOrgFixtures(t)
	for round := 0; round < 5; round++ {
		owner, moderator, member := RandomGroupIdentifier(), RandomGroupIdentifier(), RandomGroupIdentifier()
		if owner == moderator || owner == member || moderator == member {
			continue
		}
		policy := f.moderatedPolicy(t, owner, moderator, member)
		if err := policy.Validate(); err != nil {
			t.Fatal(err)
		}
		admit := f.proposal(policy, ActionMembershipAdmit, "bob", "random-admit")
		roleIssue := f.proposal(policy, ActionRoleIssue, "carol", "random-role")
		amend := f.proposal(policy, ActionPolicyAmend, "alice", "random-amend")
		cases := []struct {
			name    string
			bundle  *ApprovalBundle
			fixture string
		}{
			{"moderator admits", f.bundleAs(t, admit, moderator, "carol"), "org.bundle.membership-admit.moderator"},
			{"moderator gives a role", f.bundleAs(t, roleIssue, moderator, "carol"), "org.bundle.role-issue.moderator"},
		}
		for _, c := range cases {
			if got, want := BundleVerdict(policy, c.bundle, f.verifyAt), f.cases[c.fixture].Expect.Verdict; got != want {
				t.Errorf("round %d %s: %s, Swift fixture says %s", round, c.name, got, want)
			}
		}
		if got := BundleVerdict(policy, f.bundleAs(t, amend, owner, "alice"), f.verifyAt); got != "met:"+AgreementGovernanceRuleID+":0" {
			t.Errorf("round %d owner amends: %s", round, got)
		}
		if got := BundleVerdict(policy, f.bundleAs(t, amend, moderator, "carol"), f.verifyAt); got != "clauseNotSatisfied" {
			t.Errorf("round %d moderator amends: %s", round, got)
		}
		// The membership cell and the group cell decide by the policy's
		// fields, never by a word.
		if policy.MembershipCellMember(f.descriptors["carol"]) == nil || policy.GroupCellOwner(f.descriptors["carol"]) != nil ||
			policy.GroupCellOwner(f.descriptors["alice"]) == nil || policy.MembershipCellMember(f.descriptors["mallory"]) != nil {
			t.Errorf("round %d: cell conditions", round)
		}
	}
	// Every org.* verdict Swift states holds with the role ids renamed
	// consistently in the policy and the approvals: an id means nothing.
	rename := map[string]string{testRoleOwner: RandomGroupIdentifier(), testRoleModerator: RandomGroupIdentifier(), testRoleMember: RandomGroupIdentifier()}
	renamed := func(role string) string {
		if next, ok := rename[role]; ok {
			return next
		}
		return role
	}
	checked := 0
	for _, id := range sortedIDs(f.cases) {
		c := f.cases[id]
		if c.Type != "ApprovalBundle" || !strings.HasPrefix(c.Expect.Verdict, "met:") {
			continue
		}
		policy := f.decode(t, c.Related["policy"]).(*GovernancePolicy)
		bundle := f.decode(t, id).(*ApprovalBundle)
		for i := range policy.Members {
			for j := range policy.Members[i].Roles {
				policy.Members[i].Roles[j] = renamed(policy.Members[i].Roles[j])
			}
		}
		for i := range policy.Rules {
			for j := range policy.Rules[i].AnyOf {
				for k := range policy.Rules[i].AnyOf[j].Requirements {
					policy.Rules[i].AnyOf[j].Requirements[k].Role = renamed(policy.Rules[i].AnyOf[j].Requirements[k].Role)
				}
			}
		}
		policy.OwnerRoleID = renamed(policy.OwnerRoleID)
		if policy.MemberRoleID != nil {
			policy.MemberRoleID = strPtr(renamed(*policy.MemberRoleID))
		}
		if err := policy.Validate(); err != nil {
			t.Fatalf("%s: renamed policy: %v", id, err)
		}
		proposal := bundle.Proposal
		proposal.PolicyHash, _ = policy.PolicyHash()
		var signers []string
		for _, approval := range bundle.Approvals {
			for name, descriptor := range f.descriptors {
				if descriptor.SameKey(approval.Approver) {
					signers = append(signers, name)
				}
			}
		}
		again := &ApprovalBundle{Proposal: proposal}
		for i, approval := range bundle.Approvals {
			signed, err := SignApproval(&proposal, approval.Approver, renamed(approval.Role), f.signer(signers[i]), approval.ApprovedAt)
			if err != nil {
				t.Fatal(err)
			}
			again.Approvals = append(again.Approvals, *signed)
		}
		if got := BundleVerdict(policy, again, f.verifyAt); got != c.Expect.Verdict {
			t.Errorf("%s with renamed roles: %s, Swift says %s", id, got, c.Expect.Verdict)
		}
		checked++
	}
	if checked < 6 {
		t.Errorf("only %d met bundles checked", checked)
	}
}

// quorum-per-access: a policy amendment is decided only under the rule
// amendmentRuleID names, however many rules cover policy.amend.
func TestAmendmentIsDecidedUnderTheAmendmentRule(t *testing.T) {
	f := loadOrgFixtures(t)
	twoRules := f.decode(t, "org.policy.two-amend-rules").(*GovernancePolicy)
	if twoRules.Rules[0].RuleID == twoRules.AmendmentRuleID || !Covers(twoRules.Rules[0], ActionPolicyAmend) {
		t.Fatal("the fixture's first rule is not the extra one")
	}
	only := f.decode(t, "org.bundle.amend-two-rules.only-alice").(*ApprovalBundle)
	// Every covering rule would let Alice alone through the first rule.
	if evaluation, err := Evaluate(twoRules, only, f.verifyAt); err != nil || evaluation.RuleID != twoRules.Rules[0].RuleID {
		t.Fatalf("plain evaluation: %v %v", evaluation, err)
	}
	if got := BundleVerdict(twoRules, only, f.verifyAt); got != "clauseNotSatisfied" {
		t.Errorf("decide: %s", got)
	}
	next := f.policy(t, []string{"alice"}, RolesOneGovernanceAll, 2, twoRules)
	if hash, _ := next.PolicyHash(); !bytes.Equal(hash, only.Proposal.PayloadHash) {
		t.Fatal("Go builds another next policy than Swift")
	}
	if got := VerdictOf(VerifyAmendment(twoRules, next, only, geAnchor)); got != "approvalsRefused" {
		t.Errorf("chain with Alice alone: %s", got)
	}
	both := f.decode(t, "org.bundle.amend-two-rules.both").(*ApprovalBundle)
	if err := VerifyAmendment(twoRules, next, both, geAnchor); err != nil {
		t.Errorf("chain with both: %v", err)
	}
	// A next policy that is not valid is refused before any approval counts.
	broken := *next
	broken.OwnerRoleID = "owner"
	if got := VerdictOf(VerifyAmendment(twoRules, &broken, both, geAnchor)); got != "payloadIsNotTheNewPolicy" {
		t.Errorf("tampered next: %s", got)
	}
	if err := VerifyAmendment(twoRules, &broken, f.amend(t, twoRules, &broken, "broken", "alice", "bob"), geAnchor); VerdictOf(err) != "invalidPolicy" ||
		err.Error() != "invalidPolicy: invalidRoleID" {
		t.Errorf("approved next policy with a word as owner role: %v", err)
	}
}

func TestAmendmentSummaryNamesEveryChange(t *testing.T) {
	g := loadGroupFixtures(t)
	c := g.cases["group.summary-text.policy-amend"]
	var input struct {
		PayloadSummary string          `json:"payloadSummary"`
		Policy         json.RawMessage `json:"policy"`
		NextPolicy     json.RawMessage `json:"nextPolicy"`
	}
	if err := json.Unmarshal(b64(t, c.EncodedBase64), &input); err != nil {
		t.Fatal(err)
	}
	var current, next GovernancePolicy
	if err := Decode(input.Policy, &current); err != nil {
		t.Fatal(err)
	}
	if err := Decode(input.NextPolicy, &next); err != nil {
		t.Fatal(err)
	}
	if got := AmendmentSummary(&current, &next); got != input.PayloadSummary {
		t.Errorf("Go summary\n got %s\nwant %s", got, input.PayloadSummary)
	}
	if _, ok := DecodeOrganizationSummary(input.PayloadSummary); !ok {
		t.Error("the summary does not decode")
	}
	for _, text := range []string{"Gruppa gir rollen «student» til Alice.", `{"code":"summary.role-issue"}`,
		`{"args":{},"code":"summary.nothing"}`, `{"code":"summary.status-list-genesis","args":{}}`} {
		if _, ok := DecodeOrganizationSummary(text); ok {
			t.Errorf("%q decodes as a summary", text)
		}
	}
	if _, ok := DecodeOrganizationSummary(`{"args":{},"code":"summary.status-list-genesis"}`); !ok {
		t.Error("the genesis summary does not decode")
	}
}
