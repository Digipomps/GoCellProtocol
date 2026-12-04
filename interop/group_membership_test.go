// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// Membership (PDD_medlemsbevis-gruppe_2026-11-24, WP6): moderator,
// admittedVia, the national-ID pseudonym and the shared membership access
// table (Go column), against the Swift fixtures.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// moderatedPolicy is org.policy.moderated built in Go: Alice owns the
// group, Carol is moderator, with the Swift fixtures' role ids.
func (f orgFixtures) moderatedPolicy(t *testing.T, owner, moderator, member string) *GovernancePolicy {
	t.Helper()
	policy, err := OwnerGroup{PolicyID: geAnchor, Owners: []IdentityPublicKeyDescriptor{f.descriptors["alice"]},
		Agreement: RolesOneGovernanceAll, OwnerRoleID: owner, ModeratorRoleID: &moderator, MemberRoleID: &member,
		ValidFrom: "2026-10-01T00:00:00Z", Moderators: []IdentityPublicKeyDescriptor{f.descriptors["carol"]}}.Policy()
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestMembershipGoBuildsTheSameAsSwift(t *testing.T) {
	f := loadOrgFixtures(t)
	moderated := f.moderatedPolicy(t, testRoleOwner, testRoleModerator, testRoleMember)
	expectEncoded(t, "org.policy.moderated", moderated, f)
	hash, _ := moderated.PolicyHash()
	if !bytes.Equal(hash, b64(t, f.cases["org.policy.moderated"].Related["policyHashBase64"])) {
		t.Error("org.policy.moderated: policy hash differs")
	}
	issuedAt, _ := ParseISO8601("2026-10-27T11:59:45Z")
	for _, c := range []struct{ id, via, serial string }{
		{"org.membership.moderator", AdmittedByModerator, "0101"},
		{"org.membership.national-id", AdmittedByNationalIDNorway, "0102"},
	} {
		credential, err := UnsignedRoleCredential(geAnchor, "InteropGruppeRoleCredential", f.descriptors["custodian"],
			f.descriptors["bob"], testRoleMember, nil, "2027-06-30", hash, issuedAt, "0201E000-0000-4000-8000-00000000"+c.serial,
			moderated.MemberRoleID, c.via)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := credential.UnsignedBytes()
		credential.Proof.SignatureData, _ = f.signer("custodian")(data)
		expectEncoded(t, c.id, credential, f)
		if !VerifyRoleCredential(credential) || !IsMembership(credential, moderated.MemberRoleID) {
			t.Errorf("%s: does not verify as a membership", c.id)
		}
		if got, want := RoleSummary(credential, "Interop-gruppa (test)"), f.cases[c.id].Related["summary"]; got != want {
			t.Errorf("%s summary %q, want %q", c.id, got, want)
		}
		if strings.Contains(string(data), "pseudonym") {
			t.Errorf("%s carries a pseudonym", c.id)
		}
	}
}

func mustEncode(t *testing.T, model any) []byte {
	t.Helper()
	data, err := EncodedJSON(model)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPolicyWithoutModeratorsIsUnchanged(t *testing.T) {
	f := loadOrgFixtures(t)
	plain, err := OwnerGroup{PolicyID: geAnchor, Owners: []IdentityPublicKeyDescriptor{f.descriptors["alice"]},
		Agreement: RolesOneGovernanceAll, OwnerRoleID: testRoleOwner, ValidFrom: "2026-10-01T00:00:00Z"}.Policy()
	if err != nil {
		t.Fatal(err)
	}
	expectEncoded(t, "org.policy.v1", plain, f)
	if plain.MemberRoleID != nil || plain.CoversMembership() {
		t.Error("an owner group without moderators admits members")
	}
}

func TestAdmittedViaOnlyOnMembership(t *testing.T) {
	f := loadOrgFixtures(t)
	now := time.Unix(0, 0)
	member := strPtr(testRoleMember)
	if _, err := UnsignedRoleCredential(geAnchor, "X", f.descriptors["custodian"], f.descriptors["bob"], testRoleMember, nil,
		"2027-06-30", make([]byte, 32), now, "c", member, ""); VerdictOf(err) != "admittedViaOnlyOnMembership" {
		t.Errorf("member without admittedVia: %v", err)
	}
	if _, err := UnsignedRoleCredential(geAnchor, "X", f.descriptors["custodian"], f.descriptors["bob"], testRoleResearcher, nil,
		"2027-06-30", make([]byte, 32), now, "c", member, AdmittedByModerator); VerdictOf(err) != "admittedViaOnlyOnMembership" {
		t.Errorf("another role with admittedVia: %v", err)
	}
	// Without a member role nothing carries admittedVia.
	if _, err := UnsignedRoleCredential(geAnchor, "X", f.descriptors["custodian"], f.descriptors["bob"], testRoleMember, nil,
		"2027-06-30", make([]byte, 32), now, "c", nil, AdmittedByModerator); VerdictOf(err) != "admittedViaOnlyOnMembership" {
		t.Errorf("admittedVia without a member role: %v", err)
	}
	if _, err := UnsignedRoleCredential(geAnchor, "X", f.descriptors["custodian"], f.descriptors["bob"], testRoleMember, nil,
		"2027-06-30", make([]byte, 32), now, "c", member, "national-id:SE"); VerdictOf(err) != "unknownAdmissionRoute" {
		t.Errorf("unknown route: %v", err)
	}
}

func TestModeratorAdmitsMembersButGivesNoOtherRole(t *testing.T) {
	f := loadOrgFixtures(t)
	policy := f.decode(t, "org.policy.moderated").(*GovernancePolicy)
	for _, id := range []string{"org.bundle.membership-admit.moderator", "org.bundle.role-issue.moderator"} {
		if got, want := BundleVerdict(policy, f.decode(t, id).(*ApprovalBundle), f.verifyAt), f.cases[id].Expect.Verdict; got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	ownerAdmit := f.bundle(t, f.proposal(policy, ActionMembershipAdmit, "alice", "owner-admit"), "alice")
	if got := BundleVerdict(policy, ownerAdmit, f.verifyAt); got != "met:"+AgreementMembershipRuleID+":1" {
		t.Errorf("owner admit: %s", got)
	}
	// The moderator approving as a member role it does not hold, or as the
	// member role, is refused: the member role never approves.
	carolAsMember := f.bundleAs(t, f.proposal(policy, ActionMembershipAdmit, "carol", "carol-member"), testRoleMember, "carol")
	if got := BundleVerdict(policy, carolAsMember, f.verifyAt); got != "approverLacksRole" {
		t.Errorf("carol as member: %s", got)
	}
}

func TestOwnerWhoIsModeratorHasBothRoles(t *testing.T) {
	f := loadOrgFixtures(t)
	alice := f.descriptors["alice"]
	moderator, member := testRoleModerator, testRoleMember
	group := OwnerGroup{PolicyID: geAnchor, Owners: []IdentityPublicKeyDescriptor{alice}, Agreement: RolesOneGovernanceAll,
		OwnerRoleID: testRoleOwner, ModeratorRoleID: &moderator, MemberRoleID: &member, ValidFrom: "2026-10-01T00:00:00Z",
		Moderators: []IdentityPublicKeyDescriptor{alice}}
	policy, err := group.Policy()
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Members) != 1 || strings.Join(policy.Members[0].Roles, ",") != testRoleOwner+","+testRoleModerator {
		t.Errorf("members %+v", policy.Members)
	}
	carol := f.descriptors["carol"]
	group.Moderators = []IdentityPublicKeyDescriptor{carol, carol}
	if _, err := group.Policy(); VerdictOf(err) != "duplicateModerator" {
		t.Errorf("duplicate moderator: %v", err)
	}
	group.Moderators = []IdentityPublicKeyDescriptor{carol}
	group.MemberRoleID = nil
	if _, err := group.Policy(); VerdictOf(err) != "membershipRolesMissing" {
		t.Errorf("moderators without a member role: %v", err)
	}
	group.MemberRoleID, group.ModeratorRoleID = &member, strPtr(testRoleOwner)
	if _, err := group.Policy(); VerdictOf(err) != "moderatorRoleIsOwnerRole" {
		t.Errorf("moderator role is the owner role: %v", err)
	}
	group.ModeratorRoleID, group.MemberRoleID = &moderator, strPtr(testRoleOwner)
	if _, err := group.Policy(); VerdictOf(err) != "invalidPolicy" {
		t.Errorf("member role is the owner role: %v", err)
	}
}

type membershipMatrix struct {
	ContextID    string `json:"contextId"`
	MaxMirrorAge int64  `json:"maximumMirrorAgeSeconds"`
	Scenarios    []struct {
		ID            string `json:"id"`
		AdmittedVia   string `json:"admittedVia"`
		Tamper        bool   `json:"tamper"`
		IssuerTrusted bool   `json:"issuerTrusted"`
		Status        string `json:"status"`
		Requirement   string `json:"requirement"`
		Decision      string `json:"decision"`
		Reason        string `json:"reason"`
	} `json:"scenarios"`
}

func TestMembershipAccessMatrixMatchesSharedTable(t *testing.T) {
	f := loadOrgFixtures(t)
	raw, err := os.ReadFile(filepath.Join("testdata", "v1", "org.membership.access-matrix.json"))
	if err != nil {
		t.Fatal(err)
	}
	var matrix membershipMatrix
	if err := json.Unmarshal(raw, &matrix); err != nil {
		t.Fatal(err)
	}
	if len(matrix.Scenarios) != 8 {
		t.Fatalf("want 8 scenarios, got %d", len(matrix.Scenarios))
	}
	requirements := map[string][2]string{
		"member":      {RoleFieldRole, *f.decode(t, "org.policy.moderated").(*GovernancePolicy).MemberRoleID},
		"national-id": {RoleFieldAdmittedVia, AdmittedByNationalIDNorway},
	}
	bob, _ := DIDKey(f.descriptors["bob"])
	for _, scenario := range matrix.Scenarios {
		caseID := "org.membership.national-id"
		if scenario.Tamper {
			caseID = "org.membership.tampered"
		} else if scenario.AdmittedVia == AdmittedByModerator {
			caseID = "org.membership.moderator"
		}
		credential := f.decode(t, caseID).(*VCClaim)
		issuer := f.cases[caseID].Related["issuerDID"]
		mirroredAt := f.verifyAt
		if scenario.Status == "stale" {
			mirroredAt = f.verifyAt.Add(-time.Duration(matrix.MaxMirrorAge+1) * time.Second)
		}
		registry := NewCredentialStatusRegistry()
		if err := registry.Accept(f.decode(t, "org.status.v1").(*OrganizationRoleStatusList), mirroredAt); err != nil {
			t.Fatal(err)
		}
		if scenario.Status == "revoked" {
			if err := registry.Accept(f.decode(t, "org.status.membership-revoked").(*OrganizationRoleStatusList), mirroredAt); err != nil {
				t.Fatal(err)
			}
		}
		trusted := map[string][]string{}
		if scenario.IssuerTrusted {
			trusted[issuer] = []string{matrix.ContextID}
		}
		requirement := requirements[scenario.Requirement]
		result := RoleAccess(credential, RoleAccessRequest{TrustedIssuers: trusted, ContextID: matrix.ContextID,
			RequesterDID: bob, RequiredType: "InteropGruppeRoleCredential", ExpectedRole: requirement[1],
			SubjectPath: requirement[0], Registry: registry, Now: f.verifyAt, RequireRevocationCheck: true})
		decision := "unresolved"
		if result.Decision == "trusted" {
			decision = "met"
		}
		if decision != scenario.Decision || !contains(result.Reasons, scenario.Reason) {
			t.Errorf("%s: %s %v, want %s with %s", scenario.ID, decision, result.Reasons, scenario.Decision, scenario.Reason)
		}
	}
}

func TestNationalIDPseudonymMatchesSwift(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v1", "org.membership.pseudonym-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Domain  string `json:"domain"`
		Vectors []struct {
			ID, KeyHex, GroupAnchorID, Country, Number, Pseudonym string
		} `json:"vectors"`
		Malformed []struct{ ID, Number, Error string } `json:"malformed"`
		ShortKey  struct{ KeyHex, Error string }       `json:"shortKey"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Domain != NationalIDPseudonymDomain || len(vectors.Vectors) == 0 {
		t.Fatalf("domain %q, %d vectors", vectors.Domain, len(vectors.Vectors))
	}
	for _, v := range vectors.Vectors {
		key, _ := hex.DecodeString(v.KeyHex)
		got, err := GroupNationalIDPseudonym(key, v.GroupAnchorID, v.Country, v.Number)
		if err != nil || got != v.Pseudonym {
			t.Errorf("%s: %s %v, want %s", v.ID, got, err, v.Pseudonym)
		}
	}
	key, _ := hex.DecodeString(vectors.Vectors[0].KeyHex)
	for _, bad := range vectors.Malformed {
		if _, err := GroupNationalIDPseudonym(key, "entity:a", "NO", bad.Number); VerdictOf(err) != bad.Error {
			t.Errorf("%s: %v, want %s", bad.ID, err, bad.Error)
		}
	}
	short, _ := hex.DecodeString(vectors.ShortKey.KeyHex)
	if _, err := GroupNationalIDPseudonym(short, "entity:a", "NO", "01017012345"); VerdictOf(err) != vectors.ShortKey.Error {
		t.Errorf("short key: %v", err)
	}
}
