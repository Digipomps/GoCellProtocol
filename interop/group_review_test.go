// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

import (
	"reflect"
	"testing"
)

// Labels are unique as shown through the fallback order, not per raw key;
// every label is checked before any two are compared.
func TestGroupLabelsAreUniqueAsShown(t *testing.T) {
	shownTheSame := [][2]map[string]string{
		{{"nb-NO": "Student"}, {"nb": "Student", "en-US": "Pupil"}},
		{{"nb-NO": "Student"}, {"NB-NO": "Student"}},
		{{"nb-NO": "Student"}, {"en-US": "Student"}},
	}
	for _, pair := range shownTheSame {
		catalogue := GroupRoleCatalogue{Roles: []GroupRole{{testRoleStudent, pair[0]}, {testRoleResearcher, pair[1]}}}
		if got := VerdictOf(catalogue.Validate()); got != GroupDuplicateRoleLabel {
			t.Errorf("%v: %s", pair, got)
		}
	}
	both := GroupRoleCatalogue{Roles: []GroupRole{
		{testRoleStudent, map[string]string{"nb-NO": "Student"}},
		{testRoleResearcher, map[string]string{"nb-NO": "Student", "en-US": " x"}},
	}}
	if got := VerdictOf(both.Validate()); got != GroupInvalidRoleCatalogue {
		t.Errorf("a bad label and a duplicate: %s", got)
	}
}

// A member who keeps their uuid, changes role and gets a new key is named
// under membersChanged too.
func TestAmendmentNamesANewKeyBesideARoleChange(t *testing.T) {
	f := loadGroupFixtures(t)
	owner, mona := f.parties["alice"], f.parties["carol"]
	rekeyed := mona
	rekeyed.PublicKey = make([]byte, 32)
	for i := range rekeyed.PublicKey {
		rekeyed.PublicKey[i] = 10
	}
	moderator, member := testRoleModerator, testRoleMember
	current, err := OwnerGroup{PolicyID: "entity:interop-rekey", Owners: []IdentityPublicKeyDescriptor{owner, mona},
		Agreement: RolesOneGovernanceAll, OwnerRoleID: testRoleOwner, ModeratorRoleID: &moderator, MemberRoleID: &member,
		ValidFrom: "2026-12-01T00:00:00Z", AdmitsMembers: true}.Policy()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := current.PolicyHash()
	if err != nil {
		t.Fatal(err)
	}
	next, err := OwnerGroup{PolicyID: "entity:interop-rekey", Version: 2, PreviousPolicyHash: hash,
		Owners: []IdentityPublicKeyDescriptor{owner}, Agreement: RolesOneGovernanceAll, OwnerRoleID: testRoleOwner,
		ModeratorRoleID: &moderator, MemberRoleID: &member, ValidFrom: "2026-12-01T00:00:00Z",
		Moderators: []IdentityPublicKeyDescriptor{rekeyed}, AdmitsMembers: true}.Policy()
	if err != nil {
		t.Fatal(err)
	}
	summary, ok := DecodeOrganizationSummary(AmendmentSummary(current, next))
	if !ok {
		t.Fatal("summary does not decode")
	}
	for name, want := range map[string][]string{
		"granted":        {testRoleModerator + " " + mona.UUID},
		"withdrawn":      {testRoleOwner + " " + mona.UUID},
		"membersChanged": {mona.UUID},
	} {
		if got := summary.ListArg(name); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}
