// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// test.utvidelse.parity-fixtures (Go).
//
// testdata/entity-link/v1/link-fixtures.v1.json is written by the Swift test
// EntityLinkParityFixturesTests and copied here unchanged. Every row names the
// verdict Swift reaches; Go must reach the same one.

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func loadLinkFixtureFile(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "entity-link", "v1", "link-fixtures.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	return value.(map[string]any)
}

func mustTime(t *testing.T, text any) time.Time {
	t.Helper()
	moment, ok := ParseISO8601(text.(string))
	if !ok {
		t.Fatalf("bad time %v", text)
	}
	return moment
}

func mustDecode(t *testing.T, wire any, model any) {
	t.Helper()
	if err := FromWire(wire, model); err != nil {
		t.Fatal(err)
	}
}

func TestLinkAdmissionRowsGetTheVerdictSwiftNames(t *testing.T) {
	file := loadLinkFixtureFile(t)
	rows := file["admission"].([]any)
	if len(rows) != 13 {
		t.Fatalf("expected 13 admission rows, got %d", len(rows))
	}
	for _, raw := range rows {
		row := raw.(map[string]any)
		t.Run(row["id"].(string), func(t *testing.T) {
			var credential VCClaim
			var presentation VCPresentation
			var issuer, owner IdentityPublicKeyDescriptor
			mustDecode(t, row["credential"], &credential)
			mustDecode(t, row["presentation"], &presentation)
			mustDecode(t, row["issuer"], &issuer)
			mustDecode(t, row["owner"], &owner)
			challenge, err := base64.StdEncoding.DecodeString(row["challenge"].(string))
			if err != nil {
				t.Fatal(err)
			}
			accepts := row["verifierAccepts"].(bool)
			_, err = VerifyLinkAdmission(&credential, &presentation, issuer, AdmissionPolicy{
				Owner:                    owner,
				IdentityDomain:           file["identityDomain"].(string),
				PresentationChallenge:    challenge,
				PresentationDomain:       file["presentationDomain"].(string),
				Now:                      mustTime(t, file["verifyAt"]),
				RequireFreshAuthEvidence: row["requireFreshAuthEvidence"].(bool),
				FreshAuthVerifier: func(*IdentityLinkFreshAuthEvidence, *SameEntityIdentityLinkCredentialSubject, IdentityPublicKeyDescriptor) bool {
					return accepts
				},
			})
			verdict := "admitted"
			if err != nil {
				verdict = VerdictOf(err)
			}
			if verdict != row["expect"].(string) {
				t.Fatalf("%s: got %s, Swift says %s", row["description"], verdict, row["expect"])
			}
		})
	}
}

func TestLinkStatusRowsGetTheVerdictSwiftNames(t *testing.T) {
	file := loadLinkFixtureFile(t)
	rows := file["status"].([]any)
	if len(rows) != 9 {
		t.Fatalf("expected 9 status rows, got %d", len(rows))
	}
	for _, raw := range rows {
		row := raw.(map[string]any)
		t.Run(row["id"].(string), func(t *testing.T) {
			var envelope EntityLinkStatusEnvelope
			var ownerKey IdentityPublicKeyDescriptor
			mustDecode(t, row["envelope"], &envelope)
			mustDecode(t, row["ownerKey"], &ownerKey)
			now := mustTime(t, row["now"])
			book := NewLinkStatusBook()
			verdict := ""
			if err := book.Accept(&envelope, &ownerKey, now); err != nil {
				verdict = VerdictOf(err)
			} else {
				verdict = book.Standing(AdmittedLinkID(row["credentialID"].(string)), ownerKey.UUID, now)
			}
			if verdict != row["expect"].(string) {
				t.Fatalf("%s: got %s, Swift says %s", row["description"], verdict, row["expect"])
			}
		})
	}
}

func TestALinkMadeHereNeedsNoListAndAHostNeverGoesBack(t *testing.T) {
	book := NewLinkStatusBook()
	now := time.Unix(1_793_102_400, 0)
	if got := book.Standing("apr-made-on-this-host", "owner", now); got != StandingMadeHere {
		t.Fatal(got)
	}
	if got := book.Standing(AdmittedLinkID("credential-1"), "owner", now); got != StandingNoFreshList {
		t.Fatal(got)
	}
	if StandingReasonCode(StandingNoFreshList) != "linked_identity_status_list_stale" ||
		StandingReasonCode(StandingNotOnList) != "linked_identity_not_on_status_list" ||
		!StandingUsable(StandingOnFreshList) || StandingUsable(StandingNotOnList) {
		t.Fatal("standing codes")
	}

	file := loadLinkFixtureFile(t)
	byID := map[string]map[string]any{}
	for _, raw := range file["status"].([]any) {
		row := raw.(map[string]any)
		byID[row["id"].(string)] = row
	}
	var fresh, newer EntityLinkStatusEnvelope
	var ownerKey IdentityPublicKeyDescriptor
	mustDecode(t, byID["status.on-fresh-list"]["envelope"], &fresh)
	mustDecode(t, byID["status.not-on-list"]["envelope"], &newer)
	mustDecode(t, byID["status.on-fresh-list"]["ownerKey"], &ownerKey)
	if err := book.Accept(&newer, &ownerKey, now); err != nil {
		t.Fatal(err)
	}
	if err := book.Accept(&fresh, &ownerKey, now); VerdictOf(err) != "link_status_list_older_than_held" {
		t.Fatalf("rollback: %v", err)
	}
	if err := book.Accept(&fresh, nil, now); VerdictOf(err) != "link_status_owner_key_unknown" {
		t.Fatalf("unknown owner: %v", err)
	}
}
