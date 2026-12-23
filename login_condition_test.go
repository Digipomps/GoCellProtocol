// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package cellprotocol

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// CellBase 99d8f6a4, TypedCondition.login.
func TestLoginSwiftWire(t *testing.T) {
	data, err := os.ReadFile("interop/testdata/login.json")
	if err != nil {
		t.Fatal(err)
	}
	login := NewLookupCondition("target.old", true)
	if err := json.Unmarshal(data, &login); err != nil {
		t.Fatal(err)
	}
	want := LoginCondition{UUID: "5A6109E2-50B6-42EF-80A3-0F3CB5E22A61", Name: "Signed-in identity"}
	if login.Lookup != nil || login.Login == nil || *login.Login != want || login.policy() != NewLoginCondition().policy() {
		t.Fatalf("wrong login: %+v", login)
	}
	encoded, err := json.Marshal(login)
	if err != nil {
		t.Fatal(err)
	}
	var wire, roundTrip map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(wire, roundTrip) {
		t.Fatalf("changed wire: %s", encoded)
	}
	inner := wire["condition"].(map[string]any)
	for _, key := range []string{"uuid", "name", "loginEndpoint", "type"} {
		saved := inner[key]
		delete(inner, key)
		incomplete, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(incomplete, &Condition{}) == nil {
			t.Fatalf("accepted missing %s", key)
		}
		inner[key] = saved
	}
	want.LoginEndpoint, want.Type, want.Name = "https://example.invalid", 7, "Custom"
	custom, err := json.Marshal(Condition{Login: &want})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(custom, &login); err != nil || login.Login == nil || *login.Login != want {
		t.Fatalf("changed custom login: %+v, %v", login, err)
	}
}

func TestLoginRequiresLiveLocalSigner(t *testing.T) {
	ctx := context.Background()
	cell := NewGeneralCell(nil, "Target")
	sender := newChatIdentity(t, "Sender")
	login := NewLoginCondition()
	if !login.Met(ctx, cell, sender) {
		t.Fatal("live sender rejected")
	}
	if login.Met(ctx, cell, nil) {
		t.Fatal("missing identity accepted")
	}
	if login.Met(ctx, struct{ Meddle }{}, sender) {
		t.Fatal("non-cell target accepted")
	}
	external := NewLoginCondition()
	external.Login.LoginEndpoint = "https://example.invalid"
	if external.Met(ctx, cell, sender) {
		t.Fatal("external login accepted")
	}
	other := NewLoginCondition()
	other.Login.Type = 1
	if other.Met(ctx, cell, sender) {
		t.Fatal("unknown login mode accepted")
	}
	descriptor := publicChatIdentity(t, sender)
	if login.Met(ctx, cell, descriptor) {
		t.Fatal("public descriptor accepted")
	}
	descriptor.SetVault(NewInMemoryIdentityVault())
	if login.Met(ctx, cell, descriptor) {
		t.Fatal("empty vault accepted")
	}
	sender.UUID = ""
	if login.Met(ctx, cell, sender) {
		t.Fatal("empty UUID accepted")
	}
}

func TestLoginRecheckedOnContractAccessAndRevocation(t *testing.T) {
	ctx := context.Background()
	owner, sender := newChatIdentity(t, "Owner"), newChatIdentity(t, "Sender")
	descriptor := publicChatIdentity(t, sender)
	cell := NewGeneralCell(owner, "Target")
	cell.SetTemplateConditions([]Condition{NewLoginCondition()})
	ad, err := cell.Advertise(ctx, sender)
	if err != nil {
		t.Fatal(err)
	}
	request := ad.ContractTemplate
	if state, err := cell.AddAgreementAuthorizedBy(ctx, request, descriptor, owner); err != nil || state != AgreementRejected {
		t.Fatalf("public descriptor: %s, %v", state, err)
	}
	if state, err := cell.AddAgreementAuthorizedBy(ctx, request, sender, owner); err != nil || state != AgreementSigned {
		t.Fatalf("live sender: %s, %v", state, err)
	}
	if !cell.ContractAllows(ctx, "r--", "description", sender) {
		t.Fatal("live sender denied")
	}
	if cell.ContractAllows(ctx, "r--", "description", descriptor) {
		t.Fatal("descriptor used sender's contract")
	}
	cell.RemoveContracts(sender.UUID)
	if cell.ContractAllows(ctx, "r--", "description", sender) {
		t.Fatal("revoked contract accepted")
	}
}
