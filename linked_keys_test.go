package cellprotocol

// Linked keys in every Go cell: the decisions Swift GeneralCell makes.
//
// purpose://candidate.entitetsutvidelse.any-scaffold
// purpose://candidate.entitetsutvidelse.linked-key-under-agreement
// purpose://candidate.entitetsutvidelse.credential-admits
// purpose://candidate.entitetsutvidelse.status-list
//
// Two hosts are two registries. The entity's home is where the link is made
// and revoked; the next host has only seen the owner key.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Digipomps/GoCellProtocol/interop"
)

var linkT0 = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)

type linkClock struct{ at time.Time }

func (c *linkClock) now() time.Time { return c.at }

// linkHost is one host: its registry, the entity's anchor on it, and a cell the owner owns there.
type linkHost struct {
	registry *IdentityLinkRegistry
	clock    *linkClock
	anchor   *EntityAnchorCell
	notes    *GeneralCell
}

func newLinkHost(owner *Identity, clock *linkClock, statusVault IdentityVault) *linkHost {
	host := &linkHost{registry: NewIdentityLinkRegistry(), clock: clock}
	host.anchor = host.anchorFor(owner)
	host.anchor.StatusVault = statusVault
	host.notes = host.cell(owner)
	return host
}

func (h *linkHost) anchorFor(owner *Identity) *EntityAnchorCell {
	anchor := NewEntityAnchorCell(owner)
	anchor.Clock = h.clock.now
	anchor.SetLinkRegistry(h.registry)
	return anchor
}

func (h *linkHost) cell(owner *Identity) *GeneralCell {
	cell := NewGeneralCell(owner, "Notes")
	cell.SetLinkRegistry(h.registry)
	cell.SetLinkClock(h.clock.now)
	cell.storage["note"] = "owned by the entity"
	cell.agreementTemplate.AddGrant("r---", "note")
	return cell
}

// publicOf is what arrives over the authenticated bridge: the key, no vault.
func publicOf(t *testing.T, identity *Identity) *Identity {
	t.Helper()
	data, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	var copied Identity
	if err := json.Unmarshal(data, &copied); err != nil {
		t.Fatal(err)
	}
	return &copied
}

func linkPerson(t *testing.T, vault *InMemoryIdentityVault, name string) *Identity {
	t.Helper()
	identity, err := vault.Identity(context.Background(), name, true)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func linkDescriptor(t *testing.T, identity *Identity) interop.IdentityPublicKeyDescriptor {
	t.Helper()
	descriptor, ok := DescriptorFor(identity)
	if !ok {
		t.Fatalf("%s has no key", identity.DisplayName)
	}
	return descriptor
}

func signerOf(identity *Identity) func([]byte) ([]byte, error) {
	return func(m []byte) ([]byte, error) { return identity.Sign(context.Background(), m) }
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		t.Fatal(err)
	}
	return out
}

func linkRequest(t *testing.T, newKey *Identity, now time.Time, scopes ...string) *interop.IdentityEnrollmentRequest {
	t.Helper()
	if len(scopes) == 0 {
		scopes = []string{"same_entity"}
	}
	descriptor := linkDescriptor(t, newKey)
	reference := "cell:///EntityAnchor"
	request := &interop.IdentityEnrollmentRequest{
		Version: 1, RequestID: "req-" + newKey.UUID + "-" + strings.Join(scopes, "-"), Purpose: "link_identity",
		EntityBinding: &interop.EntityBindingDescriptor{Mode: "localEntityAnchor", EntityAnchorReference: &reference},
		NewIdentity:   descriptor, RequestedDomains: []string{DefaultLinkDomain}, RequestedIdentityContexts: []string{"default"},
		RequestedScopes: scopes, Audience: "home.example", Origin: "https://home.example",
		CreatedAt: interop.ISO8601(now), ExpiresAt: interop.ISO8601(now.Add(300 * time.Second)), Nonce: randomBytes(t, 32),
	}
	payload, err := interop.SignedBytes(request)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := newKey.Sign(context.Background(), payload)
	if err != nil {
		t.Fatal(err)
	}
	request.Proof = &interop.SignatureProof{Type: "signature", ByIdentityUUID: descriptor.UUID, Algorithm: descriptor.Algorithm, CurveType: descriptor.CurveType, Signature: signature}
	return request
}

func linkPresentation(t *testing.T, key *Identity, credential interop.VCClaim, challenge []byte, domain string, now time.Time) interop.VCPresentation {
	t.Helper()
	presentation, err := interop.BindAndSignPresentation([]interop.VCClaim{credential}, linkDescriptor(t, key), signerOf(key),
		challenge, domain, "pres-"+key.UUID, now)
	if err != nil {
		t.Fatal(err)
	}
	return *presentation
}

func completionOf(t *testing.T, request *interop.IdentityEnrollmentRequest, pkg *interop.IdentityLinkApprovalPackage, newKey *Identity, now time.Time) any {
	t.Helper()
	challenge := randomBytes(t, 32)
	value, err := toStored(&interop.IdentityLinkCompletionEnvelope{
		Request: *request, Approval: pkg.Approval, SameEntityCredential: pkg.SameEntityCredential,
		Presentation:   linkPresentation(t, newKey, pkg.SameEntityCredential, challenge, "home.example", now),
		IssuerIdentity: pkg.IssuerIdentity, ExpectedAudience: request.Audience, ExpectedOrigin: request.Origin,
		ExpectedPresentationChallenge: challenge, ExpectedPresentationDomain: "home.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// linkAtHome is the ceremony on the entity's home. The credential may be shown elsewhere for a week.
func linkAtHome(t *testing.T, anchor *EntityAnchorCell, owner, newKey *Identity, now time.Time, scopes ...string) (interop.IdentityLinkRecord, interop.VCClaim) {
	t.Helper()
	request := linkRequest(t, newKey, now, scopes...)
	validUntil := interop.ISO8601(now.Add(7 * 24 * time.Hour))
	envelope, err := toStored(&interop.IdentityLinkApprovalEnvelope{Request: *request, IssuerType: "existingDevice", FreshAuthRequired: true, CredentialValidUntil: &validUntil})
	if err != nil {
		t.Fatal(err)
	}
	approved := setMap(t, anchor, "identityLinks.approveEnrollment", envelope, owner)
	if approved["status"] != "approved" {
		t.Fatalf("approved = %#v", approved)
	}
	var pkg interop.IdentityLinkApprovalPackage
	if err := fromStored(approved["approvalPackage"], &pkg); err != nil {
		t.Fatal(err)
	}
	completed := setMap(t, anchor, "identityLinks.completeEnrollment", completionOf(t, request, &pkg, newKey, now), owner)
	if completed["status"] != "completed" {
		t.Fatalf("completed = %#v", completed)
	}
	var record interop.IdentityLinkRecord
	if err := fromStored(completed["record"], &record); err != nil {
		t.Fatal(err)
	}
	return record, pkg.SameEntityCredential
}

// homeStatus is what the home says now. The owner key pointed out who signs it.
func homeStatus(t *testing.T, home *linkHost, owner *Identity) any {
	t.Helper()
	if home.anchor.statusDesignation == nil {
		if designated := setMap(t, home.anchor, "identityLinks.designateStatusAuthority", nil, owner); designated["status"] != "designated" {
			t.Fatalf("designated = %#v", designated)
		}
	}
	issued := setMap(t, home.anchor, "identityLinks.statusList", nil, owner)
	if issued["status"] != "statusList" {
		t.Fatalf("issued = %#v", issued)
	}
	return issued["linkStatus"]
}

// showLink is what a key does on a host that has not seen it: ask for a challenge, hand in its proof.
func showLink(t *testing.T, host *linkHost, key *Identity, credential interop.VCClaim, issuer interop.IdentityPublicKeyDescriptor, status any) map[string]any {
	t.Helper()
	asked := setMap(t, host.anchor, "identityLinks.admissionChallenge", nil, publicOf(t, key))
	if asked["status"] != "challenge" {
		t.Fatalf("asked = %#v", asked)
	}
	var challenge interop.EntityLinkAdmissionChallenge
	if err := fromStored(asked["admissionChallenge"], &challenge); err != nil {
		t.Fatal(err)
	}
	envelope := &interop.EntityLinkAdmissionEnvelope{
		ChallengeID: challenge.ChallengeID, Credential: credential,
		Presentation:   linkPresentation(t, key, credential, challenge.Challenge, challenge.Domain, host.clock.now()),
		IssuerIdentity: issuer,
	}
	if status != nil {
		var held interop.EntityLinkStatusEnvelope
		if err := fromStored(status, &held); err != nil {
			t.Fatal(err)
		}
		envelope.Status = &held
	}
	value, err := toStored(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return setMap(t, host.anchor, "identityLinks.admit", value, publicOf(t, key))
}

func reads(cell *GeneralCell, requester *Identity) bool {
	value, err := cell.Get(context.Background(), "note", requester)
	return err == nil && value == "owned by the entity"
}

func refusal(cell *GeneralCell, requester *Identity) string {
	_, err := cell.Get(context.Background(), "note", requester)
	if err == nil {
		return ""
	}
	return err.Error()
}

func mustRead(t *testing.T, cell *GeneralCell, requester *Identity, why string) {
	t.Helper()
	if !reads(cell, requester) {
		t.Fatalf("%s: %s", why, refusal(cell, requester))
	}
}

func mustNotRead(t *testing.T, cell *GeneralCell, requester *Identity, why string) {
	t.Helper()
	if reads(cell, requester) {
		t.Fatal(why)
	}
}

func agreementFor(t *testing.T, cell *GeneralCell, subject, authority *Identity) AgreementState {
	t.Helper()
	advertised, err := cell.Advertise(context.Background(), subject)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(advertised.ContractTemplate)
	if err != nil {
		t.Fatal(err)
	}
	var request Agreement
	if err := json.Unmarshal(data, &request); err != nil {
		t.Fatal(err)
	}
	state, err := cell.AddAgreementAuthorizedBy(context.Background(), request, subject, authority)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func linkPeople(t *testing.T) (owner, phone, tablet, mallory *Identity, vault *InMemoryIdentityVault) {
	t.Helper()
	vault = NewInMemoryIdentityVault()
	// Mallory keeps her keys somewhere else: her vault cannot sign for the others.
	return linkPerson(t, vault, "owner"), linkPerson(t, vault, "phone"), linkPerson(t, vault, "tablet"),
		linkPerson(t, NewInMemoryIdentityVault(), "mallory"), vault
}

// ---- On the host where the link is made ----------------------------------------

func TestAWholeLinkedKeyReadsWhatTheOwnerOwnsAndARevokedOneDoesNot(t *testing.T) {
	owner, phone, tablet, mallory, _ := linkPeople(t)
	clock := &linkClock{at: linkT0}
	home := newLinkHost(owner, clock, nil)
	mustNotRead(t, home.notes, phone, "a key nobody linked read the owner's cell")
	record, _ := linkAtHome(t, home.anchor, owner, phone, clock.now())
	mustRead(t, home.notes, phone, "a whole linked key reads what the owner owns")
	if _, err := home.anchor.Get(context.Background(), "person", phone); err != nil {
		t.Fatalf("the linked key reads the entity: %v", err)
	}

	// A link that is not whole inherits nothing.
	linkAtHome(t, home.anchor, owner, tablet, clock.now(), "chat.read")
	mustNotRead(t, home.notes, tablet, "a link without same_entity opened the owner's cell")
	mustNotRead(t, home.notes, mallory, "a stranger read the owner's cell")

	// The record names a key. Naming that key is not holding it.
	mustNotRead(t, home.notes, publicOf(t, phone), "naming the linked key was enough")
	impostor := &Identity{UUID: phone.UUID, DisplayName: "impostor", PublicSecureKey: mallory.PublicSecureKey, Properties: map[string]any{}}
	impostor.SetVault(mallory.Vault())
	mustNotRead(t, home.notes, impostor, "another key under the linked UUID was let in")

	// Another domain than the link names.
	elsewhere := home.cell(owner)
	elsewhere.SetIdentityDomain("work")
	mustNotRead(t, elsewhere, phone, "the link opened a domain it does not name")

	if revoked := setMap(t, home.anchor, "identityLinks.revoke", map[string]any{"linkID": record.LinkID}, owner); revoked["status"] != "revoked" {
		t.Fatalf("revoked = %#v", revoked)
	}
	mustNotRead(t, home.notes, phone, "a revoked key read the owner's cell")
	if _, err := home.anchor.Get(context.Background(), "person", phone); err == nil {
		t.Fatal("a revoked key read the entity")
	}
}

func TestAnAgreementGivenToOneKeyHoldsForEveryWholeKeyOfTheEntity(t *testing.T) {
	owner, phone, tablet, mallory, vault := linkPeople(t)
	other := linkPerson(t, vault, "other party")
	clock := &linkClock{at: linkT0}
	home := newLinkHost(owner, clock, nil)
	theirs := home.cell(other)

	if state := agreementFor(t, theirs, publicOf(t, owner), other); state != AgreementSigned {
		t.Fatalf("agreement = %v", state)
	}
	mustRead(t, theirs, publicOf(t, owner), "the key the agreement was given to")
	mustNotRead(t, theirs, publicOf(t, phone), "an unlinked key used the owner's agreement")

	record, _ := linkAtHome(t, home.anchor, owner, phone, clock.now())
	linkAtHome(t, home.anchor, owner, tablet, clock.now(), "chat.read")
	// Given to the owner key, used by the phone: over the bridge and with its own vault.
	mustRead(t, theirs, publicOf(t, phone), "the linked key over the bridge")
	mustRead(t, theirs, phone, "the linked key with its own vault")
	// Only what the agreement grants.
	if _, err := theirs.Set(context.Background(), "note", "changed", publicOf(t, phone)); err == nil {
		t.Fatal("the linked key wrote where the agreement only lets it read")
	}
	mustNotRead(t, theirs, publicOf(t, tablet), "a link that is not whole inherited the agreement")
	mustNotRead(t, theirs, publicOf(t, mallory), "a stranger used the agreement")
	// A key that can sign must sign with the key the link names.
	impostor := &Identity{UUID: phone.UUID, DisplayName: "impostor", PublicSecureKey: phone.PublicSecureKey, Properties: map[string]any{}}
	impostor.SetVault(mallory.Vault())
	mustNotRead(t, theirs, impostor, "a key that cannot sign as the linked key was let in")
	// Over the bridge the name alone is nothing: the key must be the one the link names.
	named := &Identity{UUID: phone.UUID, DisplayName: "named", PublicSecureKey: mallory.PublicSecureKey, Properties: map[string]any{}}
	mustNotRead(t, theirs, named, "another key under the linked UUID used the agreement")

	// The other way: given to the phone, used by the owner key.
	second := home.cell(other)
	if state := agreementFor(t, second, publicOf(t, phone), other); state != AgreementSigned {
		t.Fatalf("agreement = %v", state)
	}
	mustRead(t, second, publicOf(t, owner), "the owner key uses what the phone was given")

	setMap(t, home.anchor, "identityLinks.revoke", map[string]any{"linkID": record.LinkID}, owner)
	mustNotRead(t, theirs, publicOf(t, phone), "a revoked key kept the entity's agreement")
	mustNotRead(t, second, publicOf(t, owner), "the owner kept an agreement given to a key that is no longer its own")
	mustRead(t, theirs, publicOf(t, owner), "the owner's own agreement stands")

	// The other party takes the agreement back from the entity: no key keeps it.
	newPhone := linkPerson(t, vault, "new phone")
	linkAtHome(t, home.anchor, owner, newPhone, clock.now())
	mustRead(t, theirs, publicOf(t, newPhone), "a new whole key uses the entity's agreement")
	theirs.RemoveContracts(owner.UUID)
	mustNotRead(t, theirs, publicOf(t, newPhone), "a linked key kept an agreement that was taken back")
}

func TestLinksAreWrittenByTheNamedActionsOnly(t *testing.T) {
	owner, phone, _, mallory, _ := linkPeople(t)
	clock := &linkClock{at: linkT0}
	home := newLinkHost(owner, clock, nil)
	record, _ := linkAtHome(t, home.anchor, owner, phone, clock.now())
	forgedRecord := record
	forgedRecord.LinkID = "forged"
	forgedRecord.LinkedIdentity = linkDescriptor(t, mallory)
	forged, err := toStored(&forgedRecord)
	if err != nil {
		t.Fatal(err)
	}
	for keypath, value := range map[string]any{
		"identityLinks.records.forged": forged,
		"identityLinks":                map[string]any{"records": map[string]any{"forged": forged}},
		"identityLinks.admit.extra":    map[string]any{},
	} {
		if got := setMap(t, home.anchor, keypath, value, owner); got["code"] != "raw_link_write_not_allowed" {
			t.Fatalf("%s = %#v", keypath, got)
		}
	}
	batch := map[string]any{"schema": "test", "mutations": []any{map[string]any{"keypath": "identityLinks.records.forged", "value": forged}}}
	if got := setMap(t, home.anchor, "entity.batchPersist", batch, owner); got["error"] != "identity_links_not_entity_data" {
		t.Fatalf("batch = %#v", got)
	}
	mustNotRead(t, home.notes, mallory, "a raw write made a link")

	// Nobody approves their own link: the issuer must already be the entity here.
	request := linkRequest(t, mallory, clock.now())
	pkg, err := interop.ApproveEnrollment(&interop.IdentityLinkApprovalEnvelope{Request: *request, IssuerType: "existingDevice", FreshAuthRequired: true},
		linkDescriptor(t, mallory), signerOf(mallory), clock.now(), "self", "self")
	if err != nil {
		t.Fatal(err)
	}
	refused := setMap(t, home.anchor, "identityLinks.completeEnrollment", completionOf(t, request, pkg, mallory, clock.now()), owner)
	if refused["code"] != "issuer_is_not_the_entity" {
		t.Fatalf("refused = %#v", refused)
	}
	mustNotRead(t, home.notes, mallory, "a self-approved link opened the owner's cell")
}

func TestTheHostSaysWhoItIsAndTheEnvelopeIsNotAsked(t *testing.T) {
	owner, phone, _, _, _ := linkPeople(t)
	clock := &linkClock{at: linkT0}
	home := newLinkHost(owner, clock, nil)
	home.anchor.HostAudience = "another-host.example"
	request := linkRequest(t, phone, clock.now())
	envelope, _ := toStored(&interop.IdentityLinkApprovalEnvelope{Request: *request, IssuerType: "existingDevice", FreshAuthRequired: true})
	approved := setMap(t, home.anchor, "identityLinks.approveEnrollment", envelope, owner)
	var pkg interop.IdentityLinkApprovalPackage
	if err := fromStored(approved["approvalPackage"], &pkg); err != nil {
		t.Fatalf("approved = %#v: %v", approved, err)
	}
	refused := setMap(t, home.anchor, "identityLinks.completeEnrollment", completionOf(t, request, &pkg, phone, clock.now()), owner)
	if refused["status"] != "error" {
		t.Fatalf("a link made for another host was completed here: %#v", refused)
	}
	mustNotRead(t, home.notes, phone, "a link made for another host opened the owner's cell")
}

func TestAnotherKeyUnderTheOwnersUUIDIsAnotherEntity(t *testing.T) {
	owner, phone, _, _, _ := linkPeople(t)
	clock := &linkClock{at: linkT0}
	home := newLinkHost(owner, clock, nil)
	linkAtHome(t, home.anchor, owner, phone, clock.now())

	// A UUID is a name anyone can write down. Mallory writes down the owner's.
	squatVault := NewInMemoryIdentityVault()
	squatter := &Identity{UUID: owner.UUID, DisplayName: "squatter", Properties: map[string]any{}}
	if err := squatVault.AddIdentity(context.Background(), squatter, "squatter"); err != nil {
		t.Fatal(err)
	}
	accomplice := linkPerson(t, squatVault, "accomplice")
	if squatter.UUID != owner.UUID || squatter.PublicSecureKey == owner.PublicSecureKey {
		t.Fatal("the squatter must share the UUID and not the key")
	}

	// The same host makes an anchor for that key, and Mallory links a key of her own on it.
	squatAnchor := home.anchorFor(squatter)
	linkAtHome(t, squatAnchor, squatter, accomplice, clock.now())

	// What the real owner owns stays closed to both, and the owner's own link stands.
	for _, intruder := range []*Identity{squatter, accomplice, publicOf(t, squatter), publicOf(t, accomplice)} {
		mustNotRead(t, home.notes, intruder, intruder.DisplayName+" read the owner's cell")
		if _, err := home.anchor.Get(context.Background(), "person", intruder); err == nil {
			t.Fatalf("%s read the owner's entity", intruder.DisplayName)
		}
	}
	mustRead(t, home.notes, phone, "the owner's own link stands")
	mustRead(t, home.notes, owner, "the owner reads")
	// And the other way: the owner's keys are not Mallory's entity.
	theirs := home.cell(squatter)
	mustRead(t, theirs, accomplice, "Mallory's own link works for Mallory's cell")
	mustNotRead(t, theirs, phone, "the owner's phone was taken for Mallory's entity")

	// Nor does an agreement given to one of them reach the other's keys.
	other := linkPerson(t, NewInMemoryIdentityVault(), "other party")
	shared := home.cell(other)
	if state := agreementFor(t, shared, publicOf(t, owner), other); state != AgreementSigned {
		t.Fatalf("agreement = %v", state)
	}
	mustRead(t, shared, publicOf(t, phone), "the owner's phone uses the owner's agreement")
	for _, intruder := range []*Identity{publicOf(t, squatter), publicOf(t, accomplice)} {
		mustNotRead(t, shared, intruder, intruder.DisplayName+" used the owner's agreement")
	}
}

// ---- On a host that has only seen the owner key --------------------------------

func TestTheNextHostAdmitsOnTheCredentialAndUsesTheLinkWhileItsListIsFresh(t *testing.T) {
	owner, phone, _, _, vault := linkPeople(t)
	clock := &linkClock{at: linkT0}
	home, next := newLinkHost(owner, clock, vault), newLinkHost(owner, clock, nil)
	record, credential := linkAtHome(t, home.anchor, owner, phone, clock.now())
	issuer := linkDescriptor(t, owner)

	// Admitted without a list: known, and not usable.
	if admitted := showLink(t, next, phone, credential, issuer, nil); admitted["status"] != "admitted" {
		t.Fatalf("admitted = %#v", admitted)
	}
	if why := refusal(next.notes, phone); !strings.Contains(why, "linked_identity_status_list_stale") {
		t.Fatalf("without a list: %q", why)
	}

	// With the home's list in the envelope the link works at once.
	if admitted := showLink(t, next, phone, credential, issuer, homeStatus(t, home, owner)); admitted["status"] != "admitted" {
		t.Fatalf("admitted = %#v", admitted)
	}
	mustRead(t, next.notes, phone, "the admitted key on a fresh list")
	if _, err := next.anchor.Get(context.Background(), "person", phone); err != nil {
		t.Fatalf("the admitted key reads the entity: %v", err)
	}

	// Ten minutes to the second, and not one more.
	clock.at = linkT0.Add(600 * time.Second)
	mustRead(t, next.notes, phone, "ten minutes is still fresh")
	clock.at = linkT0.Add(601 * time.Second)
	if why := refusal(next.notes, phone); !strings.Contains(why, "linked_identity_status_list_stale") {
		t.Fatalf("after ten minutes: %q", why)
	}
	// The home needs no list for the link it made itself.
	mustRead(t, home.notes, phone, "the home uses its own link")

	// A new list from home, carried by the key itself.
	fresh := homeStatus(t, home, owner)
	if admitted := showLink(t, next, phone, credential, issuer, fresh); admitted["status"] != "admitted" {
		t.Fatalf("admitted = %#v", admitted)
	}
	mustRead(t, next.notes, phone, "a new list makes the link usable again")

	// Revoked at home. The next list does not name the credential.
	clock.at = clock.at.Add(60 * time.Second)
	setMap(t, home.anchor, "identityLinks.revoke", map[string]any{"linkID": record.LinkID}, owner)
	after := homeStatus(t, home, owner)
	var afterEnvelope interop.EntityLinkStatusEnvelope
	if err := fromStored(after, &afterEnvelope); err != nil {
		t.Fatal(err)
	}
	for _, id := range afterEnvelope.List.ValidCredentialIDs {
		if id == credential.ID {
			t.Fatal("the list still names a revoked credential")
		}
	}
	if accepted := setMap(t, next.anchor, "identityLinks.acceptStatus", after, owner); accepted["status"] != "accepted" {
		t.Fatalf("accepted = %#v", accepted)
	}
	if why := refusal(next.notes, phone); !strings.Contains(why, "linked_identity_not_on_status_list") {
		t.Fatalf("after revocation: %q", why)
	}
	// The revoked key cannot bring the older list back.
	if refused := showLink(t, next, phone, credential, issuer, fresh); refused["code"] != "link_status_list_older_than_held" {
		t.Fatalf("refused = %#v", refused)
	}
	mustNotRead(t, next.notes, phone, "an older list brought a revoked key back")
}

func TestShowingTheCredentialAgainNeverBringsBackALinkRevokedOnThisHost(t *testing.T) {
	owner, phone, _, _, vault := linkPeople(t)
	clock := &linkClock{at: linkT0}
	home, next := newLinkHost(owner, clock, vault), newLinkHost(owner, clock, nil)
	_, credential := linkAtHome(t, home.anchor, owner, phone, clock.now())
	admitted := showLink(t, next, phone, credential, linkDescriptor(t, owner), homeStatus(t, home, owner))
	mustRead(t, next.notes, phone, "the admitted key")

	linkID := admitted["record"].(map[string]any)["linkID"].(string)
	if linkID != interop.AdmittedLinkID(credential.ID) {
		t.Fatalf("linkID = %s", linkID)
	}
	if revoked := setMap(t, next.anchor, "identityLinks.revoke", map[string]any{"linkID": linkID}, owner); revoked["status"] != "revoked" {
		t.Fatalf("revoked = %#v", revoked)
	}
	mustNotRead(t, next.notes, phone, "a link revoked here was used here")
	// The home still lists the credential. This host said no, and that stands here.
	if again := showLink(t, next, phone, credential, linkDescriptor(t, owner), homeStatus(t, home, owner)); again["code"] != "replayDetected" {
		t.Fatalf("again = %#v", again)
	}
	mustNotRead(t, next.notes, phone, "showing the credential again undid a revocation")
}

func TestARevokedKeyCannotMintALinkTheHomeNeverSaw(t *testing.T) {
	owner, phone, tablet, mallory, vault := linkPeople(t)
	clock := &linkClock{at: linkT0}
	home, next := newLinkHost(owner, clock, vault), newLinkHost(owner, clock, nil)
	record, credential := linkAtHome(t, home.anchor, owner, phone, clock.now())
	if admitted := showLink(t, next, phone, credential, linkDescriptor(t, owner), homeStatus(t, home, owner)); admitted["status"] != "admitted" {
		t.Fatalf("admitted = %#v", admitted)
	}
	mint := func(newKey *Identity, id string) *interop.IdentityLinkApprovalPackage {
		validUntil := interop.ISO8601(clock.now().Add(24 * time.Hour))
		pkg, err := interop.ApproveEnrollment(
			&interop.IdentityLinkApprovalEnvelope{Request: *linkRequest(t, newKey, clock.now()), IssuerType: "existingDevice", FreshAuthRequired: true, CredentialValidUntil: &validUntil},
			linkDescriptor(t, phone), signerOf(phone), clock.now(), id, id)
		if err != nil {
			t.Fatal(err)
		}
		return pkg
	}

	// While the phone is whole the host takes the credential in, and never uses it:
	// the home's list does not name it.
	minted := mint(mallory, "minted")
	if shown := showLink(t, next, mallory, minted.SameEntityCredential, linkDescriptor(t, phone), nil); shown["status"] != "admitted" {
		t.Fatalf("shown = %#v", shown)
	}
	if why := refusal(next.notes, mallory); !strings.Contains(why, "linked_identity_not_on_status_list") {
		t.Fatalf("minted link: %q", why)
	}
	// The key cannot vouch for itself either: only the owner key points out the authority.
	forgedAuthority, err := interop.DesignateStatusAuthority(linkDescriptor(t, phone), owner.UUID, signerOf(phone), clock.now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	forgedList, err := interop.IssueStatusList([]string{minted.SameEntityCredential.ID, credential.ID}, owner.UUID, phone.UUID, signerOf(phone), clock.now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	forged, err := toStored(&interop.EntityLinkStatusEnvelope{Designation: *forgedAuthority, List: *forgedList})
	if err != nil {
		t.Fatal(err)
	}
	if refused := showLink(t, next, mallory, minted.SameEntityCredential, linkDescriptor(t, phone), forged); refused["code"] != "link_status_authority_not_designated_by_owner" {
		t.Fatalf("refused = %#v", refused)
	}
	if refused := setMap(t, home.anchor, "identityLinks.designateStatusAuthority", nil, phone); refused["code"] != "link_status_authority_not_designated_by_owner" {
		t.Fatalf("a linked key designated the authority: %#v", refused)
	}

	// After the phone is revoked its signature admits nobody.
	clock.at = clock.at.Add(60 * time.Second)
	setMap(t, home.anchor, "identityLinks.revoke", map[string]any{"linkID": record.LinkID}, owner)
	setMap(t, next.anchor, "identityLinks.acceptStatus", homeStatus(t, home, owner), owner)
	late := mint(tablet, "late")
	if shown := showLink(t, next, tablet, late.SameEntityCredential, linkDescriptor(t, phone), nil); shown["status"] == "admitted" {
		t.Fatalf("a revoked key admitted another: %#v", shown)
	}
	mustNotRead(t, next.notes, tablet, "a revoked key's signature opened the owner's cell")
	mustNotRead(t, next.notes, mallory, "the minted link opened the owner's cell")
}

func TestOnlyTheTwoAdmissionEntriesAreOpenAndChallengesAreCapped(t *testing.T) {
	owner, phone, _, mallory, vault := linkPeople(t)
	clock := &linkClock{at: linkT0}
	home, next := newLinkHost(owner, clock, vault), newLinkHost(owner, clock, nil)
	linkAtHome(t, home.anchor, owner, phone, clock.now())
	if len(OpenLinkAdmissionEntries) != 2 || !OpenLinkAdmissionEntries["identityLinks.admissionChallenge"] || !OpenLinkAdmissionEntries["identityLinks.admit"] {
		t.Fatalf("open entries = %#v", OpenLinkAdmissionEntries)
	}
	stranger := publicOf(t, mallory)
	for _, action := range identityLinkActions {
		_, err := next.anchor.Set(context.Background(), action, nil, stranger)
		if OpenLinkAdmissionEntries[action] {
			continue
		}
		if err == nil {
			t.Fatalf("%s is open to a key nobody knows", action)
		}
	}
	for _, keypath := range []string{"person", "identityLinks", "identityLinks.state", "proofs"} {
		if _, err := next.anchor.Get(context.Background(), keypath, stranger); err == nil {
			t.Fatalf("a stranger read %s", keypath)
		}
	}
	// One key cannot fill the host with challenges.
	asked := 0
	for i := 0; i < 12; i++ {
		got, err := next.anchor.Set(context.Background(), "identityLinks.admissionChallenge", nil, stranger)
		if err == nil {
			if result, ok := got.(map[string]any); ok && result["status"] == "challenge" {
				asked++
			}
		}
	}
	if asked == 0 || asked > 4 {
		t.Fatalf("one key holds %d challenges", asked)
	}
	// A challenge that was never issued admits nobody.
	envelope, _ := toStored(&interop.EntityLinkAdmissionEnvelope{ChallengeID: "made-up"})
	if got, err := next.anchor.Set(context.Background(), "identityLinks.admit", envelope, stranger); err == nil {
		if result, ok := got.(map[string]any); ok && result["status"] == "admitted" {
			t.Fatal("a made-up challenge admitted a key")
		}
	}
}
