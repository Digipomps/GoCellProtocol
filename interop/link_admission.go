// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// Admission of a link made on another host, and the status list that keeps it
// usable.
//
// purpose://candidate.entitetsutvidelse.credential-admits
// purpose://candidate.entitetsutvidelse.issued-with-fresh-passkey
// purpose://candidate.entitetsutvidelse.status-list
//
// The same two decisions as Swift EntityLinkAdmission.verify and
// EntityLinkStatus.verify / IdentityLinkRegistry.standing, in the same order
// and with the same codes. testdata/entity-link/v1/link-fixtures.v1.json
// (written by the Swift tests) is the contract: every row must get the verdict
// it names.
//
// A host admits a key on a SameEntityIdentityLinkCredential only when the
// issuer already is the entity on this host and the key answers this host's
// own challenge. It then uses the admitted link only while it holds a status
// list that the status authority pointed out by the entity's owner key signed,
// that is at most ten minutes old, and that names the credential as valid.

import (
	"bytes"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	AdmittedLinkIDPrefix = "admitted-"
	StatusMaxAge         = 600 * time.Second
	StatusClockSkew      = 60 * time.Second

	StandingMadeHere    = "made_here"
	StandingOnFreshList = "on_fresh_list"
	StandingNoFreshList = "no_fresh_list"
	StandingNotOnList   = "not_on_list"
)

// AdmissionFreshAuthVerifier is the host's own check of the passkey
// confirmation in a link credential. What it can check depends on what the
// host knows about the entity's passkeys.
type AdmissionFreshAuthVerifier func(evidence *IdentityLinkFreshAuthEvidence, subject *SameEntityIdentityLinkCredentialSubject, issuer IdentityPublicKeyDescriptor) bool

// AdmissionPolicy is what the host expects. The host sets all of it itself;
// nothing is read from what the presenter sent.
type AdmissionPolicy struct {
	Owner                 IdentityPublicKeyDescriptor
	IdentityDomain        string
	PresentationChallenge []byte
	PresentationDomain    string
	Now                   time.Time
	// IsEntityKey: is this key already the entity on this host, besides the owner key?
	IsEntityKey              func(IdentityPublicKeyDescriptor) bool
	RequireFreshAuthEvidence bool
	FreshAuthVerifier        AdmissionFreshAuthVerifier
}

type AdmissionResult struct {
	Record         IdentityLinkRecord
	CredentialID   string
	PresentationID string
	ValidUntil     string
}

func AdmittedLinkID(credentialID string) string { return AdmittedLinkIDPrefix + credentialID }

// CredentialIDForAdmittedLink is false for a link made by the ceremony on this host.
func CredentialIDForAdmittedLink(linkID string) (string, bool) {
	if !strings.HasPrefix(linkID, AdmittedLinkIDPrefix) {
		return "", false
	}
	return strings.TrimPrefix(linkID, AdmittedLinkIDPrefix), true
}

func GrantsSameEntity(scopes []string) bool {
	for _, scope := range scopes {
		if scope == "same_entity" || scope == "entity-auth" {
			return true
		}
	}
	return false
}

// VerifyLinkAdmission is EntityLinkAdmission.verify.
func VerifyLinkAdmission(credential *VCClaim, presentation *VCPresentation, issuer IdentityPublicKeyDescriptor, policy AdmissionPolicy) (*AdmissionResult, error) {
	if !contains(credential.Type, CredentialTypeSameEntity) {
		return nil, fail("link_credential_wrong_type")
	}
	issuerDID, err := DIDKey(issuer)
	if text, ok := credential.Issuer.(string); err != nil || !ok || text != issuerDID {
		return nil, fail("link_credential_issuer_mismatch")
	}
	// Who signed it decides everything else, so it is decided first, from this
	// host's own knowledge of the entity.
	belongs := issuer.SameKey(policy.Owner) || (policy.IsEntityKey != nil && policy.IsEntityKey(issuer))
	if issuer.UUID == "" || len(issuer.PublicKey) == 0 || !belongs {
		return nil, fail("link_credential_issuer_is_not_the_entity", issuer.UUID)
	}
	if !credential.Verify(issuer) {
		return nil, fail("link_credential_signature_invalid")
	}
	var subject SameEntityIdentityLinkCredentialSubject
	if err := FromWire(credential.CredentialSubject, &subject); err != nil {
		return nil, fail("link_credential_subject_invalid", "credentialSubject")
	}
	var evidence *IdentityLinkFreshAuthEvidence
	if object, ok := credential.subjectObject(); ok && object["freshAuthEvidence"] != nil {
		evidence = &IdentityLinkFreshAuthEvidence{}
		if err := FromWire(object["freshAuthEvidence"], evidence); err != nil {
			return nil, fail("link_credential_subject_invalid", "credentialSubject")
		}
	}
	if subject.LinkType != "same_entity" {
		return nil, fail("link_credential_subject_invalid", "linkType")
	}
	linked := subject.LinkedIdentity
	linkedDID, err := DIDKey(linked)
	if linked.UUID == "" || len(linked.PublicKey) == 0 || err != nil || subject.ID != linkedDID {
		return nil, fail("link_credential_subject_invalid", "linkedIdentity")
	}
	if linked.UUID == issuer.UUID && bytes.Equal(linked.PublicKey, issuer.PublicKey) {
		return nil, fail("link_credential_same_key_on_both_sides")
	}
	if !GrantsSameEntity(subject.ApprovedScopes) {
		return nil, fail("link_credential_not_whole")
	}
	if subject.EntityBinding.Mode != "localEntityAnchor" {
		return nil, fail("link_credential_not_bound_to_anchor")
	}
	if !contains(subject.ApprovedDomains, policy.IdentityDomain) {
		return nil, fail("link_credential_domain_not_approved", policy.IdentityDomain)
	}
	validUntil, ok := ParseISO8601(subject.ValidUntil)
	if !ok {
		return nil, fail("link_credential_subject_invalid", "validUntil")
	}
	if validUntil.Before(policy.Now) {
		return nil, fail("link_credential_expired", subject.ValidUntil)
	}
	if policy.RequireFreshAuthEvidence {
		if evidence == nil {
			return nil, fail("link_credential_fresh_auth_missing")
		}
		if !bytes.Equal(evidence.Challenge, subject.EnrollmentRequestHash) {
			return nil, fail("link_credential_fresh_auth_invalid", "challenge does not match request hash")
		}
		if policy.FreshAuthVerifier == nil {
			return nil, fail("link_credential_fresh_auth_invalid", "no verifier available")
		}
		if !policy.FreshAuthVerifier(evidence, &subject, issuer) {
			return nil, fail("link_credential_fresh_auth_invalid", "verifier rejected evidence")
		}
	}

	carries := false
	for _, item := range presentation.VerifiableCredential {
		carries = carries || item.ID == credential.ID
	}
	holder, isText := presentation.Holder.(string)
	if !contains(presentation.Type, PresentationTypeSameEntity) || !carries || presentation.HolderBinding == nil ||
		!presentation.HolderBinding.SameKey(linked) || !isText || holder != linkedDID {
		return nil, fail("link_presentation_holder_mismatch")
	}
	if !presentation.VerifyHolderProof(policy.PresentationChallenge, policy.PresentationDomain) {
		return nil, fail("link_presentation_invalid")
	}

	validUntilText := subject.ValidUntil
	return &AdmissionResult{
		Record: IdentityLinkRecord{
			LinkID:                   AdmittedLinkID(credential.ID),
			EntityBinding:            subject.EntityBinding,
			LinkedIdentity:           linked,
			ApprovedDomains:          append([]string(nil), subject.ApprovedDomains...),
			ApprovedIdentityContexts: append([]string(nil), subject.ApprovedIdentityContexts...),
			ApprovedScopes:           append([]string(nil), subject.ApprovedScopes...),
			IssuerIdentityUUID:       issuer.UUID,
			IssuerType:               "existingDevice",
			Status:                   "active",
			LinkedAt:                 ISO8601(policy.Now),
			RevocationReference:      subject.RevocationReference,
			ValidUntil:               &validUntilText,
		},
		CredentialID:   credential.ID,
		PresentationID: presentation.ID,
		ValidUntil:     subject.ValidUntil,
	}, nil
}

// EntityLinkStatusAuthority is the owner key's word on which key signs the
// entity's status lists.
type EntityLinkStatusAuthority struct {
	Version      int64                       `wire:"version"`
	Purpose      string                      `wire:"purpose"`
	OwnerUUID    string                      `wire:"ownerUUID"`
	Authority    IdentityPublicKeyDescriptor `wire:"authority"`
	DesignatedAt string                      `wire:"designatedAt"`
	Signature    []byte                      `wire:"signature,opt"`
}

func (*EntityLinkStatusAuthority) ExcludedFromSignature() []string { return []string{"signature"} }

// EntityLinkStatusList names the credentials the entity stands by right now.
// What is not named is not valid.
type EntityLinkStatusList struct {
	Version            int64    `wire:"version"`
	Purpose            string   `wire:"purpose"`
	OwnerUUID          string   `wire:"ownerUUID"`
	IssuedAt           string   `wire:"issuedAt"`
	ValidCredentialIDs []string `wire:"validCredentialIDs"`
	AuthorityUUID      string   `wire:"authorityUUID"`
	Signature          []byte   `wire:"signature,opt"`
}

func (*EntityLinkStatusList) ExcludedFromSignature() []string { return []string{"signature"} }

type EntityLinkStatusEnvelope struct {
	Designation EntityLinkStatusAuthority `wire:"designation"`
	List        EntityLinkStatusList      `wire:"list"`
}

// VerifyLinkStatus is EntityLinkStatus.verify. ownerKey is the one this host
// already knows. It returns when the list was issued.
func VerifyLinkStatus(envelope *EntityLinkStatusEnvelope, ownerKey IdentityPublicKeyDescriptor, now time.Time) (time.Time, error) {
	designation, list := &envelope.Designation, &envelope.List
	if designation.Version != 1 || designation.Purpose != "designate_link_status_authority" {
		return time.Time{}, fail("link_status_malformed", "designation")
	}
	if list.Version != 1 || list.Purpose != "link_status_list" || !sort.StringsAreSorted(list.ValidCredentialIDs) {
		return time.Time{}, fail("link_status_malformed", "list")
	}
	if designation.OwnerUUID != ownerKey.UUID || list.OwnerUUID != ownerKey.UUID {
		return time.Time{}, fail("link_status_wrong_entity")
	}
	if _, ok := ParseISO8601(designation.DesignatedAt); !ok {
		return time.Time{}, fail("link_status_malformed", "designatedAt")
	}
	designationBytes, err := SignedBytes(designation)
	if err != nil || len(designation.Signature) == 0 || len(designation.Authority.PublicKey) == 0 ||
		!VerifySignature(designation.Signature, designationBytes, ownerKey) {
		return time.Time{}, fail("link_status_authority_not_designated_by_owner")
	}
	listBytes, err := SignedBytes(list)
	if err != nil || list.AuthorityUUID != designation.Authority.UUID || len(list.Signature) == 0 ||
		!VerifySignature(list.Signature, listBytes, designation.Authority) {
		return time.Time{}, fail("link_status_list_not_signed_by_authority")
	}
	issuedAt, ok := ParseISO8601(list.IssuedAt)
	if !ok {
		return time.Time{}, fail("link_status_malformed", "issuedAt")
	}
	if issuedAt.After(now.Add(StatusClockSkew)) {
		return time.Time{}, fail("link_status_list_from_the_future")
	}
	if now.Sub(issuedAt) > StatusMaxAge {
		return time.Time{}, fail("link_status_list_too_old")
	}
	return issuedAt, nil
}

type heldStatus struct {
	envelope EntityLinkStatusEnvelope
	issuedAt time.Time
}

// LinkStatusBook holds the newest verified status list per entity on this
// host (IdentityLinkRegistry.acceptStatus and standing). Not safe for
// concurrent use; the owner of the book serializes access.
type LinkStatusBook struct {
	held map[string]heldStatus
}

func NewLinkStatusBook() *LinkStatusBook { return &LinkStatusBook{held: map[string]heldStatus{}} }

// Accept takes a list after verifying it. ownerKey nil: this host does not
// know the entity's owner key and takes no list for it.
func (b *LinkStatusBook) Accept(envelope *EntityLinkStatusEnvelope, ownerKey *IdentityPublicKeyDescriptor, now time.Time) error {
	if ownerKey == nil {
		return fail("link_status_owner_key_unknown")
	}
	issuedAt, err := VerifyLinkStatus(envelope, *ownerKey, now)
	if err != nil {
		return err
	}
	if held, ok := b.held[ownerKey.UUID]; ok {
		same := held.envelope.Designation.DesignatedAt == envelope.Designation.DesignatedAt &&
			held.envelope.Designation.Authority.SameKey(envelope.Designation.Authority) &&
			bytes.Equal(held.envelope.Designation.Signature, envelope.Designation.Signature)
		if !same && envelope.Designation.DesignatedAt <= held.envelope.Designation.DesignatedAt {
			return fail("link_status_authority_older_than_held")
		}
		if issuedAt.Before(held.issuedAt) {
			return fail("link_status_list_older_than_held")
		}
	}
	b.held[ownerKey.UUID] = heldStatus{envelope: *envelope, issuedAt: issuedAt}
	return nil
}

// Standing says whether this host may use the link right now.
func (b *LinkStatusBook) Standing(linkID, ownerUUID string, now time.Time) string {
	credentialID, admitted := CredentialIDForAdmittedLink(linkID)
	if !admitted {
		return StandingMadeHere
	}
	held, ok := b.held[ownerUUID]
	if !ok || now.Sub(held.issuedAt) > StatusMaxAge || held.issuedAt.After(now.Add(StatusClockSkew)) {
		return StandingNoFreshList
	}
	if contains(held.envelope.List.ValidCredentialIDs, credentialID) {
		return StandingOnFreshList
	}
	return StandingNotOnList
}

func StandingUsable(standing string) bool {
	return standing == StandingMadeHere || standing == StandingOnFreshList
}

// StandingReasonCode is the authorization reason code for a link that cannot be used.
func StandingReasonCode(standing string) string {
	switch standing {
	case StandingNoFreshList:
		return "linked_identity_status_list_stale"
	case StandingNotOnList:
		return "linked_identity_not_on_status_list"
	}
	return ""
}

// Held is the newest list this book holds for the entity, if any.
func (b *LinkStatusBook) Held(ownerUUID string) (*EntityLinkStatusEnvelope, bool) {
	held, ok := b.held[ownerUUID]
	if !ok {
		return nil, false
	}
	envelope := held.envelope
	return &envelope, true
}

// DesignateStatusAuthority is EntityLinkStatus.designate: the owner key points out who signs the lists.
func DesignateStatusAuthority(authority IdentityPublicKeyDescriptor, ownerUUID string, ownerSign func([]byte) ([]byte, error), now time.Time) (*EntityLinkStatusAuthority, error) {
	designation := &EntityLinkStatusAuthority{
		Version: 1, Purpose: "designate_link_status_authority", OwnerUUID: ownerUUID, Authority: authority, DesignatedAt: ISO8601(now),
	}
	payload, err := SignedBytes(designation)
	if err != nil {
		return nil, fail("link_status_signing_failed")
	}
	signature, err := ownerSign(payload)
	if err != nil || len(signature) == 0 {
		return nil, fail("link_status_signing_failed")
	}
	designation.Signature = signature
	return designation, nil
}

// IssueStatusList is EntityLinkStatus.issue: the credentials the entity stands by now, sorted.
func IssueStatusList(validCredentialIDs []string, ownerUUID, authorityUUID string, authoritySign func([]byte) ([]byte, error), now time.Time) (*EntityLinkStatusList, error) {
	valid := append([]string{}, validCredentialIDs...)
	sort.Strings(valid)
	list := &EntityLinkStatusList{
		Version: 1, Purpose: "link_status_list", OwnerUUID: ownerUUID, IssuedAt: ISO8601(now), ValidCredentialIDs: valid, AuthorityUUID: authorityUUID,
	}
	payload, err := SignedBytes(list)
	if err != nil {
		return nil, fail("link_status_signing_failed")
	}
	signature, err := authoritySign(payload)
	if err != nil || len(signature) == 0 {
		return nil, fail("link_status_signing_failed")
	}
	list.Signature = signature
	return list, nil
}

// ---- What a key sends to a host that has not seen it before --------------------

const (
	ChallengeLifetime             = 300 * time.Second
	ChallengeCapacity             = 256
	ChallengeCapacityPerRequester = 4
)

type EntityLinkAdmissionChallenge struct {
	ChallengeID string `wire:"challengeID"`
	Challenge   []byte `wire:"challenge"`
	// Domain is what the presentation must be bound to: this host, as it names itself.
	Domain    string `wire:"domain"`
	ExpiresAt string `wire:"expiresAt"`
}

type EntityLinkAdmissionEnvelope struct {
	ChallengeID    string                      `wire:"challengeID"`
	Credential     VCClaim                     `wire:"credential"`
	Presentation   VCPresentation              `wire:"presentation"`
	IssuerIdentity IdentityPublicKeyDescriptor `wire:"issuerIdentity"`
	// Status is the entity's current status list, carried by the key itself.
	Status *EntityLinkStatusEnvelope `wire:"status,opt"`
}

type pendingChallenge struct {
	challenge []byte
	domain    string
	expiresAt time.Time
	requester string
}

// LinkAdmissionChallenges is EntityLinkAdmissionChallenges: each challenge is
// used once, lives five minutes, and the number waiting is bounded, in all
// and for each key that asks. Any key may ask, so one key must not be able to
// take all of them.
type LinkAdmissionChallenges struct {
	mu          sync.Mutex
	pending     map[string]pendingChallenge
	randomBytes func([]byte) error
	newID       func() string
}

func NewLinkAdmissionChallenges(randomBytes func([]byte) error, newID func() string) *LinkAdmissionChallenges {
	return &LinkAdmissionChallenges{pending: map[string]pendingChallenge{}, randomBytes: randomBytes, newID: newID}
}

func (c *LinkAdmissionChallenges) Issue(domain, requester string, now time.Time) (*EntityLinkAdmissionChallenge, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	waiting := 0
	for id, entry := range c.pending {
		if !entry.expiresAt.After(now) {
			delete(c.pending, id)
			continue
		}
		if entry.requester == requester {
			waiting++
		}
	}
	if len(c.pending) >= ChallengeCapacity || waiting >= ChallengeCapacityPerRequester {
		return nil, fail("link_admission_too_many_pending_challenges")
	}
	challenge := make([]byte, 32)
	if err := c.randomBytes(challenge); err != nil {
		return nil, err
	}
	id := c.newID()
	expiresAt := now.Add(ChallengeLifetime)
	c.pending[id] = pendingChallenge{challenge: challenge, domain: domain, expiresAt: expiresAt, requester: requester}
	return &EntityLinkAdmissionChallenge{ChallengeID: id, Challenge: challenge, Domain: domain, ExpiresAt: ISO8601(expiresAt)}, nil
}

// Consume removes the challenge whether or not the proof that follows holds.
func (c *LinkAdmissionChallenges) Consume(challengeID string, now time.Time) (challenge []byte, domain string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, found := c.pending[challengeID]
	delete(c.pending, challengeID)
	if !found || !entry.expiresAt.After(now) {
		return nil, "", false
	}
	return entry.challenge, entry.domain, true
}
