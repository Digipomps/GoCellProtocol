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
