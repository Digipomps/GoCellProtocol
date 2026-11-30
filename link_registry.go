package cellprotocol

import (
	"bytes"
	"encoding/base64"
	"sort"
	"sync"
	"time"

	"github.com/Digipomps/GoCellProtocol/interop"
)

// purpose://candidate.entitetsutvidelse.any-scaffold
// purpose://candidate.entitetsutvidelse.linked-key-under-agreement
// purpose://candidate.entitetsutvidelse.status-list
//
// IdentityLinkRegistry answers, for every cell on this host, which keys are
// the same entity as an owner. It is the Go counterpart of Swift
// IdentityLinkRegistry, with the same questions and the same answers, so a
// scaffold built on this library gets linked keys without any access rule of
// its own.
//
// Only an EntityAnchorCell writes here, and only with a record that came out
// of a verification: the genesis seal, VerifyCompletion or
// VerifyLinkAdmission. Nothing is read from a cell's storage. A record in the
// registry never proves that the one asking holds the key: the cell must make
// the requester sign with exactly the key the record names.
//
// An entity is known here by its owner key: UUID and signing key together. A
// UUID is a name anyone can write down, so nothing in the registry is found
// by UUID alone. An anchor made for another key under the same UUID is
// another entity, and can neither read nor replace what this one holds.
type IdentityLinkRegistry struct {
	mu       sync.Mutex
	entities map[string]*linkEntity
}

type linkEntity struct {
	owner         interop.IdentityPublicKeyDescriptor
	links         map[string]interop.IdentityLinkRecord
	credentialIDs map[string]string
	// machines is set when the owner is an organization: the machine identities that may act as it.
	machines map[string]bool
	status   *interop.LinkStatusBook
}

// DefaultLinkDomain is the identity domain of a cell that names none, as in Swift.
const DefaultLinkDomain = "private"

// SharedLinkRegistry is the registry of this process. A cell uses it unless it is given another.
var SharedLinkRegistry = NewIdentityLinkRegistry()

func NewIdentityLinkRegistry() *IdentityLinkRegistry {
	return &IdentityLinkRegistry{entities: map[string]*linkEntity{}}
}

func ownerRef(owner interop.IdentityPublicKeyDescriptor) string {
	return owner.UUID + "#" + base64.StdEncoding.EncodeToString(owner.PublicKey) + "#" + owner.Algorithm + "#" + owner.CurveType
}

// SameEntityMatch is two whole keys of one entity.
type SameEntityMatch struct {
	OwnerUUID string
	// RequesterKey is the trusted key the requester must prove control of.
	RequesterKey interop.IdentityPublicKeyDescriptor
	// Empty when the key is the owner key itself.
	RequesterLinkID string
	SubjectLinkID   string
}

func (r *IdentityLinkRegistry) entity(owner *interop.IdentityPublicKeyDescriptor) *linkEntity {
	if owner == nil {
		return nil
	}
	return r.entities[ownerRef(*owner)]
}

// ---- Written by the anchor that holds the entity ---------------------------------

// BindOwner is called by the anchor with its own owner identity, never a
// value from a request. The owner key is one of the entity's whole keys.
func (r *IdentityLinkRegistry) BindOwner(owner interop.IdentityPublicKeyDescriptor) bool {
	if owner.UUID == "" || len(owner.PublicKey) == 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.entities[ownerRef(owner)]; !ok {
		r.entities[ownerRef(owner)] = &linkEntity{
			owner: owner, links: map[string]interop.IdentityLinkRecord{}, credentialIDs: map[string]string{},
			status: interop.NewLinkStatusBook(),
		}
	}
	return true
}

// Register files a link the ceremony on this host completed, or the genesis link.
func (r *IdentityLinkRegistry) Register(owner interop.IdentityPublicKeyDescriptor, record interop.IdentityLinkRecord, credentialID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entity := r.entity(&owner)
	if entity == nil {
		return
	}
	entity.links[record.LinkID] = record
	if credentialID != "" {
		entity.credentialIDs[record.LinkID] = credentialID
	}
}

// Admit files a link VerifyLinkAdmission accepted. A record held for the same
// link that is no longer active stays: admission never undoes a revocation.
func (r *IdentityLinkRegistry) Admit(owner interop.IdentityPublicKeyDescriptor, record interop.IdentityLinkRecord) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	entity := r.entity(&owner)
	if entity == nil {
		return false
	}
	if existing, ok := entity.links[record.LinkID]; ok && existing.Status != "active" {
		return false
	}
	entity.links[record.LinkID] = record
	return true
}

func (r *IdentityLinkRegistry) Revoke(owner interop.IdentityPublicKeyDescriptor, linkID, revokedAt string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	entity := r.entity(&owner)
	if entity == nil {
		return false
	}
	record, ok := entity.links[linkID]
	if !ok {
		return false
	}
	record.Status = "revoked"
	record.RevokedAt = &revokedAt
	entity.links[linkID] = record
	return true
}

func (r *IdentityLinkRegistry) Record(owner interop.IdentityPublicKeyDescriptor, linkID string) (interop.IdentityLinkRecord, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entity := r.entity(&owner)
	if entity == nil {
		return interop.IdentityLinkRecord{}, false
	}
	record, ok := entity.links[linkID]
	return record, ok
}

func (r *IdentityLinkRegistry) MarkOrganization(owner interop.IdentityPublicKeyDescriptor, machineIdentityUUIDs []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entity := r.entity(&owner); entity != nil {
		entity.machines = map[string]bool{}
		for _, uuid := range machineIdentityUUIDs {
			entity.machines[uuid] = true
		}
	}
}

func (r *IdentityLinkRegistry) Clear(owner interop.IdentityPublicKeyDescriptor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.entities, ownerRef(owner))
}

// ---- Status list ------------------------------------------------------------------

// AcceptStatus takes a list after verifying it against the owner key this host already holds.
func (r *IdentityLinkRegistry) AcceptStatus(owner interop.IdentityPublicKeyDescriptor, envelope *interop.EntityLinkStatusEnvelope, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	entity := r.entity(&owner)
	if entity == nil {
		return interop.NewLinkStatusBook().Accept(envelope, nil, now)
	}
	return entity.status.Accept(envelope, &entity.owner, now)
}

func (r *IdentityLinkRegistry) Standing(owner interop.IdentityPublicKeyDescriptor, record interop.IdentityLinkRecord, now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	entity := r.entity(&owner)
	if entity == nil {
		return interop.NewLinkStatusBook().Standing(record.LinkID, owner.UUID, now)
	}
	return entity.standing(record, now)
}

func (e *linkEntity) standing(record interop.IdentityLinkRecord, now time.Time) string {
	return e.status.Standing(record.LinkID, e.owner.UUID, now)
}

// ValidCredentialIDs is what this host's status list names: the credential of
// every link it made that still stands, and of every admitted link it may use now.
func (r *IdentityLinkRegistry) ValidCredentialIDs(owner interop.IdentityPublicKeyDescriptor, now time.Time) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	valid := []string{}
	entity := r.entity(&owner)
	if entity == nil {
		return valid
	}
	for linkID, record := range entity.links {
		if record.Status != "active" || !record.IsCurrent(now) || interop.IsGenesisLink(linkID) {
			continue
		}
		if admitted, ok := interop.CredentialIDForAdmittedLink(linkID); ok {
			if interop.StandingUsable(entity.standing(record, now)) {
				valid = append(valid, admitted)
			}
		} else if credentialID, ok := entity.credentialIDs[linkID]; ok {
			valid = append(valid, credentialID)
		}
	}
	sort.Strings(valid)
	return valid
}

// ---- Asked by every cell ----------------------------------------------------------

func wholeLinkMatches(record interop.IdentityLinkRecord, uuid string, signingKey []byte, domain string, now time.Time) bool {
	inDomain := false
	for _, approved := range record.ApprovedDomains {
		inDomain = inDomain || approved == domain
	}
	return record.Status == "active" &&
		record.IsCurrent(now) &&
		record.LinkedIdentity.UUID == uuid &&
		bytes.Equal(record.LinkedIdentity.PublicKey, signingKey) &&
		interop.GrantsSameEntity(record.ApprovedScopes) &&
		inDomain &&
		// Pairwise and blinded bindings prove membership to others; only a
		// link bound to the local anchor opens the entity itself.
		record.EntityBinding.Mode == "localEntityAnchor"
}

func (e *linkEntity) sortedLinkIDs() []string {
	ids := make([]string, 0, len(e.links))
	for id := range e.links {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (e *linkEntity) usableLink(requesterUUID string, requesterSigningKey []byte, domain string, now time.Time) (interop.IdentityLinkRecord, bool) {
	if len(requesterSigningKey) == 0 {
		return interop.IdentityLinkRecord{}, false
	}
	if e.machines != nil && !e.machines[requesterUUID] {
		return interop.IdentityLinkRecord{}, false
	}
	for _, linkID := range e.sortedLinkIDs() {
		record := e.links[linkID]
		if wholeLinkMatches(record, requesterUUID, requesterSigningKey, domain, now) && interop.StandingUsable(e.standing(record, now)) {
			return record, true
		}
	}
	return interop.IdentityLinkRecord{}, false
}

// SameEntityLink fails closed: the entity with exactly this owner key, an
// active link, the same UUID and signing key, a scope that gives «same
// entity», the domain named in the link, bound to the local anchor, and
// usable by the status list. The caller must still make the requester prove
// the key.
func (r *IdentityLinkRegistry) SameEntityLink(owner *interop.IdentityPublicKeyDescriptor, requesterUUID string, requesterSigningKey []byte, domain string, now time.Time) (interop.IdentityLinkRecord, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entity := r.entity(owner)
	if entity == nil {
		return interop.IdentityLinkRecord{}, false
	}
	return entity.usableLink(requesterUUID, requesterSigningKey, domain, now)
}

// BelongsToEntity is EntityAnchorLinkGuard.belongsToEntity: the owner key, or a usable whole link.
func (r *IdentityLinkRegistry) BelongsToEntity(candidate, owner interop.IdentityPublicKeyDescriptor, domain string, now time.Time) bool {
	if candidate.UUID == "" || len(candidate.PublicKey) == 0 {
		return false
	}
	if candidate.SameKey(owner) {
		return true
	}
	link, ok := r.SameEntityLink(&owner, candidate.UUID, candidate.PublicKey, domain, now)
	return ok && link.LinkedIdentity.Algorithm == candidate.Algorithm && link.LinkedIdentity.CurveType == candidate.CurveType
}

func (e *linkEntity) wholeKey(uuid string, signingKey []byte, domain string, now time.Time) (string, interop.IdentityPublicKeyDescriptor, bool) {
	if e.owner.UUID == uuid && bytes.Equal(e.owner.PublicKey, signingKey) {
		return "", e.owner, true
	}
	if record, ok := e.usableLink(uuid, signingKey, domain, now); ok {
		return record.LinkID, record.LinkedIdentity, true
	}
	return "", interop.IdentityPublicKeyDescriptor{}, false
}

func (r *IdentityLinkRegistry) sortedRefs() []string {
	refs := make([]string, 0, len(r.entities))
	for ref := range r.entities {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	return refs
}

// SameEntityMatch: are requester and subject two whole keys of one entity on
// this host, in this domain? Organizations are left out: nobody inherits an
// organization's agreements this way. Grants nothing by itself.
func (r *IdentityLinkRegistry) SameEntityMatch(requesterUUID string, requesterSigningKey []byte, subjectUUID string, subjectSigningKey []byte, domain string, now time.Time) (SameEntityMatch, bool) {
	if len(requesterSigningKey) == 0 || len(subjectSigningKey) == 0 {
		return SameEntityMatch{}, false
	}
	if requesterUUID == subjectUUID && bytes.Equal(requesterSigningKey, subjectSigningKey) {
		return SameEntityMatch{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ref := range r.sortedRefs() {
		entity := r.entities[ref]
		if entity.machines != nil {
			continue
		}
		requesterLink, requesterKey, ok := entity.wholeKey(requesterUUID, requesterSigningKey, domain, now)
		if !ok {
			continue
		}
		subjectLink, _, ok := entity.wholeKey(subjectUUID, subjectSigningKey, domain, now)
		if !ok {
			continue
		}
		return SameEntityMatch{OwnerUUID: entity.owner.UUID, RequesterKey: requesterKey, RequesterLinkID: requesterLink, SubjectLinkID: subjectLink}, true
	}
	return SameEntityMatch{}, false
}

// BlockedAdmittedLink is for the refusal text only: the admitted whole link
// that would have matched, and why it cannot be used now. Grants nothing.
func (r *IdentityLinkRegistry) BlockedAdmittedLink(requesterUUID string, requesterSigningKey []byte, domain string, now time.Time) (interop.IdentityLinkRecord, string, bool) {
	if len(requesterSigningKey) == 0 {
		return interop.IdentityLinkRecord{}, "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ref := range r.sortedRefs() {
		entity := r.entities[ref]
		for _, linkID := range entity.sortedLinkIDs() {
			record := entity.links[linkID]
			if !wholeLinkMatches(record, requesterUUID, requesterSigningKey, domain, now) {
				continue
			}
			if standing := entity.standing(record, now); !interop.StandingUsable(standing) {
				return record, standing, true
			}
		}
	}
	return interop.IdentityLinkRecord{}, "", false
}

// signingKeyOf is the raw signing key an identity shows, or nil.
func signingKeyOf(identity *Identity) []byte {
	descriptor, ok := DescriptorFor(identity)
	if !ok {
		return nil
	}
	return descriptor.PublicKey
}

// identityFromDescriptor is the trusted identity a requester must prove
// against. Nil for a key this library cannot verify, so that it can never be proven.
func identityFromDescriptor(descriptor interop.IdentityPublicKeyDescriptor) *Identity {
	if descriptor.Algorithm != "EdDSA" || descriptor.CurveType != "Curve25519" || len(descriptor.PublicKey) != 32 {
		return nil
	}
	return &Identity{UUID: descriptor.UUID, DisplayName: "Linked identity", PublicSecureKey: base64.StdEncoding.EncodeToString(descriptor.PublicKey)}
}
