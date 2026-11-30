package cellprotocol

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/Digipomps/GoCellProtocol/interop"
)

var entityRoots = []string{"person", "purposes", "relations", "proofs", "signedAgreementEntity", "entityRepresentation", "agreements", "chronicle", "bindings", "identityLinks"}

var identityLinkActions = []string{"identityLinks.genesis", "identityLinks.approveEnrollment", "identityLinks.completeEnrollment", "identityLinks.revoke",
	"identityLinks.admissionChallenge", "identityLinks.admit", "identityLinks.designateStatusAuthority", "identityLinks.statusList", "identityLinks.acceptStatus"}

// OpenLinkAdmissionEntries: purpose://candidate.entitetsutvidelse.credential-admits.
// The one exception from «all access by owner proof or agreement», the same
// in Swift and Python: a key this host has never seen may ask for a challenge
// and hand in its link proof. What it hands in proves itself, and nothing is
// read or changed for a caller whose proof does not hold.
var OpenLinkAdmissionEntries = map[string]bool{"identityLinks.admissionChallenge": true, "identityLinks.admit": true}

const (
	statusAuthorityContext = "entity-link-status"
	statusAuthorityKeypath = "identityLinks.statusAuthority"
)

// isIdentityLinkKeypath is EntityAnchorLinkGuard.isIdentityLinkKeypath: the first segment, however the rest is written.
func isIdentityLinkKeypath(keypath string) bool {
	trimmed := strings.TrimLeft(strings.TrimSpace(keypath), ".")
	first := trimmed
	if idx := strings.IndexAny(first, ".["); idx >= 0 {
		first = first[:idx]
	}
	return strings.TrimSpace(first) == "identityLinks"
}

// EntityAnchorCell is the owner's entity, with identityLinks.* as in Swift's
// EntityAnchorCell. identityLinks.genesis seals the anchor to the owner;
// approveEnrollment issues an approval and same-entity credential;
// completeEnrollment verifies the full chain (request, approval, credential,
// presentation) and records the link; revoke revokes an exact link. Genesis
// also happens on the owner's first entity.batchPersist.
type EntityAnchorCell struct {
	*GeneralCell
	Clock   func() time.Time
	NewUUID func() string

	// StatusVault is where the key that signs this entity's status lists is
	// kept. Nil: the owner's own vault.
	StatusVault IdentityVault
	// What the host demands of a link made elsewhere, and who the host is. A
	// scaffold sets these at startup; they are never read from a request.
	RequireFreshAuthEvidence   bool
	AdmissionFreshAuthVerifier interop.AdmissionFreshAuthVerifier
	HostAudience               string
	HostOrigin                 string

	challenges        *interop.LinkAdmissionChallenges
	statusDesignation *interop.EntityLinkStatusAuthority
}

func NewEntityAnchorCell(owner *Identity) *EntityAnchorCell {
	cell := &EntityAnchorCell{
		GeneralCell: NewGeneralCell(owner, "EntityAnchor"),
		Clock:       time.Now,
		NewUUID:     func() string { return strings.ToUpper(NewUUID()) },
	}
	for _, root := range entityRoots {
		cell.storage[root] = map[string]any{}
		cell.agreementTemplate.AddGrant("rw--", root)
		cell.AddGetHandler(root, cell.getEntity)
		cell.AddSetHandler(root, cell.setEntity)
	}
	cell.storage["chronicle"] = []any{}
	for _, action := range append(append([]string{}, identityLinkActions...), "entity.batchPersist") {
		cell.AddSetHandler(action, cell.setEntityAction)
	}
	cell.challenges = interop.NewLinkAdmissionChallenges(
		func(out []byte) error { _, err := rand.Read(out); return err },
		func() string { return cell.NewUUID() },
	)
	cell.linkClock = func() time.Time { return cell.Clock() }
	cell.cellSpecificAccess = func(permission, keypath string, requester *Identity) bool {
		return permission == "-w--" && OpenLinkAdmissionEntries[keypath]
	}
	// The owner key is one of the entity's whole keys.
	if ownerKey, ok := DescriptorFor(owner); ok {
		SharedLinkRegistry.BindOwner(ownerKey)
	}
	return cell
}

// SetLinkRegistry moves the anchor, and its owner key, to another registry.
func (c *EntityAnchorCell) SetLinkRegistry(registry *IdentityLinkRegistry) {
	c.GeneralCell.SetLinkRegistry(registry)
	if ownerKey, ok := DescriptorFor(c.ownerIdentity()); ok && registry != nil {
		registry.BindOwner(ownerKey)
	}
}

func (c *EntityAnchorCell) registry() *IdentityLinkRegistry {
	registry, _, _ := c.linkContext()
	return registry
}

func (c *EntityAnchorCell) linkDomain() string {
	_, domain, _ := c.linkContext()
	return domain
}

func (c *EntityAnchorCell) ownerKey() (interop.IdentityPublicKeyDescriptor, error) {
	ownerKey, ok := DescriptorFor(c.ownerIdentity())
	if !ok {
		return interop.IdentityPublicKeyDescriptor{}, &interop.Failure{Code: "missingRequiredContext", Detail: "ownerIdentity"}
	}
	return ownerKey, nil
}

func (c *EntityAnchorCell) belongsToEntity(candidate interop.IdentityPublicKeyDescriptor) bool {
	ownerKey, err := c.ownerKey()
	return err == nil && c.registry().BelongsToEntity(candidate, ownerKey, c.linkDomain(), c.now())
}

// DescriptorFor is IdentityLinkProtocolService.descriptor(for:) for a Go identity.
func DescriptorFor(identity *Identity) (interop.IdentityPublicKeyDescriptor, bool) {
	if identity == nil || identity.PublicSecureKey == "" {
		return interop.IdentityPublicKeyDescriptor{}, false
	}
	key, err := base64.StdEncoding.DecodeString(identity.PublicSecureKey)
	if err != nil {
		return interop.IdentityPublicKeyDescriptor{}, false
	}
	descriptor := interop.IdentityPublicKeyDescriptor{UUID: identity.UUID, PublicKey: key, Algorithm: "EdDSA", CurveType: "Curve25519"}
	if identity.DisplayName != "" {
		name := identity.DisplayName
		descriptor.DisplayName = &name
	}
	return descriptor, true
}

func linkError(keypath, code string, detail ...string) map[string]any {
	out := map[string]any{"status": "error", "keypath": keypath, "code": code, "message": code}
	if len(detail) > 0 && detail[0] != "" {
		out["detail"] = detail[0]
	}
	return out
}

// toStored turns a wire model into the plain JSON value kept in storage.
func toStored(model any) (any, error) {
	data, err := interop.EncodedJSON(model)
	if err != nil {
		return nil, err
	}
	var out any
	return out, json.Unmarshal(data, &out)
}

// fromStored decodes a stored or received JSON value into a wire model.
func fromStored(value any, model any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return interop.Decode(data, model)
}

func (c *EntityAnchorCell) now() time.Time { return c.Clock().UTC() }

func (c *EntityAnchorCell) genesisSeal() *interop.EntityGenesisSeal {
	c.mu.RLock()
	value, err := GetKeyPath(c.storage, interop.SealKeypath)
	c.mu.RUnlock()
	if err != nil || value == nil {
		return nil
	}
	var seal interop.EntityGenesisSeal
	if fromStored(value, &seal) != nil {
		return nil
	}
	return &seal
}

func (c *EntityAnchorCell) store(keypath string, value any) {
	c.mu.Lock()
	_ = SetKeyPath(c.storage, keypath, value)
	c.mu.Unlock()
}

func (c *EntityAnchorCell) load(keypath string) (any, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return GetKeyPath(c.storage, keypath)
}

func (c *EntityAnchorCell) getEntity(ctx context.Context, keypath string, requester *Identity) (any, error) {
	_, _ = ctx, requester
	if keypath == "identityLinks" || keypath == "identityLinks.state" {
		records, _ := c.load("identityLinks.records")
		used, _ := c.load("identityLinks.usedApprovalJTIs")
		genesis, _ := c.load(interop.SealKeypath)
		if records == nil {
			records = map[string]any{}
		}
		if used == nil {
			used = map[string]any{}
		}
		return map[string]any{"status": "ready", "sealed": c.genesisSeal() != nil, "genesis": genesis, "records": records,
			"usedApprovalJTIs": used, "summary": "EntityAnchor identityLinks er klar for approveEnrollment, completeEnrollment og revoke."}, nil
	}
	return c.load(keypath)
}

func (c *EntityAnchorCell) setEntity(ctx context.Context, keypath string, value any, requester *Identity) (any, error) {
	_ = ctx
	if interop.IsImmutableGenesisKeypath(keypath) {
		return linkError(keypath, "genesisKeypathIsImmutable"), nil
	}
	if seal := c.genesisSeal(); seal != nil && keypath == interop.RecordKeypath(seal.LinkID) {
		return linkError(keypath, "genesisKeypathIsImmutable"), nil
	}
	if isIdentityLinkKeypath(keypath) {
		// Links are written by the named actions only. What decides access is
		// the registry, which is never filled from this storage.
		return linkError(keypath, "raw_link_write_not_allowed"), nil
	}
	c.mu.Lock()
	err := SetKeyPath(c.storage, keypath, value)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	topic := "entity"
	if strings.HasPrefix(keypath, "identityLinks") {
		topic = "entity.identityLinks"
	}
	c.pushEntityEvent(keypath, value, topic, requester)
	return map[string]any{"status": "stored", "keypath": keypath}, nil
}

func isIdentityLinkAction(keypath string) bool {
	for _, action := range identityLinkActions {
		if action == keypath {
			return true
		}
	}
	return false
}

func (c *EntityAnchorCell) setEntityAction(ctx context.Context, keypath string, value any, requester *Identity) (any, error) {
	if keypath != "entity.batchPersist" && !isIdentityLinkAction(keypath) {
		// A keypath below an action, such as identityLinks.genesis.trigger.
		return c.setEntity(ctx, keypath, value, requester)
	}
	payload := NormalizeJSON(value)
	var (
		result map[string]any
		err    error
	)
	switch keypath {
	case "entity.batchPersist":
		return c.batchPersist(ctx, payload, requester)
	case "identityLinks.genesis":
		result, err = c.genesis(ctx, payload, requester)
	case "identityLinks.approveEnrollment":
		result, err = c.approve(payload, requester)
	case "identityLinks.completeEnrollment":
		result, err = c.complete(payload, requester)
	case "identityLinks.revoke":
		result, err = c.revoke(payload, requester)
	case "identityLinks.admissionChallenge":
		result, err = c.admissionChallenge(requester)
	case "identityLinks.admit":
		result, err = c.admit(payload, requester)
	case "identityLinks.designateStatusAuthority":
		result, err = c.designateStatusAuthority(ctx, requester)
	case "identityLinks.statusList":
		result, err = c.statusList(ctx)
	case "identityLinks.acceptStatus":
		result, err = c.acceptStatus(payload)
	}
	if err != nil {
		var failure *interop.Failure
		if f, ok := err.(*interop.Failure); ok {
			failure = f
		}
		if failure != nil {
			return linkError(keypath, failure.Code), nil
		}
		return linkError(keypath, "bad_payload", err.Error()), nil
	}
	return result, nil
}

func (c *EntityAnchorCell) requesterProvesOwnership(ctx context.Context, requester *Identity, keypath string) bool {
	c.mu.RLock()
	owner, domain, uuid := c.owner, c.identityDomain, c.uuid
	c.mu.RUnlock()
	return owner != nil && requester != nil && identityProvesSigningKeyControl(ctx, owner, requester, domain,
		"cell:///"+uuid+"/"+keypath, "write", "GoCellProtocol.EntityAnchorCell")
}

func (c *EntityAnchorCell) batchPersist(ctx context.Context, payload any, requester *Identity) (map[string]any, error) {
	obj, ok := ObjectValue(payload)
	if !ok {
		return map[string]any{"status": "failed", "error": "invalid entity.batchPersist envelope"}, nil
	}
	schema, ok := obj["schema"].(string)
	mutations, listOK := ListValue(obj["mutations"])
	if !ok || !listOK {
		return map[string]any{"status": "failed", "error": "invalid entity.batchPersist envelope"}, nil
	}
	if !c.requesterProvesOwnership(ctx, requester, "entity.batchPersist") {
		return map[string]any{"status": "failed", "error": "requesterMismatch"}, nil
	}
	// Genesis on first need, as in Swift: only a proven owner seals.
	if c.genesisSeal() == nil {
		if _, _, err := c.performGenesis(ctx, requester, "firstPersist"); err != nil {
			return map[string]any{"status": "failed", "error": err.Error()}, nil
		}
	}
	persisted := []string{}
	for _, item := range mutations {
		mutation, ok := ObjectValue(item)
		if !ok {
			return map[string]any{"status": "failed", "error": "invalid mutation"}, nil
		}
		keypath, ok := mutation["keypath"].(string)
		if !ok {
			return map[string]any{"status": "failed", "error": "invalid mutation"}, nil
		}
		if _, ok := mutation["value"]; !ok {
			return map[string]any{"status": "failed", "error": "invalid mutation"}, nil
		}
		if interop.IsImmutableGenesisKeypath(keypath) {
			return map[string]any{"status": "failed", "error": "genesisKeypathIsImmutable"}, nil
		}
		// Links are written by the named actions only.
		if isIdentityLinkKeypath(keypath) {
			return map[string]any{"status": "failed", "error": "identity_links_not_entity_data"}, nil
		}
		c.mu.Lock()
		err := SetKeyPath(c.storage, keypath, mutation["value"])
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
		persisted = append(persisted, keypath)
	}
	response := map[string]any{"status": "persisted", "schema": schema, "persistedPaths": persisted}
	c.pushEntityEvent("entity.batchPersist", response, "entity", requester)
	return response, nil
}

// ---- Genesis ---------------------------------------------------------------------

func (c *EntityAnchorCell) genesis(ctx context.Context, payload any, requester *Identity) (map[string]any, error) {
	trigger := "firstPersist"
	raw, _ := payload.(string)
	if obj, ok := ObjectValue(payload); ok {
		raw, _ = obj["trigger"].(string)
	}
	for _, known := range interop.GenesisTriggers {
		if raw == known {
			trigger = raw
		}
	}
	if existing := c.genesisSeal(); existing != nil {
		return nil, &interop.Failure{Code: "alreadySealed", Detail: existing.LinkID}
	}
	if !c.requesterProvesOwnership(ctx, requester, "identityLinks.genesis") {
		return nil, &interop.Failure{Code: "initiatorIsNotOwner"}
	}
	seal, record, err := c.performGenesis(ctx, requester, trigger)
	if err != nil {
		return nil, err
	}
	sealValue, _ := toStored(seal)
	recordValue, _ := toStored(record)
	return map[string]any{"status": "sealed", "seal": sealValue, "record": recordValue}, nil
}

func (c *EntityAnchorCell) performGenesis(ctx context.Context, requester *Identity, trigger string) (*interop.EntityGenesisSeal, *interop.IdentityLinkRecord, error) {
	if c.genesisSeal() != nil {
		return nil, nil, &interop.Failure{Code: "alreadySealed"}
	}
	initiator, ok := DescriptorFor(requester)
	if !ok {
		return nil, nil, &interop.Failure{Code: "initiatorHasNoSigningKey"}
	}
	domain := c.IdentityDomain()
	if domain == "" {
		domain = "private"
	}
	sign := func(m []byte) ([]byte, error) { return requester.Sign(ctx, m) }
	seal, record, err := interop.SealGenesis(c.CellUUID(), initiator, sign, domain, trigger, c.now())
	if err != nil {
		return nil, nil, err
	}
	sealValue, err := toStored(seal)
	if err != nil {
		return nil, nil, err
	}
	recordValue, err := toStored(record)
	if err != nil {
		return nil, nil, err
	}
	c.store(interop.SealKeypath, sealValue)
	c.store(interop.RecordKeypath(record.LinkID), recordValue)
	c.store("proofs.identityLinks."+interop.SafeRecordKey(record.LinkID), map[string]any{"record": recordValue, "seal": sealValue})
	c.pushEntityEvent(interop.SealKeypath, sealValue, "entity.identityLinks", requester)
	if ownerKey, err := c.ownerKey(); err == nil && interop.VerifyGenesis(seal, record) == nil {
		c.registry().Register(ownerKey, *record, "")
	}
	return seal, record, nil
}

// ---- Enrollment ----------------------------------------------------------------

func (c *EntityAnchorCell) approve(payload any, requester *Identity) (map[string]any, error) {
	var envelope interop.IdentityLinkApprovalEnvelope
	if err := fromStored(payload, &envelope); err != nil {
		return nil, err
	}
	issuer, ok := DescriptorFor(requester)
	if !ok {
		return nil, &interop.Failure{Code: "missingRequiredContext", Detail: "issuerIdentity"}
	}
	// The key that signs an approval must already be the entity here.
	if !c.belongsToEntity(issuer) {
		return nil, &interop.Failure{Code: "approver_is_not_the_entity", Detail: issuer.UUID}
	}
	sign := func(m []byte) ([]byte, error) { return requester.Sign(context.Background(), m) }
	pkg, err := interop.ApproveEnrollment(&envelope, issuer, sign, c.now(), c.NewUUID(), c.NewUUID())
	if err != nil {
		return nil, err
	}
	value, err := toStored(pkg)
	if err != nil {
		return nil, err
	}
	keypath := "identityLinks.approvals." + interop.SafeRecordKey(pkg.Approval.ApprovalID)
	c.store(keypath, value)
	c.pushEntityEvent(keypath, value, "entity.identityLinks", requester)
	return map[string]any{"status": "approved", "approvalID": pkg.Approval.ApprovalID, "approvalPackage": value}, nil
}

func (c *EntityAnchorCell) usedApprovalJTIs() map[string]bool {
	used := map[string]bool{}
	value, _ := c.load("identityLinks.usedApprovalJTIs")
	if obj, ok := ObjectValue(value); ok {
		for key, item := range obj {
			if jti, ok := item.(string); ok {
				used[jti] = true
			} else {
				used[key] = true
			}
		}
	}
	return used
}

func (c *EntityAnchorCell) complete(payload any, requester *Identity) (map[string]any, error) {
	var envelope interop.IdentityLinkCompletionEnvelope
	if err := fromStored(payload, &envelope); err != nil {
		return nil, err
	}
	// The approval and the credential are signed by issuerIdentity. Unless
	// that key already is this entity, anyone could approve their own link.
	if !c.belongsToEntity(envelope.IssuerIdentity) {
		return nil, &interop.Failure{Code: "issuer_is_not_the_entity", Detail: envelope.IssuerIdentity.UUID}
	}
	// The host says who it is. What the envelope claims the host expects is not read.
	if c.HostAudience != "" {
		envelope.ExpectedAudience = c.HostAudience
	}
	if c.HostOrigin != "" {
		envelope.ExpectedOrigin = c.HostOrigin
	}
	result, err := interop.VerifyCompletion(&envelope, c.now(), c.usedApprovalJTIs(), nil)
	if err != nil {
		return nil, err
	}
	ownerKey, err := c.ownerKey()
	if err != nil {
		return nil, err
	}
	recordValue, err := toStored(&result.Record)
	if err != nil {
		return nil, err
	}
	recordKey := interop.SafeRecordKey(result.Record.LinkID)
	recordKeypath := "identityLinks.records." + recordKey
	proofKeypath := "proofs.identityLinks." + recordKey
	c.store(recordKeypath, recordValue)
	c.store(proofKeypath, map[string]any{
		"record":         recordValue,
		"requestHash":    base64.StdEncoding.EncodeToString(result.RequestHash),
		"approvalJTI":    result.ApprovalJTI,
		"credentialID":   result.CredentialID,
		"presentationID": result.PresentationID,
		"completedAt":    result.Record.LinkedAt,
	})
	c.store("identityLinks.usedApprovalJTIs."+interop.SafeRecordKey(result.ApprovalJTI), result.ApprovalJTI)
	c.registry().Register(ownerKey, result.Record, result.CredentialID)
	c.pushEntityEvent(recordKeypath, recordValue, "entity.identityLinks", requester)
	return map[string]any{"status": "completed", "record": recordValue, "recordKeypath": recordKeypath,
		"proofKeypath": proofKeypath, "approvalJTI": result.ApprovalJTI}, nil
}

func (c *EntityAnchorCell) revoke(payload any, requester *Identity) (map[string]any, error) {
	linkID, _ := payload.(string)
	if obj, ok := ObjectValue(payload); ok {
		linkID, _ = obj["linkID"].(string)
	}
	if linkID == "" {
		return nil, &interop.Failure{Code: "missingRequiredContext", Detail: "linkID"}
	}
	if interop.IsGenesisLink(linkID) {
		return nil, &interop.Failure{Code: "cannotRevokeGenesisLink", Detail: linkID}
	}
	recordKey := interop.SafeRecordKey(linkID)
	recordKeypath := "identityLinks.records." + recordKey
	stored, err := c.load(recordKeypath)
	if err != nil || stored == nil {
		return nil, &interop.Failure{Code: "recordNotFound", Detail: linkID}
	}
	var record interop.IdentityLinkRecord
	if err := fromStored(stored, &record); err != nil {
		return nil, err
	}
	record.Status = "revoked"
	revokedAt := interop.ISO8601(c.now())
	record.RevokedAt = &revokedAt
	// From here on no cell on this host counts the key as the entity.
	if ownerKey, err := c.ownerKey(); err == nil {
		c.registry().Revoke(ownerKey, linkID, revokedAt)
	}
	value, err := toStored(&record)
	if err != nil {
		return nil, err
	}
	c.store(recordKeypath, value)
	c.store("proofs.identityLinks."+recordKey+".record", value)
	c.pushEntityEvent(recordKeypath, value, "entity.identityLinks", requester)
	return map[string]any{"status": "revoked", "record": value, "recordKeypath": recordKeypath}, nil
}

// ---- A link made on another host ---------------------------------------------------

func (c *EntityAnchorCell) admissionChallenge(requester *Identity) (map[string]any, error) {
	asking := ":"
	if requester != nil {
		asking = requester.UUID + ":" + requester.PublicSecureKey
	}
	domain := c.HostAudience
	if domain == "" {
		domain = c.linkDomain()
	}
	challenge, err := c.challenges.Issue(domain, asking, c.now())
	if err != nil {
		return nil, err
	}
	value, err := toStored(challenge)
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": "challenge", "admissionChallenge": value}, nil
}

func (c *EntityAnchorCell) admit(payload any, requester *Identity) (map[string]any, error) {
	var envelope interop.EntityLinkAdmissionEnvelope
	if err := fromStored(payload, &envelope); err != nil {
		return nil, err
	}
	ownerKey, err := c.ownerKey()
	if err != nil {
		return nil, err
	}
	now := c.now()
	// The list the key carries from the entity's home is taken first: the
	// issuer of the credential may itself be a key admitted here. The list
	// proves itself against the owner key this host knows, whoever hands it in.
	if envelope.Status != nil {
		if err := c.registry().AcceptStatus(ownerKey, envelope.Status, now); err != nil {
			return nil, err
		}
	}
	// The challenge is this host's own and is spent whether or not the proof holds.
	challenge, domain, ok := c.challenges.Consume(envelope.ChallengeID, now)
	if !ok {
		return nil, &interop.Failure{Code: "link_admission_challenge_unknown_or_expired"}
	}
	result, err := interop.VerifyLinkAdmission(&envelope.Credential, &envelope.Presentation, envelope.IssuerIdentity, interop.AdmissionPolicy{
		Owner:                 ownerKey,
		IdentityDomain:        c.linkDomain(),
		PresentationChallenge: challenge,
		PresentationDomain:    domain,
		Now:                   now,
		IsEntityKey:           c.belongsToEntity,
		// A host that demands a fresh passkey for linking demands it of links made elsewhere too.
		RequireFreshAuthEvidence: c.RequireFreshAuthEvidence,
		FreshAuthVerifier:        c.AdmissionFreshAuthVerifier,
	})
	if err != nil {
		return nil, err
	}
	// Showing the credential again never brings back a link revoked here.
	if !c.registry().Admit(ownerKey, result.Record) {
		return nil, &interop.Failure{Code: "replayDetected", Detail: result.Record.LinkID}
	}
	recordValue, err := toStored(&result.Record)
	if err != nil {
		return nil, err
	}
	recordKey := interop.SafeRecordKey(result.Record.LinkID)
	recordKeypath := "identityLinks.records." + recordKey
	c.store(recordKeypath, recordValue)
	c.store("proofs.identityLinks."+recordKey, map[string]any{
		"record": recordValue, "credentialID": result.CredentialID, "presentationID": result.PresentationID, "admittedAt": result.Record.LinkedAt,
	})
	c.pushEntityEvent(recordKeypath, recordValue, "entity.identityLinks", requester)
	return map[string]any{"status": "admitted", "record": recordValue, "recordKeypath": recordKeypath}, nil
}

// ---- Status list -------------------------------------------------------------------

func (c *EntityAnchorCell) statusAuthority(ctx context.Context) (*Identity, interop.IdentityPublicKeyDescriptor, error) {
	failed := &interop.Failure{Code: "link_status_signing_failed"}
	vault := c.StatusVault
	if vault == nil && c.ownerIdentity() != nil {
		vault = c.ownerIdentity().Vault()
	}
	if vault == nil {
		return nil, interop.IdentityPublicKeyDescriptor{}, failed
	}
	authority, err := vault.Identity(ctx, statusAuthorityContext, true)
	if err != nil || authority == nil {
		return nil, interop.IdentityPublicKeyDescriptor{}, failed
	}
	descriptor, ok := DescriptorFor(authority)
	if !ok {
		return nil, interop.IdentityPublicKeyDescriptor{}, failed
	}
	return authority, descriptor, nil
}

func (c *EntityAnchorCell) designateStatusAuthority(ctx context.Context, requester *Identity) (map[string]any, error) {
	// Only the owner key itself points out who vouches for the entity's links.
	if !c.requesterProvesOwnership(ctx, requester, "identityLinks.designateStatusAuthority") {
		return nil, &interop.Failure{Code: "link_status_authority_not_designated_by_owner"}
	}
	_, authorityKey, err := c.statusAuthority(ctx)
	if err != nil {
		return nil, err
	}
	sign := func(m []byte) ([]byte, error) { return requester.Sign(ctx, m) }
	designation, err := interop.DesignateStatusAuthority(authorityKey, c.ownerIdentity().UUID, sign, c.now())
	if err != nil {
		return nil, err
	}
	value, err := toStored(designation)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.statusDesignation = designation
	_ = SetKeyPath(c.storage, statusAuthorityKeypath, value)
	c.mu.Unlock()
	return map[string]any{"status": "designated", "statusAuthority": value}, nil
}

func (c *EntityAnchorCell) statusList(ctx context.Context) (map[string]any, error) {
	c.mu.RLock()
	designation := c.statusDesignation
	c.mu.RUnlock()
	if designation == nil {
		return nil, &interop.Failure{Code: "link_status_authority_not_designated_by_owner"}
	}
	authority, authorityKey, err := c.statusAuthority(ctx)
	if err != nil {
		return nil, err
	}
	if !authorityKey.SameKey(designation.Authority) {
		return nil, &interop.Failure{Code: "link_status_list_not_signed_by_authority"}
	}
	ownerKey, err := c.ownerKey()
	if err != nil {
		return nil, err
	}
	now := c.now()
	sign := func(m []byte) ([]byte, error) { return authority.Sign(ctx, m) }
	list, err := interop.IssueStatusList(c.registry().ValidCredentialIDs(ownerKey, now), ownerKey.UUID, authority.UUID, sign, now)
	if err != nil {
		return nil, err
	}
	value, err := toStored(&interop.EntityLinkStatusEnvelope{Designation: *designation, List: *list})
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": "statusList", "linkStatus": value}, nil
}

func (c *EntityAnchorCell) acceptStatus(payload any) (map[string]any, error) {
	var envelope interop.EntityLinkStatusEnvelope
	if err := fromStored(payload, &envelope); err != nil {
		return nil, err
	}
	ownerKey, err := c.ownerKey()
	if err != nil {
		return nil, err
	}
	if err := c.registry().AcceptStatus(ownerKey, &envelope, c.now()); err != nil {
		return nil, err
	}
	return map[string]any{"status": "accepted", "issuedAt": envelope.List.IssuedAt}, nil
}

func (c *EntityAnchorCell) pushEntityEvent(keypath string, value any, topic string, requester *Identity) {
	_ = requester
	title := "PDS update"
	if topic == "entity.identityLinks" {
		title = "Identity link update"
	}
	flow := NewFlowElement(title, map[string]any{"keypath": keypath, "data": value, "status": "persisted"})
	flow.Topic = topic
	flow.Origin = c.CellUUID()
	c.PushFlowElement(flow, topic)
}
