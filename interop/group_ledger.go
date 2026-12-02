// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// The node ledger (GroupNodeLedger.swift): one append-only chain of records
// about the groups a node hosts, whose head the node owner signs. Pure: no
// storage, no resolver, no identity vault.

import (
	"bytes"
	"time"
)

const (
	GroupLedgerRecordHashTag = "haven.group.ledger-record.v1\n"
	GroupLedgerHeadSignTag   = "haven.group.ledger-head.v1\n"
	GroupLedgerOriginTag     = "haven.group.ledger-origin.v1\n"
	GroupLedgerHashLength    = 32
	// GroupLedgerMaximumReservationSeconds and GroupLedgerMaximumGenesisWindowSeconds
	// bound expiresAt after createdAt.
	GroupLedgerMaximumReservationSeconds   = 10 * 60
	GroupLedgerMaximumGenesisWindowSeconds = 24 * 60 * 60
	GroupLedgerMinimumReasonLength         = 8
	GroupLedgerMaximumReasonLength         = 512
	GroupLedgerMaximumCellUUIDLength       = 128
	groupLedgerMaximumPublicKeyLength      = 256
)

// Record kinds, in Swift's order.
const (
	GroupLedgerDeclared      = "declared"
	GroupLedgerReserved      = "reserved"
	GroupLedgerReleased      = "released"
	GroupLedgerCells         = "cells"
	GroupLedgerActive        = "active"
	GroupLedgerAbandoned     = "abandoned"
	GroupLedgerGenesisOpened = "genesisOpened"
	GroupLedgerStopped       = "stopped"
	GroupLedgerResumed       = "resumed"
)

var GroupLedgerKinds = []string{GroupLedgerDeclared, GroupLedgerReserved, GroupLedgerReleased, GroupLedgerCells,
	GroupLedgerActive, GroupLedgerAbandoned, GroupLedgerGenesisOpened, GroupLedgerStopped, GroupLedgerResumed}

// groupLedgerCarriesHashes: the kinds that carry definitionHash and sealHash.
func groupLedgerCarriesHashes(kind string) bool {
	switch kind {
	case GroupLedgerDeclared, GroupLedgerReserved, GroupLedgerCells, GroupLedgerActive, GroupLedgerGenesisOpened:
		return true
	}
	return false
}

// Verdicts on a whole ledger, in Swift's order.
const (
	GroupLedgerValid              = "valid"
	GroupLedgerBrokenChain        = "broken_chain"
	GroupLedgerBadSignature       = "bad_signature"
	GroupLedgerSequenceRegression = "sequence_regression"
	GroupLedgerUnknownNodeKey     = "unknown_node_key"
	GroupLedgerMalformedRecord    = "malformed_record"
)

var GroupLedgerVerdicts = []string{GroupLedgerValid, GroupLedgerBrokenChain, GroupLedgerBadSignature,
	GroupLedgerSequenceRegression, GroupLedgerUnknownNodeKey, GroupLedgerMalformedRecord}

// Why an append was refused, in Swift's order.
const (
	GroupLedgerRefusedMalformedRecord   = "malformed_record"
	GroupLedgerAnchorAbandoned          = "anchor_abandoned"
	GroupLedgerAlreadyDeclared          = "already_declared"
	GroupLedgerDefinitionNotForLedger   = "definition_not_for_ledger"
	GroupLedgerDuplicateCellName        = "duplicate_cell_name"
	GroupLedgerDuplicateGroupKey        = "duplicate_group_key"
	GroupLedgerFounderIsGroupIdentity   = "founder_is_group_identity"
	GroupLedgerDisplayNameTaken         = "display_name_taken"
	GroupLedgerNotReserved              = "not_reserved"
	GroupLedgerReservationExpired       = "reservation_expired"
	GroupLedgerCellsAlreadyRecorded     = "cells_already_recorded"
	GroupLedgerCellUUIDTaken            = "cell_uuid_taken"
	GroupLedgerDefinitionHashDiffers    = "definition_hash_differs"
	GroupLedgerGenesisClosed            = "genesis_closed"
	GroupLedgerCellsNotRecorded         = "cells_not_recorded"
	GroupLedgerAlreadyActive            = "already_active"
	GroupLedgerNothingToAbandon         = "nothing_to_abandon"
	GroupLedgerAlreadyStopped           = "already_stopped"
	GroupLedgerNotStopped               = "not_stopped"
	GroupLedgerTimeWentBack             = "time_went_back"
	GroupLedgerDefinitionUnreadable     = "definition_unreadable"
	GroupLedgerErrorNotValid            = "notValid"
	GroupLedgerErrorHeadMoved           = "headMoved"
	GroupLedgerErrorSignatureRefused    = "signatureRefused"
	GroupReceiptValid                   = "valid"
	GroupReceiptMismatch                = "mismatch"
	GroupReceiptTruncated               = "truncated"
	GroupReceiptInvalid                 = "invalid"
	groupLedgerMaximumReservationPeriod = GroupLedgerMaximumReservationSeconds * time.Second
	groupLedgerMaximumGenesisPeriod     = GroupLedgerMaximumGenesisWindowSeconds * time.Second
)

var GroupLedgerAppendRefusals = []string{GroupLedgerRefusedMalformedRecord, GroupLedgerAnchorAbandoned,
	GroupLedgerAlreadyDeclared, GroupLedgerDefinitionNotForLedger, GroupLedgerDuplicateCellName,
	GroupLedgerDuplicateGroupKey, GroupLedgerFounderIsGroupIdentity, GroupLedgerDisplayNameTaken,
	GroupLedgerNotReserved, GroupLedgerReservationExpired, GroupLedgerCellsAlreadyRecorded, GroupLedgerCellUUIDTaken,
	GroupLedgerDefinitionHashDiffers, GroupLedgerGenesisClosed, GroupLedgerCellsNotRecorded, GroupLedgerAlreadyActive,
	GroupLedgerNothingToAbandon, GroupLedgerAlreadyStopped, GroupLedgerNotStopped, GroupLedgerTimeWentBack,
	GroupLedgerDefinitionUnreadable}

var GroupReceiptVerdicts = []string{GroupReceiptValid, GroupReceiptMismatch, GroupReceiptTruncated, GroupReceiptInvalid}

// GroupLedgerOriginHash is what the first record carries as previousRecordHash.
var GroupLedgerOriginHash = SHA256([]byte(GroupLedgerOriginTag))

// ---- Record ---------------------------------------------------------------------------

type GroupLedgerRecord struct {
	Sequence           int64                       `wire:"sequence"`
	PreviousRecordHash []byte                      `wire:"previousRecordHash"`
	Anchor             string                      `wire:"anchor"`
	Kind               string                      `wire:"kind"`
	Definition         []byte                      `wire:"definition,opt"`
	DefinitionHash     []byte                      `wire:"definitionHash,opt"`
	SealHash           []byte                      `wire:"sealHash,opt"`
	GroupCellUUID      *string                     `wire:"groupCellUUID,opt"`
	VaultCellUUID      *string                     `wire:"vaultCellUUID,opt"`
	Actor              IdentityPublicKeyDescriptor `wire:"actor"`
	Reason             *string                     `wire:"reason,opt"`
	ExpiresAt          *string                     `wire:"expiresAt,opt"`
	CreatedAt          string                      `wire:"createdAt"`
}

func (*GroupLedgerRecord) ExcludedFromSignature() []string { return nil }

func (r *GroupLedgerRecord) signedBytes() ([]byte, error) { return r.HashInput() }

// validateDecoded refuses what Swift's Codable refuses: an anchor that is
// not one, a kind that is not one, a negative sequence.
func (r *GroupLedgerRecord) validateDecoded() error {
	if _, err := ParseGroupAnchor(r.Anchor); err != nil || !contains(GroupLedgerKinds, r.Kind) || r.Sequence < 0 {
		return fail(GroupUndecodable, "record")
	}
	return nil
}

// HashInput is the tag and the canonical record.
func (r *GroupLedgerRecord) HashInput() ([]byte, error) {
	wire, err := ToWire(r)
	if err != nil {
		return nil, err
	}
	canonical, err := CanonicalJSON(wire, FoundationOrder)
	if err != nil {
		return nil, err
	}
	return append([]byte(GroupLedgerRecordHashTag), canonical...), nil
}

// RecordHash is SHA-256 of HashInput.
func (r *GroupLedgerRecord) RecordHash() ([]byte, error) {
	input, err := r.HashInput()
	if err != nil {
		return nil, err
	}
	return SHA256(input), nil
}

func (r *GroupLedgerRecord) sameAs(other *GroupLedgerRecord) bool {
	a, errA := EncodedJSON(r)
	b, errB := EncodedJSON(other)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// RecordedDefinition is the definition a declared or reserved record carries,
// checked against the record.
func (r *GroupLedgerRecord) RecordedDefinition() (*GroupDefinition, error) {
	if (r.Kind != GroupLedgerDeclared && r.Kind != GroupLedgerReserved) || r.Definition == nil {
		return nil, fail(GroupLedgerRefusedMalformedRecord)
	}
	return checkedRecordedDefinition(r.Definition, r.Anchor, r.DefinitionHash, r.SealHash)
}

func checkedRecordedDefinition(data []byte, anchor string, definitionHash, sealHash []byte) (*GroupDefinition, error) {
	malformed := fail(GroupLedgerRefusedMalformedRecord)
	decoded, err := DecodeRecordedGroupDefinition(data)
	if err != nil || decoded.Anchor.ID != anchor {
		return nil, malformed
	}
	canonical, err := decoded.CanonicalFileData()
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, malformed
	}
	hash, err := decoded.DefinitionHash()
	if err != nil || definitionHash == nil || !bytes.Equal(hash, definitionHash) {
		return nil, malformed
	}
	seal, err := decoded.ExpectedSealHash()
	if err != nil || sealHash == nil || !bytes.Equal(seal, sealHash) {
		return nil, malformed
	}
	return decoded, nil
}

// checkShape: the fields of the record's kind and no others, well formed.
func (r *GroupLedgerRecord) checkShape() error {
	malformed := fail(GroupLedgerRefusedMalformedRecord)
	created, ok := groupDate(r.CreatedAt)
	if !ok || !isUsableLedgerKey(r.Actor) || len(r.PreviousRecordHash) != GroupLedgerHashLength {
		return malformed
	}
	if groupLedgerCarriesHashes(r.Kind) {
		if r.DefinitionHash == nil || len(r.DefinitionHash) != GroupLedgerHashLength ||
			r.SealHash == nil || len(r.SealHash) != GroupLedgerHashLength {
			return malformed
		}
	} else if r.DefinitionHash != nil || r.SealHash != nil {
		return malformed
	}
	hasDefinition := r.Kind == GroupLedgerDeclared || r.Kind == GroupLedgerReserved
	hasCells := r.Kind == GroupLedgerCells
	hasReason := r.Kind == GroupLedgerStopped
	var window time.Duration
	switch r.Kind {
	case GroupLedgerReserved:
		window = groupLedgerMaximumReservationPeriod
	case GroupLedgerGenesisOpened:
		window = groupLedgerMaximumGenesisPeriod
	}
	if (r.Definition != nil) != hasDefinition || (r.GroupCellUUID != nil) != hasCells ||
		(r.VaultCellUUID != nil) != hasCells || (r.Reason != nil) != hasReason || (r.ExpiresAt != nil) != (window > 0) {
		return malformed
	}
	if window > 0 {
		expires, ok := groupDate(*r.ExpiresAt)
		if !ok || !expires.After(created) || expires.Sub(created) > window {
			return malformed
		}
	}
	if hasCells {
		if !isGroupCellUUID(*r.GroupCellUUID) || !isGroupCellUUID(*r.VaultCellUUID) ||
			FoldedCellName(*r.GroupCellUUID) == FoldedCellName(*r.VaultCellUUID) {
			return malformed
		}
	}
	if hasReason && !IsGroupStopReason(*r.Reason) {
		return malformed
	}
	if hasDefinition && len(r.Definition) == 0 {
		return malformed
	}
	return nil
}

func (r *GroupLedgerRecord) isWellFormed() bool { return r.checkShape() == nil }

func isGroupCellUUID(text string) bool {
	n := groupTextLength(text)
	if n < 1 || n > GroupLedgerMaximumCellUUIDLength {
		return false
	}
	for _, c := range text {
		if !isASCIILetter(c) && !isASCIIDigit(c) && c != '-' {
			return false
		}
	}
	return true
}

// IsGroupStopReason: trimmed, 8 to 512 code points, text a person reads.
func IsGroupStopReason(text string) bool {
	n := groupTextLength(text)
	return text == trimWhite(text) && n >= GroupLedgerMinimumReasonLength && n <= GroupLedgerMaximumReasonLength &&
		!hasUnprintableInDisplayText(text)
}

// SameLedgerKey compares uuid, key, algorithm and curve; the display name is a label.
func SameLedgerKey(a, b IdentityPublicKeyDescriptor) bool { return a.SameKey(b) }

func isUsableLedgerKey(d IdentityPublicKeyDescriptor) bool {
	return isUsableGroupKey(d) && len(d.PublicKey) <= groupLedgerMaximumPublicKeyLength
}

// ---- Head ------------------------------------------------------------------------------

type GroupLedgerHead struct {
	Sequence  int64                       `wire:"sequence"`
	HeadHash  []byte                      `wire:"headHash"`
	NodeKey   IdentityPublicKeyDescriptor `wire:"nodeKey"`
	Signature []byte                      `wire:"signature"`
}

func (*GroupLedgerHead) ExcludedFromSignature() []string { return []string{"signature"} }

func (h *GroupLedgerHead) signedBytes() ([]byte, error) {
	return GroupLedgerHeadSigningData(h.Sequence, h.HeadHash, h.NodeKey)
}

// GroupLedgerHeadSigningData is the tag and the canonical head without signature.
func GroupLedgerHeadSigningData(sequence int64, headHash []byte, nodeKey IdentityPublicKeyDescriptor) ([]byte, error) {
	unsigned := &GroupLedgerHead{Sequence: sequence, HeadHash: headHash, NodeKey: nodeKey, Signature: []byte{}}
	wire, err := ToWire(unsigned)
	if err != nil {
		return nil, err
	}
	canonical, err := CanonicalPayload(wire, "signature")
	if err != nil {
		return nil, err
	}
	return append([]byte(GroupLedgerHeadSignTag), canonical...), nil
}

// SignatureIsValid verifies the head with its own nodeKey.
func (h *GroupLedgerHead) SignatureIsValid() bool {
	message, err := h.signedBytes()
	return err == nil && VerifySignature(h.Signature, message, h.NodeKey)
}

// ---- What the records say -------------------------------------------------------------

type GroupLedgerDeclaration struct {
	Kind           string
	Definition     *GroupDefinition // nil: a definition this build does not accept
	DefinitionHash []byte
	SealHash       []byte
	Actor          IdentityPublicKeyDescriptor
	ExpiresAt      *string
	Sequence       int64
}

type GroupLedgerCellsRecord struct {
	GroupCellUUID, VaultCellUUID string
	DefinitionHash, SealHash     []byte
	Sequence                     int64
}

type GroupLedgerGenesisWindow struct {
	DefinitionHash []byte
	ExpiresAt      string
}

func (w *GroupLedgerGenesisWindow) IsOpen(now time.Time) bool {
	until, ok := groupDate(w.ExpiresAt)
	return ok && now.Before(until)
}

type GroupLedgerStop struct {
	Reason, At string
	Sequence   int64
}

// GroupLedgerGroup is what the ledger says about one anchor.
type GroupLedgerGroup struct {
	Anchor        string
	Declaration   *GroupLedgerDeclaration
	Cells         *GroupLedgerCellsRecord
	GenesisWindow *GroupLedgerGenesisWindow
	IsActive      bool
	IsAbandoned   bool
	Stop          *GroupLedgerStop
}

func (g *GroupLedgerGroup) HoldsNames() bool { return g.Declaration != nil }
func (g *GroupLedgerGroup) IsUnreadable() bool {
	return g.Declaration != nil && g.Declaration.Definition == nil
}

// Creator is the actor of a reservation.
func (g *GroupLedgerGroup) Creator() *IdentityPublicKeyDescriptor {
	if g.Declaration != nil && g.Declaration.Kind == GroupLedgerReserved {
		actor := g.Declaration.Actor
		return &actor
	}
	return nil
}

func (g *GroupLedgerGroup) IsOpenReservation(now time.Time) bool {
	if g.IsAbandoned || g.Cells != nil || g.Declaration == nil || g.Declaration.Kind != GroupLedgerReserved ||
		g.Declaration.ExpiresAt == nil {
		return false
	}
	until, ok := groupDate(*g.Declaration.ExpiresAt)
	return ok && now.Before(until)
}

func (g *GroupLedgerGroup) CountsAgainstCreatorLimit(now time.Time) bool {
	if g.IsAbandoned || g.Declaration == nil || g.Declaration.Kind != GroupLedgerReserved {
		return false
	}
	return g.Cells != nil || g.IsOpenReservation(now)
}

type groupLedgerReplay struct {
	groups            map[string]GroupLedgerGroup
	order             []string
	cellUUIDs         map[string]bool
	cellNames         map[string]string
	displayNames      map[string]string
	groupKeyUUIDs     map[string]string
	groupKeys         map[string]string
	founderUUIDs      map[string]int
	founderKeys       map[string]int
	unreadableHolders int
	latest            *time.Time
}

func newGroupLedgerReplay() *groupLedgerReplay {
	return &groupLedgerReplay{groups: map[string]GroupLedgerGroup{}, cellUUIDs: map[string]bool{},
		cellNames: map[string]string{}, displayNames: map[string]string{}, groupKeyUUIDs: map[string]string{},
		groupKeys: map[string]string{}, founderUUIDs: map[string]int{}, founderKeys: map[string]int{}}
}

func cloneMap[K comparable, V any](m map[K]V) map[K]V {
	out := make(map[K]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (p *groupLedgerReplay) clone() *groupLedgerReplay {
	out := *p
	out.groups = cloneMap(p.groups)
	out.order = append([]string{}, p.order...)
	out.cellUUIDs = cloneMap(p.cellUUIDs)
	out.cellNames = cloneMap(p.cellNames)
	out.displayNames = cloneMap(p.displayNames)
	out.groupKeyUUIDs = cloneMap(p.groupKeyUUIDs)
	out.groupKeys = cloneMap(p.groupKeys)
	out.founderUUIDs = cloneMap(p.founderUUIDs)
	out.founderKeys = cloneMap(p.founderKeys)
	return &out
}

func (p *groupLedgerReplay) conflict(d *GroupDefinition) string {
	for _, name := range d.Names.FoldedNames() {
		if _, ok := p.cellNames[name]; ok {
			return GroupLedgerDuplicateCellName
		}
	}
	own := []IdentityPublicKeyDescriptor{d.CellOwnerKey, d.CustodianKey}
	for _, key := range own {
		_, byUUID := p.groupKeyUUIDs[key.UUID]
		_, byKey := p.groupKeys[string(key.PublicKey)]
		if byUUID || byKey {
			return GroupLedgerDuplicateGroupKey
		}
	}
	for _, key := range own {
		if p.founderUUIDs[key.UUID] > 0 || p.founderKeys[string(key.PublicKey)] > 0 {
			return GroupLedgerFounderIsGroupIdentity
		}
	}
	for _, founder := range d.Founders {
		_, byUUID := p.groupKeyUUIDs[founder.UUID]
		_, byKey := p.groupKeys[string(founder.PublicKey)]
		if byUUID || byKey {
			return GroupLedgerFounderIsGroupIdentity
		}
	}
	if _, ok := p.displayNames[d.FoldedDisplayName()]; ok {
		return GroupLedgerDisplayNameTaken
	}
	return ""
}

func (p *groupLedgerReplay) hold(d *GroupDefinition) {
	for _, name := range d.Names.FoldedNames() {
		p.cellNames[name] = d.Anchor.ID
	}
	p.displayNames[d.FoldedDisplayName()] = d.Anchor.ID
	for _, key := range []IdentityPublicKeyDescriptor{d.CellOwnerKey, d.CustodianKey} {
		p.groupKeyUUIDs[key.UUID] = d.Anchor.ID
		p.groupKeys[string(key.PublicKey)] = d.Anchor.ID
	}
	for _, founder := range d.Founders {
		p.founderUUIDs[founder.UUID]++
		p.founderKeys[string(founder.PublicKey)]++
	}
}

func (p *groupLedgerReplay) letGo(d *GroupDefinition) {
	for _, name := range d.Names.FoldedNames() {
		delete(p.cellNames, name)
	}
	delete(p.displayNames, d.FoldedDisplayName())
	for _, key := range []IdentityPublicKeyDescriptor{d.CellOwnerKey, d.CustodianKey} {
		delete(p.groupKeyUUIDs, key.UUID)
		delete(p.groupKeys, string(key.PublicKey))
	}
	for _, founder := range d.Founders {
		if p.founderUUIDs[founder.UUID] > 1 {
			p.founderUUIDs[founder.UUID]--
		} else {
			delete(p.founderUUIDs, founder.UUID)
		}
		if p.founderKeys[string(founder.PublicKey)] > 1 {
			p.founderKeys[string(founder.PublicKey)]--
		} else {
			delete(p.founderKeys, string(founder.PublicKey))
		}
	}
}

func equalHash(a, b []byte) bool { return (a == nil) == (b == nil) && bytes.Equal(a, b) }

// apply is GroupLedgerReplay.apply: may record follow the records before it?
func (p *groupLedgerReplay) apply(record *GroupLedgerRecord, appending bool) error {
	if err := record.checkShape(); err != nil {
		return err
	}
	created, ok := groupDate(record.CreatedAt)
	if !ok {
		return fail(GroupLedgerRefusedMalformedRecord)
	}
	if p.latest != nil && created.Before(*p.latest) {
		return fail(GroupLedgerTimeWentBack)
	}
	group, known := p.groups[record.Anchor]
	if !known {
		group = GroupLedgerGroup{Anchor: record.Anchor}
	}
	if group.IsAbandoned {
		return fail(GroupLedgerAnchorAbandoned)
	}
	if appending && group.IsUnreadable() && groupLedgerCarriesHashes(record.Kind) {
		return fail(GroupLedgerDefinitionUnreadable)
	}
	switch record.Kind {
	case GroupLedgerDeclared, GroupLedgerReserved:
		if group.Declaration != nil || group.Cells != nil {
			return fail(GroupLedgerAlreadyDeclared)
		}
		definition, err := checkedRecordedDefinition(record.Definition, record.Anchor, record.DefinitionHash, record.SealHash)
		if err == nil {
			if appending && p.unreadableHolders > 0 {
				return fail(GroupLedgerDefinitionUnreadable)
			}
			if conflict := p.conflict(definition); conflict != "" {
				return fail(conflict)
			}
			p.hold(definition)
		} else {
			if appending {
				return fail(GroupLedgerRefusedMalformedRecord)
			}
			definition = nil
			p.unreadableHolders++
		}
		group.Declaration = &GroupLedgerDeclaration{Kind: record.Kind, Definition: definition,
			DefinitionHash: record.DefinitionHash, SealHash: record.SealHash, Actor: record.Actor,
			ExpiresAt: record.ExpiresAt, Sequence: record.Sequence}
		if record.Kind == GroupLedgerReserved || (group.GenesisWindow != nil && !equalHash(group.GenesisWindow.DefinitionHash, record.DefinitionHash)) {
			group.GenesisWindow = nil
		}
	case GroupLedgerReleased:
		if group.Declaration == nil || group.Declaration.Kind != GroupLedgerReserved || group.Cells != nil {
			return fail(GroupLedgerNotReserved)
		}
		if group.Declaration.Definition != nil {
			p.letGo(group.Declaration.Definition)
		} else {
			p.unreadableHolders--
		}
		group.Declaration = nil
		group.GenesisWindow = nil
	case GroupLedgerCells:
		if group.Cells != nil {
			return fail(GroupLedgerCellsAlreadyRecorded)
		}
		if declaration := group.Declaration; declaration != nil {
			if !equalHash(declaration.DefinitionHash, record.DefinitionHash) || !equalHash(declaration.SealHash, record.SealHash) {
				return fail(GroupLedgerDefinitionHashDiffers)
			}
			if declaration.Kind == GroupLedgerReserved {
				if declaration.ExpiresAt == nil {
					return fail(GroupLedgerReservationExpired)
				}
				until, ok := groupDate(*declaration.ExpiresAt)
				if !ok || !created.Before(until) {
					return fail(GroupLedgerReservationExpired)
				}
			} else {
				window := group.GenesisWindow
				if window == nil || !equalHash(window.DefinitionHash, record.DefinitionHash) || !window.IsOpen(created) {
					return fail(GroupLedgerGenesisClosed)
				}
			}
		} else if window := group.GenesisWindow; window != nil && window.IsOpen(created) {
			if !equalHash(window.DefinitionHash, record.DefinitionHash) {
				return fail(GroupLedgerDefinitionHashDiffers)
			}
		}
		uuids := []string{FoldedCellName(*record.GroupCellUUID), FoldedCellName(*record.VaultCellUUID)}
		for _, uuid := range uuids {
			if p.cellUUIDs[uuid] {
				return fail(GroupLedgerCellUUIDTaken)
			}
		}
		for _, uuid := range uuids {
			p.cellUUIDs[uuid] = true
		}
		group.Cells = &GroupLedgerCellsRecord{GroupCellUUID: *record.GroupCellUUID, VaultCellUUID: *record.VaultCellUUID,
			DefinitionHash: record.DefinitionHash, SealHash: record.SealHash, Sequence: record.Sequence}
	case GroupLedgerActive:
		if group.Cells == nil {
			return fail(GroupLedgerCellsNotRecorded)
		}
		if group.IsActive {
			return fail(GroupLedgerAlreadyActive)
		}
		if !equalHash(group.Cells.DefinitionHash, record.DefinitionHash) || !equalHash(group.Cells.SealHash, record.SealHash) {
			return fail(GroupLedgerDefinitionHashDiffers)
		}
		group.IsActive = true
	case GroupLedgerAbandoned:
		if group.IsActive {
			return fail(GroupLedgerAlreadyActive)
		}
		if group.Declaration == nil && group.Cells == nil {
			return fail(GroupLedgerNothingToAbandon)
		}
		group.IsAbandoned = true
		group.GenesisWindow = nil
	case GroupLedgerGenesisOpened:
		if group.Cells != nil {
			return fail(GroupLedgerCellsAlreadyRecorded)
		}
		if declaration := group.Declaration; declaration != nil {
			if declaration.Kind != GroupLedgerDeclared {
				return fail(GroupLedgerAlreadyDeclared)
			}
			if !equalHash(declaration.DefinitionHash, record.DefinitionHash) || !equalHash(declaration.SealHash, record.SealHash) {
				return fail(GroupLedgerDefinitionHashDiffers)
			}
		}
		group.GenesisWindow = &GroupLedgerGenesisWindow{DefinitionHash: record.DefinitionHash, ExpiresAt: *record.ExpiresAt}
	case GroupLedgerStopped:
		if group.Stop != nil {
			return fail(GroupLedgerAlreadyStopped)
		}
		group.Stop = &GroupLedgerStop{Reason: *record.Reason, At: record.CreatedAt, Sequence: record.Sequence}
	case GroupLedgerResumed:
		if group.Stop == nil {
			return fail(GroupLedgerNotStopped)
		}
		group.Stop = nil
	default:
		return fail(GroupLedgerRefusedMalformedRecord)
	}
	if !known {
		p.order = append(p.order, record.Anchor)
	}
	p.groups[record.Anchor] = group
	p.latest = &created
	return nil
}

// ---- Verdict --------------------------------------------------------------------------

// GroupLedgerView is a ledger that verified, and what its records say.
type GroupLedgerView struct {
	Records []GroupLedgerRecord
	Head    GroupLedgerHead
	replay  *groupLedgerReplay
}

// Anchors in the order they first appear.
func (v *GroupLedgerView) Anchors() []string { return append([]string{}, v.replay.order...) }

func (v *GroupLedgerView) Group(anchor string) (GroupLedgerGroup, bool) {
	group, ok := v.replay.groups[anchor]
	return group, ok
}

func verifyingGroupLedger(records []GroupLedgerRecord, head GroupLedgerHead, nodeKey IdentityPublicKeyDescriptor,
	knownHeads []GroupLedgerHead) (string, *GroupLedgerView) {
	if !isUsableLedgerKey(nodeKey) || !SameLedgerKey(head.NodeKey, nodeKey) {
		return GroupLedgerUnknownNodeKey, nil
	}
	if !head.SignatureIsValid() {
		return GroupLedgerBadSignature, nil
	}
	if head.Sequence != int64(len(records)) {
		return GroupLedgerBrokenChain, nil
	}
	hashes := [][]byte{GroupLedgerOriginHash}
	for i := range records {
		record := &records[i]
		if record.Sequence != int64(i+1) || !bytes.Equal(record.PreviousRecordHash, hashes[i]) {
			return GroupLedgerBrokenChain, nil
		}
		hash, err := record.RecordHash()
		if err != nil {
			return GroupLedgerBrokenChain, nil
		}
		hashes = append(hashes, hash)
	}
	if !bytes.Equal(hashes[len(records)], head.HeadHash) {
		return GroupLedgerBrokenChain, nil
	}
	replay := newGroupLedgerReplay()
	for i := range records {
		if err := replay.apply(&records[i], false); err != nil {
			return GroupLedgerMalformedRecord, nil
		}
	}
	for i := range knownHeads {
		known := &knownHeads[i]
		if !SameLedgerKey(known.NodeKey, nodeKey) {
			return GroupLedgerUnknownNodeKey, nil
		}
		if !known.SignatureIsValid() {
			return GroupLedgerBadSignature, nil
		}
		if known.Sequence > head.Sequence {
			return GroupLedgerSequenceRegression, nil
		}
		if known.Sequence < 0 || !bytes.Equal(hashes[known.Sequence], known.HeadHash) {
			return GroupLedgerBrokenChain, nil
		}
	}
	return GroupLedgerValid, &GroupLedgerView{Records: records, Head: head, replay: replay}
}

// VerifyGroupLedger is verifyGroupLedger: the first verdict that applies.
func VerifyGroupLedger(records []GroupLedgerRecord, head GroupLedgerHead, nodeKey IdentityPublicKeyDescriptor,
	knownHeads []GroupLedgerHead) string {
	verdict, _ := verifyingGroupLedger(records, head, nodeKey, knownHeads)
	return verdict
}

// ---- The ledger as a value --------------------------------------------------------------

type GroupLedger struct {
	Records []GroupLedgerRecord `wire:"records"`
	Head    GroupLedgerHead     `wire:"head"`
}

func (*GroupLedger) ExcludedFromSignature() []string { return nil }

// EmptyGroupLedger is a ledger without records, under a signed head of sequence 0.
func EmptyGroupLedger(nodeKey IdentityPublicKeyDescriptor, signature []byte) (*GroupLedger, error) {
	head := GroupLedgerHead{Sequence: 0, HeadHash: GroupLedgerOriginHash, NodeKey: nodeKey, Signature: signature}
	if !isUsableLedgerKey(nodeKey) || !head.SignatureIsValid() {
		return nil, fail(GroupLedgerErrorSignatureRefused)
	}
	return &GroupLedger{Records: []GroupLedgerRecord{}, Head: head}, nil
}

// Read verifies the ledger and gives its view, or the verdict that refused it.
func (l *GroupLedger) Read(nodeKey IdentityPublicKeyDescriptor, knownHeads []GroupLedgerHead) (*GroupLedgerView, string) {
	verdict, view := verifyingGroupLedger(l.Records, l.Head, nodeKey, knownHeads)
	if view == nil && verdict == GroupLedgerValid {
		verdict = GroupLedgerBrokenChain
	}
	return view, verdict
}

// GroupLedgerEntry is what a node asks the ledger to record.
type GroupLedgerEntry struct {
	Kind          string
	Definition    *GroupDefinition // declared, reserved, cells, active, genesisOpened
	Anchor        string           // released, abandoned, stopped, resumed
	GroupCellUUID string
	VaultCellUUID string
	Reason        string
}

// GroupLedgerAppend is a record ready to be signed.
type GroupLedgerAppend struct {
	Record      GroupLedgerRecord
	HeadHash    []byte
	NodeKey     IdentityPublicKeyDescriptor
	SigningData []byte
}

// Prepare checks entry against the verified ledger and builds its record.
func (l *GroupLedger) Prepare(entry GroupLedgerEntry, actor, nodeKey IdentityPublicKeyDescriptor,
	knownHeads []GroupLedgerHead, now time.Time) (*GroupLedgerAppend, error) {
	view, verdict := l.Read(nodeKey, knownHeads)
	if view == nil {
		return nil, fail(GroupLedgerErrorNotValid, verdict)
	}
	return prepareGroupLedgerAppend(entry, view, actor, now)
}

func optionalString(s string) *string { return &s }

func prepareGroupLedgerAppend(entry GroupLedgerEntry, view *GroupLedgerView, actor IdentityPublicKeyDescriptor,
	now time.Time) (*GroupLedgerAppend, error) {
	createdAt := ISO8601(now)
	until := func(window time.Duration) *string {
		from, ok := groupDate(createdAt)
		if !ok {
			from = now
		}
		return optionalString(ISO8601(from.Add(window)))
	}
	refused := func(err error) error {
		var code = VerdictOf(err)
		if contains(GroupLedgerAppendRefusals, code) {
			return fail(code)
		}
		return fail(GroupLedgerRefusedMalformedRecord)
	}
	next := GroupLedgerRecord{Sequence: view.Head.Sequence + 1, PreviousRecordHash: view.Head.HeadHash,
		Kind: entry.Kind, Actor: actor, CreatedAt: createdAt}
	hashesOf := func(d *GroupDefinition) error {
		hash, err := d.DefinitionHash()
		if err != nil {
			return err
		}
		seal, err := d.ExpectedSealHash()
		if err != nil {
			return err
		}
		next.Anchor, next.DefinitionHash, next.SealHash = d.Anchor.ID, hash, seal
		return nil
	}
	requireDeclared := func(d *GroupDefinition) error {
		if !d.Trust.NodeLedger {
			return nil
		}
		if group, ok := view.Group(d.Anchor.ID); !ok || group.Declaration == nil {
			return fail(GroupLedgerNotReserved)
		}
		return nil
	}
	build := func() error {
		switch entry.Kind {
		case GroupLedgerDeclared, GroupLedgerReserved:
			if !entry.Definition.Trust.NodeLedger {
				return fail(GroupLedgerDefinitionNotForLedger)
			}
			file, err := entry.Definition.CanonicalFileData()
			if err != nil {
				return err
			}
			next.Definition = file
			if entry.Kind == GroupLedgerReserved {
				next.ExpiresAt = until(groupLedgerMaximumReservationPeriod)
			}
			return hashesOf(entry.Definition)
		case GroupLedgerCells:
			if err := requireDeclared(entry.Definition); err != nil {
				return err
			}
			next.GroupCellUUID, next.VaultCellUUID = optionalString(entry.GroupCellUUID), optionalString(entry.VaultCellUUID)
			return hashesOf(entry.Definition)
		case GroupLedgerActive:
			if err := requireDeclared(entry.Definition); err != nil {
				return err
			}
			return hashesOf(entry.Definition)
		case GroupLedgerGenesisOpened:
			if err := requireDeclared(entry.Definition); err != nil {
				return err
			}
			next.ExpiresAt = until(groupLedgerMaximumGenesisPeriod)
			return hashesOf(entry.Definition)
		case GroupLedgerStopped:
			next.Anchor, next.Reason = entry.Anchor, optionalString(entry.Reason)
		case GroupLedgerReleased, GroupLedgerAbandoned, GroupLedgerResumed:
			next.Anchor = entry.Anchor
		default:
			return fail(GroupLedgerRefusedMalformedRecord)
		}
		return nil
	}
	if err := build(); err != nil {
		return nil, refused(err)
	}
	if err := view.replay.clone().apply(&next, true); err != nil {
		return nil, refused(err)
	}
	headHash, err := next.RecordHash()
	if err != nil {
		return nil, fail(GroupLedgerRefusedMalformedRecord)
	}
	signing, err := GroupLedgerHeadSigningData(next.Sequence, headHash, view.Head.NodeKey)
	if err != nil {
		return nil, fail(GroupLedgerRefusedMalformedRecord)
	}
	return &GroupLedgerAppend{Record: next, HeadHash: headHash, NodeKey: view.Head.NodeKey, SigningData: signing}, nil
}

// Committing is the ledger with append under the node owner's signature.
func (l *GroupLedger) Committing(pending *GroupLedgerAppend, signature []byte) (*GroupLedger, error) {
	if pending.Record.Sequence != l.Head.Sequence+1 || !bytes.Equal(pending.Record.PreviousRecordHash, l.Head.HeadHash) ||
		!SameLedgerKey(pending.NodeKey, l.Head.NodeKey) {
		return nil, fail(GroupLedgerErrorHeadMoved)
	}
	next := GroupLedgerHead{Sequence: pending.Record.Sequence, HeadHash: pending.HeadHash, NodeKey: l.Head.NodeKey, Signature: signature}
	hash, err := pending.Record.RecordHash()
	if err != nil || !bytes.Equal(hash, pending.HeadHash) || !next.SignatureIsValid() {
		return nil, fail(GroupLedgerErrorSignatureRefused)
	}
	records := append(append([]GroupLedgerRecord{}, l.Records...), pending.Record)
	return &GroupLedger{Records: records, Head: next}, nil
}

// ---- Receipt --------------------------------------------------------------------------

// GroupFoundingReceipt is what a founder keeps: the seal, the active record
// and the head over it.
type GroupFoundingReceipt struct {
	Seal   OrganizationGenesisSeal `wire:"seal"`
	Record GroupLedgerRecord       `wire:"record"`
	Head   GroupLedgerHead         `wire:"head"`
}

func (*GroupFoundingReceipt) ExcludedFromSignature() []string { return nil }

// IsIssuedBy: the node's head verifies, over a well-formed active record of
// this seal at the head's sequence.
func (r *GroupFoundingReceipt) IsIssuedBy(nodeKey IdentityPublicKeyDescriptor) bool {
	if !SameLedgerKey(r.Head.NodeKey, nodeKey) || !r.Head.SignatureIsValid() || r.Record.Kind != GroupLedgerActive ||
		!r.Record.isWellFormed() || r.Record.Sequence != r.Head.Sequence || r.Record.Anchor != r.Seal.AnchorID {
		return false
	}
	hash, err := r.Record.RecordHash()
	if err != nil || !bytes.Equal(hash, r.Head.HeadHash) {
		return false
	}
	seal, err := r.Seal.SealHash()
	return err == nil && r.Record.SealHash != nil && bytes.Equal(seal, r.Record.SealHash)
}

// Verdict on a receipt held against this (verified) ledger.
func (v *GroupLedgerView) Verdict(receipt *GroupFoundingReceipt) string {
	if !receipt.IsIssuedBy(v.Head.NodeKey) || receipt.Record.Sequence < 1 {
		return GroupReceiptInvalid
	}
	if receipt.Head.Sequence > v.Head.Sequence {
		return GroupReceiptTruncated
	}
	if v.Records[receipt.Record.Sequence-1].sameAs(&receipt.Record) {
		return GroupReceiptValid
	}
	return GroupReceiptMismatch
}

// Receipt is the receipt for seal over the last record, when it is one.
func (v *GroupLedgerView) Receipt(seal OrganizationGenesisSeal) *GroupFoundingReceipt {
	if len(v.Records) == 0 {
		return nil
	}
	receipt := &GroupFoundingReceipt{Seal: seal, Record: v.Records[len(v.Records)-1], Head: v.Head}
	if !receipt.IsIssuedBy(v.Head.NodeKey) {
		return nil
	}
	return receipt
}

// ---- Fixture inputs ------------------------------------------------------------------

// GroupLedgerVerdictInput is the wire form of a ledger verdict fixture.
type GroupLedgerVerdictInput struct {
	Records    []GroupLedgerRecord         `wire:"records"`
	Head       GroupLedgerHead             `wire:"head"`
	NodeKey    IdentityPublicKeyDescriptor `wire:"nodeKey"`
	KnownHeads []GroupLedgerHead           `wire:"knownHeads"`
}

func (*GroupLedgerVerdictInput) ExcludedFromSignature() []string { return nil }

// Verdict is the verdict on the ledger.
func (i *GroupLedgerVerdictInput) Verdict() string {
	return VerifyGroupLedger(i.Records, i.Head, i.NodeKey, i.KnownHeads)
}

// GroupReceiptVerdictInput is a receipt and the ledger it is held against.
type GroupReceiptVerdictInput struct {
	Receipt GroupFoundingReceipt        `wire:"receipt"`
	Records []GroupLedgerRecord         `wire:"records"`
	Head    GroupLedgerHead             `wire:"head"`
	NodeKey IdentityPublicKeyDescriptor `wire:"nodeKey"`
}

func (*GroupReceiptVerdictInput) ExcludedFromSignature() []string { return nil }

// Verdict on the receipt. The ledger must verify; otherwise the input is refused.
func (i *GroupReceiptVerdictInput) Verdict() (string, error) {
	ledger := GroupLedger{Records: i.Records, Head: i.Head}
	view, verdict := ledger.Read(i.NodeKey, nil)
	if view == nil {
		return "", fail(GroupLedgerErrorNotValid, verdict)
	}
	return view.Verdict(&i.Receipt), nil
}
