// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// What an owner's passkey answers when they approve or reject a proposal
// (GroupApprovalChallenge.swift), and the group cell's own log of what its
// owners proposed and decided (GroupProposalLog.swift).

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"sort"
	"time"
)

const (
	GroupApprovalDomainSeparator    = "haven.group.approval.v2\n"
	GroupApprovalMaximumAgeSeconds  = 120
	GroupApprovalNonceLength        = 32
	GroupNonceMaximumPerApprover    = 16
	GroupNonceMaximumOutstanding    = 1024
	GroupNonceMissing               = "fresh_auth_nonce_missing"
	GroupNonceExpired               = "fresh_auth_nonce_expired"
	GroupNonceChallengeMismatch     = "fresh_auth_challenge_mismatch"
	GroupNonceLimit                 = "fresh_auth_nonce_limit"
	GroupProposalEventHashTag       = "haven.group.proposal-event.v1\n"
	GroupProposalLogChainBroken     = "chainBroken"
	GroupProposalLogUnknownKind     = "unknownKind"
	GroupProposalEventKindCreated   = "created"
	GroupProposalEventKindApproved  = "approved"
	GroupProposalEventKindRejected  = "rejected"
	GroupProposalEventKindSigned    = "signed"
	GroupProposalEventKindExpired   = "expired"
	GroupProposalEventKindFailed    = "failed"
	GroupProposalEventKindGenesis   = "genesis"
	OrganizationDecisionApprove     = "approve"
	OrganizationDecisionReject      = "reject"
	groupApprovalMaximumAgeDuration = GroupApprovalMaximumAgeSeconds * time.Second
)

// GroupNonceRefusalCodes in Swift's order.
var GroupNonceRefusalCodes = []string{GroupNonceMissing, GroupNonceExpired, GroupNonceChallengeMismatch, GroupNonceLimit}

// GroupProposalEventKinds is the set of event kinds.
var GroupProposalEventKinds = []string{GroupProposalEventKindCreated, GroupProposalEventKindApproved,
	GroupProposalEventKindRejected, GroupProposalEventKindSigned, GroupProposalEventKindExpired,
	GroupProposalEventKindFailed, GroupProposalEventKindGenesis}

// GroupApprovalMessage is the domain separator, then proposal hash, decision,
// approver uuid and nonce, each as a four-byte big-endian length and its bytes.
func GroupApprovalMessage(proposalHash []byte, decision, approverUUID string, nonce []byte) []byte {
	message := []byte(GroupApprovalDomainSeparator)
	for _, field := range [][]byte{proposalHash, []byte(decision), []byte(approverUUID), nonce} {
		message = binary.BigEndian.AppendUint32(message, uint32(len(field)))
		message = append(message, field...)
	}
	return message
}

// GroupApprovalChallenge is what the passkey answers: SHA-256 of the message.
func GroupApprovalChallenge(proposalHash []byte, decision, approverUUID string, nonce []byte) []byte {
	return SHA256(GroupApprovalMessage(proposalHash, decision, approverUUID, nonce))
}

// GroupApprovalNonce is one issued nonce and the challenge it gives.
type GroupApprovalNonce struct {
	Nonce     []byte
	Challenge []byte
	ExpiresAt time.Time
}

type nonceKey struct {
	proposalHash, decision, approverUUID string
}

type nonceEntry struct {
	nonce               []byte
	issuedAt, expiresAt time.Time
	sequence            uint64
}

func (e nonceEntry) isLive(now time.Time) bool {
	return !now.Before(e.issuedAt) && now.Before(e.expiresAt)
}

// GroupApprovalNonceBook holds the nonces a group cell issued, in memory only:
// used once, valid at most 120 seconds, at most 16 per approver.
type GroupApprovalNonceBook struct {
	outstanding map[nonceKey]nonceEntry
	issued      uint64
	Random      io.Reader // nil: crypto/rand
}

func (b *GroupApprovalNonceBook) OutstandingCount() int { return len(b.outstanding) }

// Issue gives a fresh nonce for one answer; asking for one more than the
// approver may hold drops the approver's oldest.
func (b *GroupApprovalNonceBook) Issue(proposalHash []byte, decision, approverUUID string, now time.Time) (*GroupApprovalNonce, error) {
	if b.outstanding == nil {
		b.outstanding = map[nonceKey]nonceEntry{}
	}
	for key, entry := range b.outstanding {
		if !entry.isLive(now) {
			delete(b.outstanding, key)
		}
	}
	key := nonceKey{string(proposalHash), decision, approverUUID}
	if _, exists := b.outstanding[key]; !exists {
		var own []nonceKey
		for k := range b.outstanding {
			if k.approverUUID == approverUUID {
				own = append(own, k)
			}
		}
		if len(own) >= GroupNonceMaximumPerApprover {
			sort.Slice(own, func(i, j int) bool {
				a, c := b.outstanding[own[i]], b.outstanding[own[j]]
				if !a.issuedAt.Equal(c.issuedAt) {
					return a.issuedAt.Before(c.issuedAt)
				}
				return a.sequence < c.sequence
			})
			delete(b.outstanding, own[0])
		}
		if len(b.outstanding) >= GroupNonceMaximumOutstanding {
			return nil, fail(GroupNonceLimit)
		}
	}
	random := b.Random
	if random == nil {
		random = rand.Reader
	}
	nonce := make([]byte, GroupApprovalNonceLength)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	b.issued++
	expiresAt := now.Add(groupApprovalMaximumAgeDuration)
	b.outstanding[key] = nonceEntry{nonce: nonce, issuedAt: now, expiresAt: expiresAt, sequence: b.issued}
	return &GroupApprovalNonce{Nonce: nonce, Challenge: GroupApprovalChallenge(proposalHash, decision, approverUUID, nonce),
		ExpiresAt: expiresAt}, nil
}

// Redeem takes the nonce for this answer when challenge is the one it gave.
func (b *GroupApprovalNonceBook) Redeem(challenge, proposalHash []byte, decision, approverUUID string, now time.Time) error {
	key := nonceKey{string(proposalHash), decision, approverUUID}
	entry, ok := b.outstanding[key]
	if !ok {
		return fail(GroupNonceMissing)
	}
	if !entry.isLive(now) {
		delete(b.outstanding, key)
		return fail(GroupNonceExpired)
	}
	expected := GroupApprovalChallenge(proposalHash, decision, approverUUID, entry.nonce)
	if len(expected) != len(challenge) || subtle.ConstantTimeCompare(expected, challenge) != 1 {
		return fail(GroupNonceChallengeMismatch)
	}
	delete(b.outstanding, key)
	return nil
}

// GroupApprovalChallengeInput is the wire form of a challenge fixture.
type GroupApprovalChallengeInput struct {
	ProposalHash []byte `wire:"proposalHash"`
	Decision     string `wire:"decision"`
	ApproverUUID string `wire:"approverUUID"`
	Nonce        []byte `wire:"nonce"`
}

func (*GroupApprovalChallengeInput) ExcludedFromSignature() []string { return nil }

func (i *GroupApprovalChallengeInput) signedBytes() ([]byte, error) {
	if i.Decision != OrganizationDecisionApprove && i.Decision != OrganizationDecisionReject {
		return nil, fail(GroupUndecodable, "decision")
	}
	return GroupApprovalMessage(i.ProposalHash, i.Decision, i.ApproverUUID, i.Nonce), nil
}

// ---- The group's own log ---------------------------------------------------------------

// GroupProposalEvent is one event; each carries the hash of the one before.
type GroupProposalEvent struct {
	Sequence          int64   `wire:"sequence"`
	PreviousEventHash []byte  `wire:"previousEventHash,opt"`
	At                string  `wire:"at"`
	Kind              string  `wire:"kind"`
	ProposalID        *string `wire:"proposalID,opt"`
	ActorUUID         string  `wire:"actorUUID"`
	Detail            string  `wire:"detail"`
}

func (*GroupProposalEvent) ExcludedFromSignature() []string { return nil }

// signedBytes is the tag and the canonical event: what the event hash covers.
func (e *GroupProposalEvent) signedBytes() ([]byte, error) {
	wire, err := ToWire(e)
	if err != nil {
		return nil, err
	}
	canonical, err := CanonicalJSON(wire, FoundationOrder)
	if err != nil {
		return nil, err
	}
	return append([]byte(GroupProposalEventHashTag), canonical...), nil
}

// EventHash is SHA-256 of the tag and the canonical event.
func (e *GroupProposalEvent) EventHash() ([]byte, error) {
	data, err := e.signedBytes()
	if err != nil {
		return nil, err
	}
	return SHA256(data), nil
}

// GroupProposalLog is the chain of events (the records are kept by the cell).
type GroupProposalLog struct {
	Events []GroupProposalEvent
}

// Append adds an event on the hash of the last one.
func (l *GroupProposalLog) Append(kind string, proposalID *string, actorUUID, detail string, now time.Time) error {
	if !contains(GroupProposalEventKinds, kind) {
		return fail(GroupProposalLogUnknownKind, kind)
	}
	if !l.IsIntact() {
		return fail(GroupProposalLogChainBroken)
	}
	var previous []byte
	if n := len(l.Events); n > 0 {
		hash, err := l.Events[n-1].EventHash()
		if err != nil {
			return err
		}
		previous = hash
	}
	l.Events = append(l.Events, GroupProposalEvent{Sequence: int64(len(l.Events) + 1), PreviousEventHash: previous,
		At: ISO8601(now), Kind: kind, ProposalID: proposalID, ActorUUID: actorUUID, Detail: detail})
	return nil
}

// IsIntact is true when every event is at its place on the hash before it.
func (l *GroupProposalLog) IsIntact() bool {
	var previous []byte
	for i := range l.Events {
		event := &l.Events[i]
		if event.Sequence != int64(i+1) || (previous == nil) != (event.PreviousEventHash == nil) ||
			!bytes.Equal(previous, event.PreviousEventHash) {
			return false
		}
		hash, err := event.EventHash()
		if err != nil {
			return false
		}
		previous = hash
	}
	return true
}
