// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// test.ge.group-interop (Go): every group.* case in testdata/v1 (copied from
// CellProtocol 6f515ca) is recomputed from its wire bytes with the Go types
// and compared byte for byte and by verdict. An unknown case type fails the
// test: no case is skipped.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// groupCaseTypes is every type the group flow has. A case of any other type fails.
var groupCaseTypes = []string{"GroupDefinition", "GroupDefinitionRefused", "GroupDefinitionHashInput",
	"GroupDefinitionSeal", "GroupNames", "GroupNamesRefused", "GroupRoleCatalogue", "GroupApprovalChallengeInput",
	"GroupProposalEvent", "GroupDisplayName", "GroupContract", "GroupRoleAgreementTemplate",
	"GroupRoleAgreementTemplateRefused", "GroupLedgerRecord", "GroupLedgerHead", "GroupLedgerVerdictInput",
	"GroupReceiptVerdictInput", "GroupSummaryText", "GroupMembershipContract"}

type groupFixtures struct {
	manifest fixtureManifest
	cases    map[string]fixtureCase
	order    []string
	raw      map[string]map[string]any
	keys     map[string]ed25519.PrivateKey
	parties  map[string]IdentityPublicKeyDescriptor
}

func loadGroupFixtures(t *testing.T) groupFixtures {
	t.Helper()
	manifest, _ := loadFixtures(t)
	f := groupFixtures{manifest: manifest, cases: map[string]fixtureCase{}, raw: map[string]map[string]any{},
		keys: map[string]ed25519.PrivateKey{}, parties: map[string]IdentityPublicKeyDescriptor{}}
	for _, party := range manifest.Parties {
		seed, _ := hex.DecodeString(party.SeedHex)
		f.keys[party.Name] = ed25519.NewKeyFromSeed(seed)
		var descriptor IdentityPublicKeyDescriptor
		if err := Decode(party.Descriptor, &descriptor); err != nil {
			t.Fatal(err)
		}
		f.parties[party.Name] = descriptor
	}
	for _, entry := range manifest.Cases {
		if entry.Flow != "group" && !strings.HasPrefix(entry.ID, "group.") {
			continue
		}
		data, err := os.ReadFile(filepath.Join("testdata", "v1", entry.File))
		if err != nil {
			t.Fatal(err)
		}
		var c fixtureCase
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		if c.ID != entry.ID || c.Type != entry.Type || c.Flow != "group" {
			t.Fatalf("%s: manifest says %s/%s, file says %s/%s/%s", entry.File, entry.ID, entry.Type, c.ID, c.Type, c.Flow)
		}
		f.cases[c.ID] = c
		f.raw[c.ID] = raw
		f.order = append(f.order, c.ID)
	}
	return f
}

// result is what Go makes of one case.
type groupCaseResult struct {
	canonical []byte
	verdict   string
	// wire is the Go re-encoding of encodedBase64, for the types Go models.
	wire []byte
	// signatureValid, for a signed case.
	signed         bool
	signatureValid bool
	related        map[string]string
}

func decodeStrict(t *testing.T, id string, data []byte, model any) {
	t.Helper()
	if err := Decode(data, model); err != nil {
		t.Fatalf("%s: %v", id, err)
	}
}

func validateRecords(t *testing.T, id string, records ...GroupLedgerRecord) {
	t.Helper()
	for i := range records {
		if err := records[i].validateDecoded(); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
}

func b64s(data []byte) string { return base64Std(data) }

// groupCaseOutcome recomputes one case. interopAnchor is the anchor of the
// interop definition (group.definition-validate.valid), the anchor Swift
// names the group.names.* cases for.
func groupCaseOutcome(t *testing.T, c fixtureCase, encoded []byte, tableDigest func() string, interopAnchor func() GroupAnchor) groupCaseResult {
	t.Helper()
	var r groupCaseResult
	r.related = map[string]string{}
	must := func(data []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		return data
	}
	switch c.Type {
	case "GroupDefinition", "GroupDefinitionHashInput", "GroupDefinitionSeal":
		r.verdict = GroupDefinitionVerdict(encoded)
		definition, err := DecodeGroupDefinition(encoded)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		hash := must(definition.DefinitionHash())
		seal := must(definition.ExpectedSealHash())
		policy, err := definition.InitialPolicy()
		if err != nil {
			t.Fatal(err)
		}
		r.related["definitionHashBase64"] = b64s(hash)
		r.related["expectedSealHashBase64"] = b64s(seal)
		r.related["initialPolicyHashBase64"] = b64s(must(policy.PolicyHash()))
		r.related["ownerContext"] = definition.Anchor.OwnerContext()
		r.related["custodianContext"] = definition.Anchor.CustodianContext()
		r.related["groupEndpoint"] = definition.Names.GroupEndpoint()
		r.related["vaultEndpoint"] = definition.Names.VaultEndpoint()
		r.related["foldedDisplayName"] = definition.FoldedDisplayName()
		switch c.Type {
		case "GroupDefinition":
			r.canonical = must(definition.CanonicalFileData())
		case "GroupDefinitionHashInput":
			r.canonical = must(definition.DefinitionHashInput())
		case "GroupDefinitionSeal":
			unsigned, err := definition.UnsignedSeal()
			if err != nil {
				t.Fatal(err)
			}
			r.canonical = must(SignedBytes(unsigned))
		}
	case "GroupDefinitionRefused":
		r.verdict = GroupDefinitionVerdict(encoded)
		if r.verdict == "valid" {
			t.Errorf("%s: a refused definition decodes", c.ID)
		}
		r.canonical = encoded
	case "GroupNames", "GroupNamesRefused":
		value, _ := DecodeJSON(encoded)
		object, _ := value.(map[string]any)
		group, okGroup := object["group"].(string)
		vault, okVault := object["vault"].(string)
		if !okGroup || !okVault {
			r.verdict = GroupUndecodable
		} else {
			names, err := ValidateGroupNames(group, vault)
			r.verdict = VerdictOf(err)
			if err == nil {
				r.canonical = must(CanonicalJSON(map[string]any{"group": names.Group, "vault": names.Vault}, FoundationOrder))
				r.related["groupEndpoint"] = names.GroupEndpoint()
				r.related["vaultEndpoint"] = names.VaultEndpoint()
				// Swift names these cases for the interop definition's anchor. The
				// derived case must be exactly GroupNames(derivedFrom:) of it, and
				// a chosen name is not.
				anchor := interopAnchor()
				r.related["anchorID"] = anchor.ID
				derived := DerivedGroupNames(anchor)
				if isDerived := c.ID == "group.names.derived"; (names == derived) != isDerived {
					t.Errorf("%s: names %+v, derived from %s %+v; derived case = %v", c.ID, names, anchor.ID, derived, isDerived)
				}
			}
		}
		if c.Type == "GroupNamesRefused" {
			r.canonical = encoded
		}
	case "GroupRoleCatalogue":
		catalogue, err := DecodeGroupRoleCatalogue(encoded)
		r.verdict = VerdictOf(err)
		if err == nil {
			r.canonical = must(CanonicalJSON(catalogue.wire(), FoundationOrder))
			r.related["allowsStudent"] = strconv.FormatBool(catalogue.Allows(testRoleStudent))
			r.related["allowsModerator"] = strconv.FormatBool(catalogue.Allows(testRoleModerator))
		}
	case "GroupApprovalChallengeInput":
		var input GroupApprovalChallengeInput
		decodeStrict(t, c.ID, encoded, &input)
		r.canonical = must(SignedBytes(&input))
		r.wire = must(EncodedJSON(&input))
		r.verdict = "valid"
		r.related["challengeBase64"] = b64s(GroupApprovalChallenge(input.ProposalHash, input.Decision, input.ApproverUUID, input.Nonce))
	case "GroupProposalEvent":
		var event GroupProposalEvent
		decodeStrict(t, c.ID, encoded, &event)
		r.canonical = must(SignedBytes(&event))
		r.wire = must(EncodedJSON(&event))
		r.verdict = "valid"
		r.related["eventHashBase64"] = b64s(must(event.EventHash()))
	case "GroupDisplayName":
		var input map[string]string
		if err := json.Unmarshal(encoded, &input); err != nil {
			t.Fatal(err)
		}
		r.canonical = []byte(FoldGroupDisplayName(input["displayName"]))
		r.verdict = "valid"
	case "GroupContract":
		r.canonical = must(CanonicalJSON(GroupContractObject(tableDigest()), FoundationOrder))
		r.verdict = "valid"
	case "GroupSummaryText":
		r.canonical = must(groupSummaryTextCanonical(encoded))
		r.verdict = "valid"
		var input struct {
			PayloadSummary string `json:"payloadSummary"`
		}
		if err := json.Unmarshal(encoded, &input); err != nil {
			t.Fatal(err)
		}
		r.related["fingerprint"] = GroupLabelFingerprint(input.PayloadSummary)
	case "GroupMembershipContract":
		r.canonical = must(CanonicalJSON(goMembershipContractObject(t, encoded), FoundationOrder))
		r.verdict = "valid"
	case "GroupRoleAgreementTemplate", "GroupRoleAgreementTemplateRefused":
		r.verdict = GroupRoleTemplateVerdict(encoded)
		if c.Type == "GroupRoleAgreementTemplate" {
			template, err := DecodeGroupRoleTemplate(encoded)
			if err != nil {
				t.Fatalf("%s: %v", c.ID, err)
			}
			r.canonical = must(template.Encoded())
			condition := template.Conditions[0]
			r.related["conditionType"] = GroupRoleConditionType
			r.related["issuerDID"] = condition.IssuerDID
			r.related["trustContextID"] = condition.TrustContextID
		} else {
			if r.verdict == "valid" {
				t.Errorf("%s: a refused role template is valid", c.ID)
			}
			r.canonical = encoded
		}
	case "GroupLedgerRecord":
		var record GroupLedgerRecord
		decodeStrict(t, c.ID, encoded, &record)
		validateRecords(t, c.ID, record)
		r.canonical = must(SignedBytes(&record))
		r.wire = must(EncodedJSON(&record))
		r.verdict = VerdictOf(record.checkShape())
		r.related["recordHashBase64"] = b64s(must(record.RecordHash()))
		r.related["sequence"] = strconv.FormatInt(record.Sequence, 10)
	case "GroupLedgerHead":
		var head GroupLedgerHead
		decodeStrict(t, c.ID, encoded, &head)
		r.canonical = must(SignedBytes(&head))
		r.wire = must(EncodedJSON(&head))
		r.signed = true
		r.signatureValid = head.SignatureIsValid()
		r.verdict = map[bool]string{true: "valid", false: GroupLedgerBadSignature}[r.signatureValid]
		r.related["sequence"] = strconv.FormatInt(head.Sequence, 10)
	case "GroupLedgerVerdictInput":
		var input GroupLedgerVerdictInput
		decodeStrict(t, c.ID, encoded, &input)
		validateRecords(t, c.ID, input.Records...)
		r.canonical = must(SignedBytes(&input))
		r.wire = must(EncodedJSON(&input))
		r.verdict = input.Verdict()
		r.related["records"] = strconv.Itoa(len(input.Records))
		r.related["headSequence"] = strconv.FormatInt(input.Head.Sequence, 10)
	case "GroupReceiptVerdictInput":
		var input GroupReceiptVerdictInput
		decodeStrict(t, c.ID, encoded, &input)
		validateRecords(t, c.ID, append([]GroupLedgerRecord{input.Receipt.Record}, input.Records...)...)
		r.canonical = must(SignedBytes(&input))
		r.wire = must(EncodedJSON(&input))
		verdict, err := input.Verdict()
		if err != nil {
			t.Fatalf("%s: the ledger of a receipt case does not verify: %v", c.ID, err)
		}
		r.verdict = verdict
	default:
		t.Fatalf("%s: unknown group case type %q; add it to the Go port before taking these fixtures", c.ID, c.Type)
	}
	return r
}

func TestGroupFixturesEveryCaseMatchesSwift(t *testing.T) {
	f := loadGroupFixtures(t)
	if len(f.order) != 125 {
		t.Errorf("want 125 group cases (CellProtocol, iteration 6 review: host template, shown-label and relabel cases; G3 fixes: role-revoke.one, policy-amend.today, policy-amend.journal; review: policy-amend.after), got %d", len(f.order))
	}
	var digest string
	tableDigest := func() string {
		if digest == "" {
			digest = GroupTextRulesDigest()
		}
		return digest
	}
	var anchor *GroupAnchor
	interopAnchor := func() GroupAnchor {
		if anchor == nil {
			definition, err := DecodeGroupDefinition(b64(t, f.cases["group.definition-validate.valid"].EncodedBase64))
			if err != nil {
				t.Fatalf("the interop definition does not decode: %v", err)
			}
			anchor = &definition.Anchor
		}
		return *anchor
	}
	passed := map[string]int{}
	total := map[string]int{}
	seenTypes := map[string]bool{}
	for _, id := range f.order {
		c := f.cases[id]
		family := strings.SplitN(strings.TrimPrefix(id, "group."), ".", 2)[0]
		total[family]++
		seenTypes[c.Type] = true
		failed := false
		check := func(ok bool, format string, args ...any) {
			t.Helper()
			if !ok {
				failed = true
				t.Errorf(id+": "+format, args...)
			}
		}
		if !contains(groupCaseTypes, c.Type) {
			t.Fatalf("%s: unknown group case type %q", id, c.Type)
		}
		encoded := b64(t, c.EncodedBase64)
		r := groupCaseOutcome(t, c, encoded, tableDigest, interopAnchor)
		want := b64(t, c.CanonicalBase64)
		check(bytes.Equal(r.canonical, want), "canonical bytes differ\n got %s\nwant %s", r.canonical, want)
		if hexWant, ok := f.raw[id]["canonicalSHA256Hex"].(string); ok {
			sum := sha256.Sum256(r.canonical)
			check(hex.EncodeToString(sum[:]) == hexWant, "canonical SHA-256 differs")
		}
		check(r.verdict == c.Expect.Verdict, "verdict %q, Swift says %q", r.verdict, c.Expect.Verdict)
		if r.wire != nil {
			check(bytes.Equal(r.wire, encoded), "wire JSON differs\n got %s\nwant %s", r.wire, encoded)
		}
		if len(c.Signer) > 0 {
			var signature []byte
			if c.SignatureBase64 != "" {
				signature = b64(t, c.SignatureBase64)
			}
			got := VerifySignature(signature, r.canonical, signerOf(t, c))
			check(got == c.Expect.SignatureValid, "signature valid = %v, Swift says %v", got, c.Expect.SignatureValid)
			check(r.signed && r.signatureValid == got, "the head's own check disagrees with the signer's")
		} else {
			check(!r.signed && !c.Expect.SignatureValid, "an unsigned case says its signature is valid")
		}
		for key, value := range c.Related {
			if got, ok := r.related[key]; ok {
				check(got == value, "related %s %q, Swift says %q", key, got, value)
			} else {
				check(false, "related %s is not derived by Go", key)
			}
		}
		if !failed {
			passed[family]++
		}
	}
	for _, typ := range groupCaseTypes {
		if !seenTypes[typ] {
			t.Errorf("no case of type %s", typ)
		}
	}
	families := make([]string, 0, len(total))
	for family := range total {
		families = append(families, family)
	}
	sort.Strings(families)
	for _, family := range families {
		t.Logf("group.%s: %d/%d cases match Swift", family, passed[family], total[family])
	}
}

// ---- Go builds the same values ---------------------------------------------------------

// interopParty is InteropFixturesV1Tests.party: a key from SHA-256("haven-interop-v1/<name>").
func interopParty(name, uuid string) (ed25519.PrivateKey, IdentityPublicKeyDescriptor) {
	seed := sha256.Sum256([]byte("haven-interop-v1/" + name))
	key := ed25519.NewKeyFromSeed(seed[:])
	label := name
	return key, IdentityPublicKeyDescriptor{UUID: uuid, DisplayName: &label, PublicKey: key.Public().(ed25519.PublicKey),
		Algorithm: "EdDSA", CurveType: "Curve25519"}
}

func (f groupFixtures) interopDefinition(t *testing.T) *GroupDefinition {
	t.Helper()
	anchor, _ := ParseGroupAnchor("entity:interop-group")
	names, err := ValidateGroupNames("InteropGroup", "InteropVault")
	if err != nil {
		t.Fatal(err)
	}
	messages, err := ValidateGroupMessageTable(map[string]string{
		"requires.all":  "alle eiere",
		"proposal.rule": "«{rule}» krever {requires}. {approved} har godkjent.",
	})
	if err != nil {
		t.Fatal(err)
	}
	until := "2026-10-08T00:00:00Z"
	definition, err := ValidateGroupDefinition(GroupDefinitionDraft{GroupDefinition: GroupDefinition{
		Anchor: anchor, Names: names, DisplayName: "Interop Group (test)", CredentialType: "InteropRoleCredential",
		OwnershipTemplateID: RolesOneGovernanceAll.TemplateID, OwnerRoleID: testRoleOwner,
		SealedAt: "2026-10-01T00:00:00Z", TimeZoneID: "Europe/Oslo",
		InitialRoles: GroupRoleCatalogue{Roles: []GroupRole{
			{testRoleStudent, map[string]string{"nb-NO": "Student", "en-US": "Student"}},
			{testRoleResearcher, map[string]string{"nb-NO": "Forsker", "en-US": "Researcher"}},
		}},
		PurposePrefix: "purpose://test.interop-group.",
		Founders:      []IdentityPublicKeyDescriptor{f.parties["alice"], f.parties["bob"]},
		CustodianKey:  f.parties["custodian"], CellOwnerKey: f.parties["group-cell-owner"],
		KeyCustody: KeyCustodySoftwareTestKey, Messages: messages, Locale: strPtr("nb-NO"), Trust: GroupTrust{GenesisOpenUntil: &until},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return definition
}

func (f groupFixtures) ledgerDefinition(t *testing.T, slug string, number int, displayName, founder string) *GroupDefinition {
	t.Helper()
	anchor, err := GroupAnchorFromSlug(slug)
	if err != nil {
		t.Fatal(err)
	}
	n := strconv.Itoa(number)
	_, custodian := interopParty(slug+"-custodian", "0D9A0000-0000-4000-8000-0000000C0"+n+"57")
	_, cellOwner := interopParty(slug+"-cell-owner", "0D9A0000-0000-4000-8000-0000000C0"+n+"11")
	definition, err := ValidateGroupDefinition(GroupDefinitionDraft{DerivedNames: true, GroupDefinition: GroupDefinition{
		Anchor: anchor, DisplayName: displayName, CredentialType: "InteropLedgerRoleCredential",
		OwnershipTemplateID: OneAlone.TemplateID, OwnerRoleID: testRoleOwner, SealedAt: "2026-10-01T00:00:00Z", TimeZoneID: "UTC",
		InitialRoles: GroupRoleCatalogue{Open: true}, PurposePrefix: "purpose://test." + slug + ".",
		Founders: []IdentityPublicKeyDescriptor{f.parties[founder]}, CustodianKey: custodian, CellOwnerKey: cellOwner,
		KeyCustody: KeyCustodySoftwareTestKey, Trust: GroupTrust{NodeLedger: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return definition
}

func (f groupFixtures) expectCanonical(t *testing.T, id string, got []byte) {
	t.Helper()
	if want := b64(t, f.cases[id].CanonicalBase64); !bytes.Equal(got, want) {
		t.Errorf("%s: Go output differs from Swift\n got %s\nwant %s", id, got, want)
	}
}

func TestGroupGoBuildsTheSameDefinition(t *testing.T) {
	f := loadGroupFixtures(t)
	definition := f.interopDefinition(t)
	file, _ := definition.CanonicalFileData()
	f.expectCanonical(t, "group.definition-validate.valid", file)
	input, _ := definition.DefinitionHashInput()
	f.expectCanonical(t, "group.definition-hash", input)
	seal, _ := definition.UnsignedSeal()
	sealBytes, _ := SignedBytes(seal)
	f.expectCanonical(t, "group.seal-hash", sealBytes)
	if issuer, _ := definition.IssuerDID(); issuer != f.cases["group.role-condition.valid"].Related["issuerDID"] {
		t.Errorf("issuer DID %s", issuer)
	}
	contexts := GroupIdentityContexts([]*GroupDefinition{definition})
	if len(contexts) != 2 || contexts[0].Context != "entity:interop-group" || contexts[0].Role != "cellOwner" ||
		!contexts[0].Key.SameKey(f.parties["group-cell-owner"]) || contexts[1].Context != "entity:interop-group:custodian" ||
		contexts[1].Role != "custodian" || !contexts[1].Key.SameKey(f.parties["custodian"]) {
		t.Errorf("identity contexts %+v", contexts)
	}
	if !definition.GenesisIsOpen(time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)) ||
		definition.GenesisIsOpen(time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)) {
		t.Error("genesis window")
	}
	// The same file read back is the same definition; as a record it is refused for its window.
	again, err := DecodeGroupDefinition(file)
	if err != nil {
		t.Fatal(err)
	}
	if againFile, _ := again.CanonicalFileData(); !bytes.Equal(againFile, file) {
		t.Error("canonical file does not round-trip")
	}
	if _, err := DecodeRecordedGroupDefinition(file); VerdictOf(err) != GroupGenesisWindowNotAllowed {
		t.Errorf("recorded with a window: %v", err)
	}
	// Two groups on one node.
	second := f.ledgerDefinition(t, "interop-second", 2, "Interop Second (test)", "bob")
	if c := definition.Conflict(second); c != "" {
		t.Errorf("unrelated groups conflict: %s", c)
	}
	renamed := *second
	renamed.DisplayName = "INTEROP   group (TEST)"
	if c := definition.Conflict(&renamed); c != GroupConflictDisplayName {
		t.Errorf("folded display name: %q", c)
	}
	keyed := *second
	keyed.CustodianKey = f.parties["alice"]
	if c := definition.Conflict(&keyed); c != GroupConflictFounderIsGroupID {
		t.Errorf("founder as custodian: %q", c)
	}
	if _, _, c := FirstGroupConflict([]*GroupDefinition{definition, second, definition}); c != GroupConflictAnchor {
		t.Errorf("first conflict: %q", c)
	}
}

func TestGroupMessageTableSays(t *testing.T) {
	f := loadGroupFixtures(t)
	messages := f.interopDefinition(t).Messages
	// {rule} is the name of the proposal's action class, from the labels
	// CellBase ships; a rule id is never shown.
	rule := ShippedGroupLabels.ActionName(ActionRoleIssue, "nb-NO")
	got := messages.Sentence("proposal.rule", map[string]string{"rule": rule.Text, "requires": messages.Sentence("requires.all", nil), "approved": "1"})
	if got != "«Gi eller trekke rolle» krever alle eiere. 1 har godkjent." || rule.Gap != nil {
		t.Errorf("sentence %q", got)
	}
	for _, removed := range []string{"rule.roles", "rule.governance", "rule.membership", "agreement.template.all-two", "action.role", "catalogue.summary"} {
		if IsGroupMessageCode(removed) {
			t.Errorf("%s is still a message code: labels ship with CellBase, not in the group's table", removed)
		}
		if _, err := ValidateGroupMessageTable(map[string]string{removed: "x"}); VerdictOf(err) != GroupUnknownMessageCode {
			t.Errorf("%s: %v", removed, err)
		}
	}
	if messages.Pattern(GroupMessageValidUntilHint) != "yyyy-mm-dd" {
		t.Error("the date hint is the date pattern in lower case")
	}
	own, err := ValidateGroupMessageTable(map[string]string{"format.date": "dd.MM.yyyy"})
	if err != nil || own.Pattern(GroupMessageValidUntilHint) != "dd.mm.yyyy" {
		t.Errorf("own date pattern: %v", err)
	}
	// A value is never read as a pattern; a stray brace is kept.
	if s := (GroupMessageTable{}).Sentence("journal.created", map[string]string{"summary": "{summary}"}); s != "Proposal: {summary}" {
		t.Errorf("value read as pattern: %q", s)
	}
	for sentences, want := range map[string]string{
		`{"format.date":"yyyy-MM"}`:          GroupInvalidDatePattern,
		`{"separator.names":"{x}"}`:          GroupUnknownPlaceholder,
		`{"separator.names":" "}`:            "valid",
		`{"owner.since":"since {date"}`:      GroupUnknownPlaceholder,
		`{"new-role.title":"Ny rolle"}`:      "valid",
		`{"roles.count.many":"   "}`:         GroupEmptySentence,
		`{"key.note.software":"Testnøkkel"}`: "valid",
		`{"owner.about":"a‍b"}`:              "valid",
		`{"owner.about":"a ‍b"}`:             GroupUnprintableChar,
	} {
		var table map[string]string
		_ = json.Unmarshal([]byte(sentences), &table)
		if _, err := ValidateGroupMessageTable(table); VerdictOf(err) != want {
			t.Errorf("%s: %v, want %s", sentences, err, want)
		}
	}
	if name := ShippedGroupLabels.TemplateName(AllTwo.TemplateID, "en-US"); name.Text != "Everything needs two owners" || name.Gap != nil {
		t.Errorf("template label %+v", name)
	}
}

func TestGroupApprovalNonceBook(t *testing.T) {
	var book GroupApprovalNonceBook
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	hash := bytes.Repeat([]byte{7}, 32)
	nonce, err := book.Issue(hash, OrganizationDecisionApprove, "alice", now)
	if err != nil || len(nonce.Nonce) != GroupApprovalNonceLength || !nonce.ExpiresAt.Equal(now.Add(120*time.Second)) {
		t.Fatalf("issue: %v", err)
	}
	if err := book.Redeem(nonce.Challenge, hash, OrganizationDecisionReject, "alice", now); VerdictOf(err) != GroupNonceMissing {
		t.Errorf("other decision: %v", err)
	}
	wrong := GroupApprovalChallenge(hash, OrganizationDecisionApprove, "alice", bytes.Repeat([]byte{1}, 32))
	if err := book.Redeem(wrong, hash, OrganizationDecisionApprove, "alice", now); VerdictOf(err) != GroupNonceChallengeMismatch {
		t.Errorf("wrong nonce: %v", err)
	}
	if err := book.Redeem(nonce.Challenge, hash, OrganizationDecisionApprove, "alice", now.Add(time.Second)); err != nil {
		t.Errorf("redeem: %v", err)
	}
	if err := book.Redeem(nonce.Challenge, hash, OrganizationDecisionApprove, "alice", now); VerdictOf(err) != GroupNonceMissing {
		t.Errorf("used twice: %v", err)
	}
	late, _ := book.Issue(hash, OrganizationDecisionApprove, "alice", now)
	if err := book.Redeem(late.Challenge, hash, OrganizationDecisionApprove, "alice", now.Add(120*time.Second)); VerdictOf(err) != GroupNonceExpired {
		t.Errorf("after 120 s: %v", err)
	}
	// Seventeen proposals: the approver's oldest goes.
	var first *GroupApprovalNonce
	for i := 0; i < 17; i++ {
		issued, err := book.Issue([]byte{byte(i)}, OrganizationDecisionApprove, "bob", now)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = issued
		}
	}
	if book.OutstandingCount() != GroupNonceMaximumPerApprover {
		t.Errorf("outstanding %d", book.OutstandingCount())
	}
	if err := book.Redeem(first.Challenge, []byte{0}, OrganizationDecisionApprove, "bob", now); VerdictOf(err) != GroupNonceMissing {
		t.Errorf("the oldest should have gone: %v", err)
	}
}

func TestGroupProposalLogChains(t *testing.T) {
	f := loadGroupFixtures(t)
	var log GroupProposalLog
	id := "prop-interop-group"
	created, _ := ParseISO8601("2026-10-27T11:59:00Z")
	approved, _ := ParseISO8601("2026-10-27T11:59:30Z")
	if err := log.Append(GroupProposalEventKindCreated, &id, f.parties["alice"].UUID, ActionRoleIssue, created); err != nil {
		t.Fatal(err)
	}
	detail := "Hei/hallo \"Ærlig\" \\ sti: a/b?c=d&e<f>\nlinje\tTab æøå ÆØÅ 🙂 é"
	if err := log.Append(GroupProposalEventKindApproved, &id, f.parties["bob"].UUID, detail, approved); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"group.proposal-event-hash.first", "group.proposal-event-hash.chained"} {
		data, _ := SignedBytes(&log.Events[i])
		f.expectCanonical(t, name, data)
	}
	if err := log.Append("deleted", nil, "x", "y", approved); VerdictOf(err) != GroupProposalLogUnknownKind {
		t.Errorf("unknown kind: %v", err)
	}
	log.Events[0].Detail = "changed"
	if log.IsIntact() || VerdictOf(log.Append(GroupProposalEventKindExpired, &id, "x", "y", approved)) != GroupProposalLogChainBroken {
		t.Error("a changed event is not seen")
	}
}

func TestGroupLedgerGoBuildsTheSameLedger(t *testing.T) {
	f := loadGroupFixtures(t)
	nodeKey := f.keys["group-node-owner"]
	node := f.parties["group-node-owner"]
	sign := func(data []byte) []byte { return ed25519.Sign(nodeKey, data) }
	definition := f.interopDefinition(t)
	second := f.ledgerDefinition(t, "interop-second", 2, "Interop Second (test)", "bob")
	third := f.ledgerDefinition(t, "interop-third-group", 3, "Interop Third (test)", "alice")
	start := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	emptySigning, _ := GroupLedgerHeadSigningData(0, GroupLedgerOriginHash, node)
	ledger, err := EmptyGroupLedger(node, sign(emptySigning))
	if err != nil {
		t.Fatal(err)
	}
	emptyHead, _ := EncodedJSON(&ledger.Head)
	if want := b64(t, f.cases["group.ledger-head.empty"].EncodedBase64); !bytes.Equal(emptyHead, want) {
		t.Errorf("empty head differs\n got %s\nwant %s", emptyHead, want)
	}
	steps := []struct {
		entry   GroupLedgerEntry
		actor   string
		seconds int
		record  string
	}{
		{GroupLedgerEntry{Kind: GroupLedgerGenesisOpened, Definition: definition}, "", 0, "genesis-opened"},
		{GroupLedgerEntry{Kind: GroupLedgerCells, Definition: definition, GroupCellUUID: "5C0FFA1D-0000-4000-8000-000000000001",
			VaultCellUUID: "5C0FFA1D-0000-4000-8000-000000000002"}, "", 60, "cells"},
		{GroupLedgerEntry{Kind: GroupLedgerActive, Definition: definition}, "", 120, "active"},
		{GroupLedgerEntry{Kind: GroupLedgerDeclared, Definition: second}, "", 180, "declared"},
		{GroupLedgerEntry{Kind: GroupLedgerStopped, Anchor: definition.Anchor.ID, Reason: "Nøkkelbytte pågår – stoppet av drift"}, "", 240, "stopped"},
		{GroupLedgerEntry{Kind: GroupLedgerResumed, Anchor: definition.Anchor.ID}, "", 300, "resumed"},
		{GroupLedgerEntry{Kind: GroupLedgerReserved, Definition: third}, "alice", 360, "reserved"},
		{GroupLedgerEntry{Kind: GroupLedgerReleased, Anchor: third.Anchor.ID}, "", 400, "released"},
		{GroupLedgerEntry{Kind: GroupLedgerAbandoned, Anchor: second.Anchor.ID}, "", 460, "abandoned"},
	}
	var founded *GroupLedger
	for _, step := range steps {
		actor := node
		if step.actor != "" {
			actor = f.parties[step.actor]
		}
		pending, err := ledger.Prepare(step.entry, actor, node, nil, start.Add(time.Duration(step.seconds)*time.Second))
		if err != nil {
			t.Fatalf("%s: %v", step.record, err)
		}
		if ledger, err = ledger.Committing(pending, sign(pending.SigningData)); err != nil {
			t.Fatalf("%s: %v", step.record, err)
		}
		input, _ := pending.Record.HashInput()
		f.expectCanonical(t, "group.ledger-record."+step.record, input)
		if step.record == "active" {
			founded = ledger
		}
	}
	head, _ := EncodedJSON(&ledger.Head)
	if want := b64(t, f.cases["group.ledger-head.nine-records"].EncodedBase64); !bytes.Equal(head, want) {
		t.Errorf("head over nine records differs\n got %s\nwant %s", head, want)
	}
	// What the ledger now says.
	view, verdict := ledger.Read(node, nil)
	if view == nil {
		t.Fatalf("ledger: %s", verdict)
	}
	if anchors := view.Anchors(); strings.Join(anchors, ",") != "entity:interop-group,entity:interop-second,entity:interop-third-group" {
		t.Errorf("anchors %v", anchors)
	}
	group, _ := view.Group(definition.Anchor.ID)
	if !group.IsActive || group.Stop != nil || group.Cells == nil {
		t.Errorf("group %+v", group)
	}
	if g, _ := view.Group(second.Anchor.ID); !g.IsAbandoned {
		t.Error("second not abandoned")
	}
	if g, _ := view.Group(third.Anchor.ID); g.Declaration != nil {
		t.Error("third still held")
	}
	// Refusals on append, by their Swift codes.
	later := start.Add(time.Hour)
	for _, c := range []struct {
		entry GroupLedgerEntry
		want  string
	}{
		{GroupLedgerEntry{Kind: GroupLedgerActive, Definition: definition}, GroupLedgerAlreadyActive},
		{GroupLedgerEntry{Kind: GroupLedgerResumed, Anchor: definition.Anchor.ID}, GroupLedgerNotStopped},
		{GroupLedgerEntry{Kind: GroupLedgerDeclared, Definition: second}, GroupLedgerAnchorAbandoned},
		{GroupLedgerEntry{Kind: GroupLedgerDeclared, Definition: definition}, GroupLedgerDefinitionNotForLedger},
		{GroupLedgerEntry{Kind: GroupLedgerStopped, Anchor: definition.Anchor.ID, Reason: "short"}, GroupLedgerRefusedMalformedRecord},
		{GroupLedgerEntry{Kind: GroupLedgerReleased, Anchor: third.Anchor.ID}, GroupLedgerNotReserved},
		{GroupLedgerEntry{Kind: GroupLedgerCells, Definition: third, GroupCellUUID: "a", VaultCellUUID: "b"}, GroupLedgerNotReserved},
	} {
		if _, err := ledger.Prepare(c.entry, node, node, nil, later); VerdictOf(err) != c.want {
			t.Errorf("%s: %v, want %s", c.entry.Kind, err, c.want)
		}
	}
	if _, err := ledger.Prepare(GroupLedgerEntry{Kind: GroupLedgerResumed, Anchor: definition.Anchor.ID}, node, node, nil,
		start); VerdictOf(err) != GroupLedgerTimeWentBack {
		t.Errorf("time went back: %v", err)
	}
	// A released anchor and its names are free again; an abandoned one's are not.
	if _, err := ledger.Prepare(GroupLedgerEntry{Kind: GroupLedgerReserved, Definition: third}, node, node, nil, later); err != nil {
		t.Errorf("reserve again after release: %v", err)
	}
	renamedSecond := *third
	renamedSecond.Anchor, _ = GroupAnchorFromSlug("interop-fourth")
	renamedSecond.DisplayName = second.DisplayName
	renamedSecond.Names = DerivedGroupNames(renamedSecond.Anchor)
	if _, err := ledger.Prepare(GroupLedgerEntry{Kind: GroupLedgerDeclared, Definition: &renamedSecond}, node, node, nil, later); VerdictOf(err) != GroupLedgerDisplayNameTaken {
		t.Errorf("an abandoned group's name: %v", err)
	}
	// The founder's receipt from the founding, against the whole ledger.
	foundedView, _ := founded.Read(node, nil)
	seal, _ := definition.UnsignedSeal()
	receipt := foundedView.Receipt(*seal)
	if receipt == nil {
		t.Fatal("no receipt")
	}
	if got := view.Verdict(receipt); got != GroupReceiptValid {
		t.Errorf("receipt: %s", got)
	}
	// Mallory's head over the same record makes the receipt say nothing.
	mallory := f.keys["mallory"]
	forgedSigning, _ := GroupLedgerHeadSigningData(receipt.Head.Sequence, receipt.Head.HeadHash, node)
	forged := *receipt
	forged.Head.Signature = ed25519.Sign(mallory, forgedSigning)
	if got := view.Verdict(&forged); got != GroupReceiptInvalid {
		t.Errorf("forged receipt: %s", got)
	}
	if _, err := ledger.Committing(&GroupLedgerAppend{Record: ledger.Records[0], NodeKey: node}, nil); VerdictOf(err) != GroupLedgerErrorHeadMoved {
		t.Errorf("stale append: %v", err)
	}
}

func TestGroupNamesAndAnchors(t *testing.T) {
	for id, ok := range map[string]bool{
		"entity:abc": true, "entity:ab": false, "entity:-abc": false, "entity:abc-": false, "entity:a_c": false,
		"entity:" + strings.Repeat("a", 48): true, "entity:" + strings.Repeat("a", 49): false, "Entity:abc": false,
	} {
		if _, err := ParseGroupAnchor(id); (err == nil) != ok {
			t.Errorf("%s: %v", id, err)
		}
	}
	anchor, _ := GroupAnchorFromSlug("g-runtime")
	if !anchor.IsRuntimeCreated() || anchor.CustodianContext() != "entity:g-runtime:custodian" {
		t.Error("runtime anchor")
	}
	names := DerivedGroupNames(anchor)
	if names.Group != "Group-g-runtime" || names.Vault != "GroupVault-g-runtime" || names.GroupEndpoint() != "cell:///Group-g-runtime" {
		t.Errorf("derived %+v", names)
	}
	if _, err := ValidateGroupNames("Group-a", "GROUPS"); VerdictOf(err) != GroupReservedCellName {
		t.Errorf("reserved: %v", err)
	}
	for _, purpose := range GroupAcceptedPurposes("purpose://x.") {
		if !strings.HasPrefix(purpose, "purpose://x.") {
			t.Error(purpose)
		}
	}
}

func TestGroupRoleConditionReadsTrimmed(t *testing.T) {
	anchor := "entity:interop-group"
	base := GroupRoleCondition{UUID: "u", Name: "n", OrganizationAnchorID: anchor, IssuerDID: "did:key:z6Mk",
		Role: "w5e8r2t6y0ua", CredentialKeypath: " identity.claims.house_staff\n", TrustContextID: "house.staff"}
	if base.Fault() != "" {
		t.Fatalf("fault %s", base.Fault())
	}
	if path, _ := base.CredentialPath(); path != "claims.house_staff" {
		t.Errorf("path %q", path)
	}
	blank := " "
	base.CredentialType = &blank
	if requirement := base.Requirement(); requirement == nil || requirement.CredentialType != nil || requirement.Role != "w5e8r2t6y0ua" {
		t.Errorf("requirement %+v", requirement)
	}
	// The role is an id, compared as given: a word, padding or a letter
	// outside ASCII is refused, nothing is trimmed.
	for _, role := range []string{"staff", "w5e8r2t6y0ua ", " w5e8r2t6y0u", "w5e8r2t6y0u\u00e5", "W5E8R2T6Y0UA"} {
		refused := base
		refused.Role = role
		if refused.Fault() != GroupRoleRoleInvalid {
			t.Errorf("role %q: fault %q", role, refused.Fault())
		}
	}
	for _, role := range []string{""} {
		missing := base
		missing.Role = role
		if missing.Fault() != GroupRoleRoleMissing {
			t.Errorf("role %q: fault %q", role, missing.Fault())
		}
	}
	marked := base
	marked.IssuerDID = "did:key:́"
	if marked.Fault() != GroupRoleIssuerNotDIDKey {
		t.Error("a mark after did:key: is not a character of its own")
	}
}

// The Unicode tables the text rules need: Go's are 15.0, and so must be x/text's.
func TestGroupUnicodeTablesAre15(t *testing.T) {
	if unicode.Version != "15.0.0" || norm.Version != "15.0.0" {
		t.Fatalf("unicode %s, norm %s: the text rules are stated over Unicode 15.0", unicode.Version, norm.Version)
	}
	// U+1FADC (16.0) is refused; U+1FAE8 (15.0) is not.
	if !hasUnprintableInDisplayText("x \U0001FADC") || hasUnprintableInDisplayText("x \U0001FAE8") {
		t.Error("age rule")
	}
}

// The fallback normalizer agrees with x/text wherever x/text inserts nothing,
// and does not insert U+034F into a long run of marks.
func TestGroupNFKCWithoutStreamSafeInsertion(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		text := string(r)
		if got, want := string(composeNFKC(text)), norm.NFKC.String(text); got != want {
			t.Fatalf("U+%04X: %q, x/text %q", r, got, want)
		}
	}
	for _, text := range []string{"Åpen ﬁre", "각", "ệ", "ậ", "ΟΔΟΣ", "℡ ㎒",
		"क़", "\U0001D15E\U0001D165", "q̣̇"} {
		if got, want := string(composeNFKC(text)), norm.NFKC.String(text); got != want {
			t.Errorf("%q: %q, x/text %q", text, got, want)
		}
	}
	long := "a" + strings.Repeat("̖", 31) + "́"
	if got, want := nfkc(long), "á"+strings.Repeat("̖", 31); got != want {
		t.Errorf("long run: %+q", got)
	}
	if strings.Contains(FoldGroupDisplayName("x"+strings.Repeat("́", 119)), cgj) {
		t.Error("U+034F in a folded name")
	}
}

// The rule line of the proposal in the approved v2 image
// gruppe-forslag-*-v2.png: «Krever alle eiere, det er bare deg nå. Ingen har
// godkjent ennå.»
func TestGroupProposalRuleLineOfTheApprovedV2Image(t *testing.T) {
	worded, err := ValidateGroupMessageTable(map[string]string{
		"requires.all":                "alle eiere",
		"requires.all-only-you":       "alle eiere, det er bare deg nå",
		"proposal.rule":               "Krever {requires}. {approved} har godkjent.",
		"proposal.rule.none-approved": "Krever {requires}. Ingen har godkjent ennå.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := worded.Sentence("proposal.rule.none-approved", map[string]string{"requires": worded.Sentence("requires.all-only-you", nil)}); got != "Krever alle eiere, det er bare deg nå. Ingen har godkjent ennå." {
		t.Errorf("none approved %q", got)
	}
	if got := worded.Sentence("proposal.rule", map[string]string{"requires": "alle eiere", "approved": "1"}); got != "Krever alle eiere. 1 har godkjent." {
		t.Errorf("one approved %q", got)
	}
	// A group worded before the two codes keeps its own words for them.
	older, err := ValidateGroupMessageTable(map[string]string{
		"requires.all":  "alle eiere",
		"proposal.rule": "{rule}: krever {requires}. {approved} har godkjent.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := older.Sentence("requires.all-only-you", nil); got != "alle eiere" {
		t.Errorf("older only-you %q", got)
	}
	if got := older.Sentence("proposal.rule.none-approved", map[string]string{"rule": "R", "requires": "én eier", "approved": "0"}); got != "R: krever én eier. 0 har godkjent." {
		t.Errorf("older none approved %q", got)
	}
	neutral := GroupMessageTable{}
	if got := neutral.Sentence("proposal.rule.none-approved", map[string]string{"rule": "Change policy or owners", "requires": neutral.Sentence("requires.all-only-you", nil)}); got != "Change policy or owners: needs all owners, which is only you now. Nobody has approved yet." {
		t.Errorf("neutral %q", got)
	}
	for sentences, refused := range map[string]bool{
		"proposal.rule|{rule}: {approved} approved.":                true,
		"proposal.rule.none-approved|{rule}: nobody yet.":           true,
		"proposal.rule.none-approved|Needs {requires}. {approved}.": true,
		"proposal.rule|Needs {requires}. {approved} approved.":      false,
	} {
		parts := strings.SplitN(sentences, "|", 2)
		_, err := ValidateGroupMessageTable(map[string]string{parts[0]: parts[1]})
		if (err != nil) != refused {
			t.Errorf("%s: err %v", sentences, err)
		}
	}
}
