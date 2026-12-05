// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// The sentences a group cell can say and the words of its owner surface, and
// the per-group table that words them. Mirrors GroupMessages.swift.

import (
	"sort"
	"strings"
	"unicode"
)

// GroupMessageTableError reason codes.
const (
	GroupUnknownMessageCode = "unknown_message_code"
	GroupEmptySentence      = "empty_sentence"
	GroupSentenceTooLong    = "sentence_too_long"
	GroupUnprintableChar    = "unprintable_character"
	GroupUnknownPlaceholder = "unknown_placeholder"
	GroupInvalidDatePattern = "invalid_date_pattern"
	GroupMissingPlaceholder = "missing_placeholder"
	GroupSentenceTooShort   = "sentence_too_short"
)

const (
	GroupMaximumSentenceLength  = 400
	GroupMaximumSeparatorLength = 8
	GroupMinimumKeyNoteLetters  = 8

	GroupMessageKeyNoteSoftware    = "key.note.software"
	GroupMessageDateFormat         = "format.date"
	GroupMessageDayMonthFormat     = "format.day-month"
	GroupMessageDayMonthTimeFormat = "format.day-month-time"
	GroupMessageDetailSeparator    = "separator.details"
	GroupMessageNameSeparator      = "separator.names"
	GroupMessageValidUntilHint     = "new-role.valid-until.placeholder"
	GroupSurfaceOwner              = "owner"
	GroupSurfaceNewRole            = "new-role"
	// GroupSurfaceMyRoles is the holder's surface «Mine roller».
	GroupSurfaceMyRoles = "my-roles"
)

type groupMessageCodeInfo struct {
	Code           string
	NeutralEnglish string
}

// GroupMessageCodes is every code, in the order Swift declares them.
func GroupMessageCodes() []string {
	out := make([]string, len(groupMessageCodeList))
	for i, info := range groupMessageCodeList {
		out[i] = info.Code
	}
	return out
}

var groupMessageCodeIndex = func() map[string]groupMessageCodeInfo {
	index := map[string]groupMessageCodeInfo{}
	for _, info := range groupMessageCodeList {
		index[info.Code] = info
	}
	return index
}()

// IsGroupMessageCode is GroupMessageCode(rawValue:) != nil.
func IsGroupMessageCode(code string) bool { _, ok := groupMessageCodeIndex[code]; return ok }

// GroupMessageNeutralEnglish is the sentence CellBase ships for code.
func GroupMessageNeutralEnglish(code string) string {
	return groupMessageCodeIndex[code].NeutralEnglish
}

var groupMessagePlaceholders = map[string][]string{
	"requires.count":                      {"count"},
	"requires.moderator-count":            {"count"},
	"requires.both":                       {"first", "second"},
	"requires.either":                     {"first", "second"},
	"policy.label":                        {"version", "date"},
	"owner.since":                         {"date"},
	"role.valid-until":                    {"date"},
	"proposal.expires":                    {"date"},
	"role.given-by":                       {"names"},
	"identity.short":                      {"suffix"},
	"proposal.title.policy-amend-version": {"version"},
	"proposal.rule":                       {"rule", "requires", "approved"},
	"proposal.rule.none-approved":         {"rule", "requires"},
	"journal.created":                     {"summary"},
	"journal.expired":                     {"summary"},
	"journal.failed":                      {"summary"},
	"journal.approved":                    {"actor", "summary"},
	"journal.rejected":                    {"actor", "summary"},
	"recipient.resolved":                  {"label", "suffix"},
	"new-role.preview":                    {"group", "who", "role", "date"},
	"new-role.preview-cohort":             {"group", "who", "role", "cohort", "date"},
	"owner.title":                         {"group"},
	"new-role.title":                      {"group"},
	"new-role.rule":                       {"rule", "requires"},
	"roles.count.many":                    {"count"},
	"roles.count.with-revoked":            {"active", "count"},
	"role.status.revoked-on":              {"date"},
	"role.revoked-by":                     {"names"},
	"proposal.title.owner-add":            {"names", "version"},
	"proposal.title.owner-remove":         {"names", "version"},
	"proposal.title.agreement":            {"template", "version"},
	"journal.genesis":                     {"version", "names"},
	"journal.genesis-one-owner":           {"version", "name"},
	"journal.role-issued":                 {"role", "holder", "names"},
	"journal.role-revoked":                {"role", "holder", "names"},
	"journal.policy-amended":              {"version", "changes", "names"},
	"journal.signed":                      {"summary", "names"},
	"recipient.resolved-accepted":         {"label", "suffix"},
	"recipient.resolved-unnamed":          {"suffix"},
	"recipient.resolved-unnamed-accepted": {"suffix"},
	"my-role.issuer":                      {"group", "names"},
	"my-role.issuer-revoked":              {"group", "names"},
	"my-role.validity":                    {"date"},
	"my-role.validity-revoked":            {"date"},
	"my-role.validity-cohort":             {"cohort", "date"},
	"my-role.validity-revoked-cohort":     {"cohort", "date"},
	"my-role.revoked-note":                {"group", "role", "date"},
}

// GroupMessagePlaceholders is the sorted names a sentence for code may use as `{name}`.
func GroupMessagePlaceholders(code string) []string {
	out := append([]string{}, groupMessagePlaceholders[code]...)
	sort.Strings(out)
	return out
}

// GroupMessageRequiredPlaceholders is every placeholder, except the group's
// own name in the two previews and the two surface titles, and the action
// class's name on a proposal's rule line, which stands under its title.
func GroupMessageRequiredPlaceholders(code string) []string {
	all := GroupMessagePlaceholders(code)
	optional := ""
	switch code {
	case "new-role.preview", "new-role.preview-cohort", "owner.title", "new-role.title", "my-role.issuer",
		"my-role.issuer-revoked", "my-role.revoked-note":
		optional = "group"
	case "proposal.rule", "proposal.rule.none-approved":
		optional = "rule"
	default:
		return all
	}
	out := all[:0:0]
	for _, name := range all {
		if name != optional {
			out = append(out, name)
		}
	}
	return out
}

// GroupMessageUnwordedFallsBackTo is the code whose words a group's table
// uses for code when it words that and not code, or "".
func GroupMessageUnwordedFallsBackTo(code string) string {
	switch code {
	case "requires.all-only-you":
		return "requires.all"
	case "proposal.rule.none-approved":
		return "proposal.rule"
	case "role.status.revoked-on":
		return "role.status.revoked"
	case "proposal.title.owner-add", "proposal.title.owner-remove", "proposal.title.agreement":
		return "proposal.title.policy-amend-version"
	case "journal.genesis-one-owner":
		return "journal.genesis"
	case "recipient.resolved-accepted":
		return "recipient.resolved"
	case "recipient.resolved-unnamed":
		return "identity.short"
	case "recipient.resolved-unnamed-accepted":
		return "recipient.resolved-unnamed"
	}
	return ""
}

// GroupMessageSurface is the surface a code is shown on, or "".
func GroupMessageSurface(code string) string {
	switch {
	case strings.HasPrefix(code, "owner.") && code != "owner.since":
		return GroupSurfaceOwner
	case code == "new-role.title" || code == "new-role.recipient" || code == "new-role.recipient.placeholder" ||
		code == "new-role.role" || code == "new-role.role.placeholder" || code == "new-role.cohort" ||
		code == "new-role.cohort.placeholder" || code == "new-role.valid-until" || code == GroupMessageValidUntilHint ||
		code == "new-role.preview.heading" || code == "new-role.submit" || code == "new-role.cancel":
		return GroupSurfaceNewRole
	case code == "my-roles.title" || code == "my-roles.about" || code == "my-roles.revoked.heading":
		return GroupSurfaceMyRoles
	}
	return ""
}

func isGroupDatePattern(code string) bool {
	return code == GroupMessageDateFormat || code == GroupMessageDayMonthFormat || code == GroupMessageDayMonthTimeFormat
}

func isGroupSeparator(code string) bool {
	return code == GroupMessageDetailSeparator || code == GroupMessageNameSeparator
}

// GroupMessageKind is "date-pattern", "separator" or "sentence".
func GroupMessageKind(code string) string {
	switch {
	case isGroupDatePattern(code):
		return "date-pattern"
	case isGroupSeparator(code):
		return "separator"
	}
	return "sentence"
}

// GroupMessageTable holds what one group words differently.
type GroupMessageTable struct {
	Sentences map[string]string
}

// ValidateGroupMessageTable is GroupMessageTable(validating:). Keys are
// checked in sorted order, so a table with several faults always names the same one.
func ValidateGroupMessageTable(sentences map[string]string) (GroupMessageTable, error) {
	keys := make([]string, 0, len(sentences))
	for key := range sentences {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	checked := map[string]string{}
	for _, key := range keys {
		if !IsGroupMessageCode(key) {
			return GroupMessageTable{}, fail(GroupUnknownMessageCode)
		}
		if err := validateGroupSentence(sentences[key], key); err != nil {
			return GroupMessageTable{}, err
		}
		checked[key] = sentences[key]
	}
	return GroupMessageTable{Sentences: checked}, nil
}

// Pattern is the pattern for code with its placeholders still in it.
func (t GroupMessageTable) Pattern(code string) string {
	if own, ok := t.Sentences[code]; ok {
		return own
	}
	if code == GroupMessageValidUntilHint {
		return strings.ToLower(t.Pattern(GroupMessageDateFormat))
	}
	if wider := GroupMessageUnwordedFallsBackTo(code); wider != "" {
		if _, ok := t.Sentences[wider]; ok {
			return t.Pattern(wider)
		}
	}
	return GroupMessageNeutralEnglish(code)
}

// Sentence replaces each `{name}` once; a value is never read as a pattern.
func (t GroupMessageTable) Sentence(code string, values map[string]string) string {
	var out strings.Builder
	for _, part := range groupSentenceParts(t.Pattern(code)) {
		if part.kind == partPlaceholder {
			out.WriteString(values[part.text])
		} else {
			out.WriteString(part.text)
		}
	}
	return out.String()
}

const (
	partText = iota
	partPlaceholder
	partStray
)

type sentencePart struct {
	kind int
	text string
}

func groupSentenceParts(pattern string) []sentencePart {
	var parts []sentencePart
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			parts = append(parts, sentencePart{partText, text.String()})
			text.Reset()
		}
	}
	rest := pattern
	for {
		open := strings.IndexAny(rest, "{}")
		if open < 0 {
			break
		}
		text.WriteString(rest[:open])
		after := rest[open+1:]
		if rest[open] == '{' {
			if closeAt := strings.IndexAny(after, "{}"); closeAt > 0 && after[closeAt] == '}' {
				flush()
				parts = append(parts, sentencePart{partPlaceholder, after[:closeAt]})
				rest = after[closeAt+1:]
				continue
			}
		}
		flush()
		parts = append(parts, sentencePart{partStray, rest[open : open+1]})
		rest = after
	}
	text.WriteString(rest)
	flush()
	return parts
}

// isAlphabetic is the Unicode Alphabetic property.
func isAlphabetic(r rune) bool {
	return unicode.In(r, unicode.L, unicode.Nl, unicode.Other_Alphabetic)
}

func validateGroupSentence(sentence, code string) error {
	if isGroupSeparator(code) {
		switch {
		case sentence == "":
			return fail(GroupEmptySentence, code)
		case groupTextLength(sentence) > GroupMaximumSeparatorLength:
			return fail(GroupSentenceTooLong, code)
		case hasUnprintable(sentence):
			return fail(GroupUnprintableChar, code)
		case strings.ContainsAny(sentence, "{}"):
			return fail(GroupUnknownPlaceholder, code)
		}
		return nil
	}
	if trimWhite(sentence) == "" {
		return fail(GroupEmptySentence, code)
	}
	if groupTextLength(sentence) > GroupMaximumSentenceLength {
		return fail(GroupSentenceTooLong, code)
	}
	if hasUnprintableInDisplayText(sentence) {
		return fail(GroupUnprintableChar, code)
	}
	if isGroupDatePattern(code) {
		allowed, needed := "dMy.-/ ", "dM"
		if code == GroupMessageDayMonthTimeFormat {
			allowed, needed = "dMy.-/ Hm:", "dMHm"
		}
		for _, r := range sentence {
			if !strings.ContainsRune(allowed, r) {
				return fail(GroupInvalidDatePattern, code)
			}
		}
		for _, r := range needed {
			if !strings.ContainsRune(sentence, r) {
				return fail(GroupInvalidDatePattern, code)
			}
		}
		return nil
	}
	allowed := map[string]bool{}
	for _, name := range groupMessagePlaceholders[code] {
		allowed[name] = true
	}
	used := map[string]bool{}
	for _, part := range groupSentenceParts(sentence) {
		switch part.kind {
		case partPlaceholder:
			if !allowed[part.text] {
				return fail(GroupUnknownPlaceholder, code)
			}
			used[part.text] = true
		case partStray:
			return fail(GroupUnknownPlaceholder, code)
		}
	}
	for _, name := range GroupMessageRequiredPlaceholders(code) {
		if !used[name] {
			return fail(GroupMissingPlaceholder, code)
		}
	}
	if code == GroupMessageKeyNoteSoftware {
		letters := 0
		for _, r := range sentence {
			if isAlphabetic(r) {
				letters++
			}
		}
		if letters < GroupMinimumKeyNoteLetters {
			return fail(GroupSentenceTooShort, code)
		}
	}
	return nil
}

var groupMessageCodeList = []groupMessageCodeInfo{
	{Code: "key.note.software", NeutralEnglish: "Test key: the group key is held in software on this node."},
	{Code: "requires.one", NeutralEnglish: "one owner"},
	{Code: "requires.two", NeutralEnglish: "two owners"},
	{Code: "requires.three", NeutralEnglish: "three owners"},
	{Code: "requires.count", NeutralEnglish: "{count} owners"},
	{Code: "requires.all", NeutralEnglish: "all owners"},
	{Code: "requires.all-only-you", NeutralEnglish: "all owners, which is only you now"},
	{Code: "requires.unknown", NeutralEnglish: "unknown"},
	{Code: "requires.moderator-one", NeutralEnglish: "one moderator"},
	{Code: "requires.moderator-count", NeutralEnglish: "{count} moderators"},
	{Code: "requires.both", NeutralEnglish: "{first} and {second}"},
	{Code: "requires.either", NeutralEnglish: "{first}, or {second}"},
	{Code: "policy.label", NeutralEnglish: "Policy v{version} · since {date}"},
	{Code: "owner.since", NeutralEnglish: "owner since {date}"},
	{Code: "role.valid-until", NeutralEnglish: "valid until {date}"},
	{Code: "role.given-by", NeutralEnglish: "given by {names}"},
	{Code: "identity.short", NeutralEnglish: "identity …{suffix}"},
	{Code: "holder.unknown", NeutralEnglish: "unknown"},
	{Code: "role.status.active", NeutralEnglish: "active"},
	{Code: "role.status.revoked", NeutralEnglish: "revoked"},
	{Code: "role.status.revoked-on", NeutralEnglish: "revoked {date}"},
	{Code: "role.revoked-by", NeutralEnglish: "revoked by {names}"},
	{Code: "roles.count.one", NeutralEnglish: "1 active"},
	{Code: "roles.count.many", NeutralEnglish: "{count} active"},
	{Code: "roles.count.with-revoked", NeutralEnglish: "{active}, {count} revoked"},
	{Code: "proposal.title.role-issue", NeutralEnglish: "Give role"},
	{Code: "proposal.title.role-revoke", NeutralEnglish: "Revoke role"},
	{Code: "proposal.title.policy-amend", NeutralEnglish: "Change policy"},
	{Code: "proposal.title.policy-amend-version", NeutralEnglish: "Change policy (v{version})"},
	{Code: "proposal.title.role-catalogue", NeutralEnglish: "Change role catalogue"},
	{Code: "proposal.title.membership-admit", NeutralEnglish: "Admit member"},
	{Code: "proposal.title.membership-revoke", NeutralEnglish: "Remove member"},
	{Code: "proposal.title.owner-add", NeutralEnglish: "Add {names} as owner (policy v{version})"},
	{Code: "proposal.title.owner-remove", NeutralEnglish: "Remove {names} as owner (policy v{version})"},
	{Code: "proposal.title.agreement", NeutralEnglish: "Switch the ownership agreement to “{template}” (policy v{version})"},
	{Code: "proposal.expires", NeutralEnglish: "Expires {date}."},
	{Code: "proposal.rule", NeutralEnglish: "{rule}: needs {requires}. {approved} approved."},
	{Code: "proposal.rule.none-approved", NeutralEnglish: "{rule}: needs {requires}. Nobody has approved yet."},
	{Code: "journal.created", NeutralEnglish: "Proposal: {summary}"},
	{Code: "journal.approved", NeutralEnglish: "Approved by {actor}: {summary}"},
	{Code: "journal.rejected", NeutralEnglish: "Rejected by {actor}: {summary}"},
	{Code: "journal.expired", NeutralEnglish: "Expired: {summary}"},
	{Code: "journal.failed", NeutralEnglish: "Not signed: {summary}"},
	{Code: "journal.genesis", NeutralEnglish: "Group created with policy v{version} (owners {names})"},
	{Code: "journal.genesis-one-owner", NeutralEnglish: "Group created with policy v{version} ({name} the only owner)"},
	{Code: "journal.role-issued", NeutralEnglish: "Role “{role}” given to {holder}, approved by {names}"},
	{Code: "journal.role-revoked", NeutralEnglish: "Role “{role}” revoked for {holder}, approved by {names}"},
	{Code: "journal.policy-amended", NeutralEnglish: "Policy v{version}: {changes} Approved by {names}."},
	{Code: "journal.signed", NeutralEnglish: "{summary} Approved by {names}."},
	{Code: "recipient.not-found", NeutralEnglish: "No recipient found for this reference."},
	{Code: "recipient.resolved", NeutralEnglish: "{label} (identity …{suffix})"},
	{Code: "recipient.resolved-accepted", NeutralEnglish: "{label} (identity …{suffix}), has accepted the invitation"},
	{Code: "recipient.resolved-unnamed", NeutralEnglish: "identity …{suffix}"},
	{Code: "recipient.resolved-unnamed-accepted", NeutralEnglish: "identity …{suffix}, has accepted the invitation"},
	{Code: "new-role.preview", NeutralEnglish: "{group} confirms that {who} is {role}, valid until {date}. The credential can be revoked."},
	{Code: "new-role.preview-cohort", NeutralEnglish: "{group} confirms that {who} is {role} in the cohort {cohort}, valid until {date}. The credential can be revoked."},
	{Code: "new-role.rule", NeutralEnglish: "{rule}: needs {requires}. You approve with a passkey, and the vault signs."},
	{Code: "format.date", NeutralEnglish: "yyyy-MM-dd"},
	{Code: "format.day-month", NeutralEnglish: "MM-dd"},
	{Code: "format.day-month-time", NeutralEnglish: "MM-dd HH:mm"},
	{Code: "separator.details", NeutralEnglish: " · "},
	{Code: "separator.names", NeutralEnglish: ", "},
	{Code: "owner.title", NeutralEnglish: "{group}"},
	{Code: "owner.about", NeutralEnglish: "The owners of this group decide together what the group signs."},
	{Code: "owner.pending.heading", NeutralEnglish: "Awaiting approval"},
	{Code: "owner.pending.approve", NeutralEnglish: "Approve with passkey"},
	{Code: "owner.pending.reject", NeutralEnglish: "Reject"},
	{Code: "owner.owners.heading", NeutralEnglish: "Owners"},
	{Code: "owner.owners.propose", NeutralEnglish: "Propose a new owner"},
	{Code: "owner.agreement.heading", NeutralEnglish: "Ownership agreement"},
	{Code: "owner.agreement.switch", NeutralEnglish: "Switch to another agreement"},
	{Code: "owner.agreement.choose", NeutralEnglish: "Choose a template"},
	{Code: "owner.agreement.propose", NeutralEnglish: "Propose change"},
	{Code: "owner.agreement.note", NeutralEnglish: "A change becomes a new policy version and must be approved under the governance rule."},
	{Code: "owner.roles.heading", NeutralEnglish: "Issued roles"},
	{Code: "owner.roles.revoke", NeutralEnglish: "Revoke"},
	{Code: "owner.roles.new", NeutralEnglish: "Give role"},
	{Code: "owner.journal.heading", NeutralEnglish: "Journal"},
	{Code: "new-role.title", NeutralEnglish: "Give a role in {group}"},
	{Code: "new-role.recipient", NeutralEnglish: "Recipient (identity)"},
	{Code: "new-role.recipient.placeholder", NeutralEnglish: "Identity id"},
	{Code: "new-role.role", NeutralEnglish: "Role"},
	{Code: "new-role.role.placeholder", NeutralEnglish: "Choose a role"},
	{Code: "new-role.cohort", NeutralEnglish: "Cohort"},
	{Code: "new-role.cohort.placeholder", NeutralEnglish: "Choose a cohort"},
	{Code: "new-role.valid-until", NeutralEnglish: "Valid until"},
	{Code: "new-role.valid-until.placeholder", NeutralEnglish: "yyyy-mm-dd"},
	{Code: "new-role.preview.heading", NeutralEnglish: "What the group signs"},
	{Code: "new-role.submit", NeutralEnglish: "Approve and give role"},
	{Code: "new-role.cancel", NeutralEnglish: "Cancel"},
	{Code: "my-role.status.valid", NeutralEnglish: "valid"},
	{Code: "my-role.issuer", NeutralEnglish: "Issued by {group}, approved by {names}"},
	{Code: "my-role.issuer-revoked", NeutralEnglish: "Issued by {group}, revoked by {names}"},
	{Code: "my-role.validity", NeutralEnglish: "Valid until {date}"},
	{Code: "my-role.validity-cohort", NeutralEnglish: "Cohort {cohort} · valid until {date}"},
	{Code: "my-role.validity-revoked", NeutralEnglish: "Was valid until {date}"},
	{Code: "my-role.validity-revoked-cohort", NeutralEnglish: "Cohort {cohort} · was valid until {date}"},
	{Code: "my-role.revoked-note", NeutralEnglish: "{group} revoked the role “{role}” on {date}. Cells that required it no longer let you in. Ask one of the owners if this is wrong."},
	{Code: "my-roles.title", NeutralEnglish: "My roles"},
	{Code: "my-roles.about", NeutralEnglish: "Roles are proofs other cells can check. They give no access to your data."},
	{Code: "my-roles.revoked.heading", NeutralEnglish: "The role has been revoked"},
}
