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
	GroupMessageRuleRoles          = "rule.roles"
	GroupMessageRuleGovernance     = "rule.governance"
	GroupMessageDateFormat         = "format.date"
	GroupMessageDayMonthFormat     = "format.day-month"
	GroupMessageDayMonthTimeFormat = "format.day-month-time"
	GroupMessageDetailSeparator    = "separator.details"
	GroupMessageNameSeparator      = "separator.names"
	GroupMessageValidUntilHint     = "new-role.valid-until.placeholder"
	GroupSurfaceOwner              = "owner"
	GroupSurfaceNewRole            = "new-role"
	groupMessageTemplatePrefix     = "agreement.template."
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
	"policy.label":                        {"version", "date"},
	"owner.since":                         {"date"},
	"role.valid-until":                    {"date"},
	"proposal.expires":                    {"date"},
	"role.given-by":                       {"names"},
	"identity.short":                      {"suffix"},
	"proposal.title.policy-amend-version": {"version"},
	"proposal.rule":                       {"rule", "requires", "approved"},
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
	"catalogue.summary":                   {"roles"},
	"roles.count.many":                    {"count"},
	"roles.count.with-revoked":            {"active", "count"},
}

// GroupMessagePlaceholders is the sorted names a sentence for code may use as `{name}`.
func GroupMessagePlaceholders(code string) []string {
	out := append([]string{}, groupMessagePlaceholders[code]...)
	sort.Strings(out)
	return out
}

// GroupMessageRequiredPlaceholders is every placeholder, except the group's
// own name in the two previews and the two surface titles.
func GroupMessageRequiredPlaceholders(code string) []string {
	all := GroupMessagePlaceholders(code)
	switch code {
	case "new-role.preview", "new-role.preview-cohort", "owner.title", "new-role.title":
		out := all[:0:0]
		for _, name := range all {
			if name != "group" {
				out = append(out, name)
			}
		}
		return out
	}
	return all
}

// GroupMessageSurface is the owner surface a code is shown on, or "".
func GroupMessageSurface(code string) string {
	switch {
	case strings.HasPrefix(code, "owner.") && code != "owner.since":
		return GroupSurfaceOwner
	case code == "new-role.title" || code == "new-role.recipient" || code == "new-role.recipient.placeholder" ||
		code == "new-role.role" || code == "new-role.role.placeholder" || code == "new-role.cohort" ||
		code == "new-role.cohort.placeholder" || code == "new-role.valid-until" || code == GroupMessageValidUntilHint ||
		code == "new-role.preview.heading" || code == "new-role.submit" || code == "new-role.cancel":
		return GroupSurfaceNewRole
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

// GroupRuleMessageCode is the code that names one of the two agreement rules.
func GroupRuleMessageCode(ruleID string) (string, bool) {
	switch ruleID {
	case RolesRuleID:
		return GroupMessageRuleRoles, true
	case GovernanceRuleID:
		return GroupMessageRuleGovernance, true
	}
	return "", false
}

// GroupTemplateMessageCode is the label code of an ownership agreement template.
func GroupTemplateMessageCode(templateID string) (string, bool) {
	code := groupMessageTemplatePrefix + templateID
	return code, IsGroupMessageCode(code)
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
	return GroupMessageNeutralEnglish(code)
}

// RuleName is what a surface calls the rule ruleID.
func (t GroupMessageTable) RuleName(ruleID string) string {
	if code, ok := GroupRuleMessageCode(ruleID); ok {
		return t.Sentence(code, nil)
	}
	return ruleID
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
	{Code: "agreement.template.roles-one-governance-all", NeutralEnglish: "Roles: one owner · Governance: all owners"},
	{Code: "agreement.template.all-two", NeutralEnglish: "Everything needs two owners"},
	{Code: "agreement.template.one-alone", NeutralEnglish: "One owner alone for everything"},
	{Code: "agreement.template.two-of-three", NeutralEnglish: "Two of three owners for everything"},
	{Code: "requires.one", NeutralEnglish: "one owner"},
	{Code: "requires.two", NeutralEnglish: "two owners"},
	{Code: "requires.three", NeutralEnglish: "three owners"},
	{Code: "requires.count", NeutralEnglish: "{count} owners"},
	{Code: "requires.all", NeutralEnglish: "all owners"},
	{Code: "requires.unknown", NeutralEnglish: "unknown"},
	{Code: "policy.label", NeutralEnglish: "Policy v{version} · since {date}"},
	{Code: "owner.since", NeutralEnglish: "owner since {date}"},
	{Code: "action.role", NeutralEnglish: "Give or revoke a role"},
	{Code: "action.owner", NeutralEnglish: "Add or remove an owner"},
	{Code: "action.agreement", NeutralEnglish: "Change the ownership agreement"},
	{Code: "role.valid-until", NeutralEnglish: "valid until {date}"},
	{Code: "role.given-by", NeutralEnglish: "given by {names}"},
	{Code: "identity.short", NeutralEnglish: "identity …{suffix}"},
	{Code: "holder.unknown", NeutralEnglish: "unknown"},
	{Code: "role.status.active", NeutralEnglish: "active"},
	{Code: "role.status.revoked", NeutralEnglish: "revoked"},
	{Code: "roles.count.one", NeutralEnglish: "1 active"},
	{Code: "roles.count.many", NeutralEnglish: "{count} active"},
	{Code: "roles.count.with-revoked", NeutralEnglish: "{active}, {count} revoked"},
	{Code: "proposal.title.role-issue", NeutralEnglish: "Give role"},
	{Code: "proposal.title.role-revoke", NeutralEnglish: "Revoke role"},
	{Code: "proposal.title.policy-amend", NeutralEnglish: "Change policy"},
	{Code: "proposal.title.policy-amend-version", NeutralEnglish: "Change policy (v{version})"},
	{Code: "proposal.title.role-catalogue", NeutralEnglish: "Change role catalogue"},
	{Code: "proposal.expires", NeutralEnglish: "Expires {date}."},
	{Code: "proposal.rule", NeutralEnglish: "Rule \"{rule}\" needs {requires}. {approved} approved."},
	{Code: "rule.roles", NeutralEnglish: "roles"},
	{Code: "rule.governance", NeutralEnglish: "governance"},
	{Code: "catalogue.summary", NeutralEnglish: "Role catalogue: {roles}"},
	{Code: "catalogue.summary-open", NeutralEnglish: "Role catalogue: any role"},
	{Code: "journal.created", NeutralEnglish: "Proposal: {summary}"},
	{Code: "journal.approved", NeutralEnglish: "Approved by {actor}: {summary}"},
	{Code: "journal.rejected", NeutralEnglish: "Rejected by {actor}: {summary}"},
	{Code: "journal.expired", NeutralEnglish: "Expired: {summary}"},
	{Code: "journal.failed", NeutralEnglish: "Not signed: {summary}"},
	{Code: "recipient.not-found", NeutralEnglish: "No recipient found for this reference."},
	{Code: "recipient.resolved", NeutralEnglish: "{label} (identity …{suffix})"},
	{Code: "new-role.preview", NeutralEnglish: "{group} confirms that {who} is {role}, valid until {date}. The credential can be revoked."},
	{Code: "new-role.preview-cohort", NeutralEnglish: "{group} confirms that {who} is {role} in the cohort {cohort}, valid until {date}. The credential can be revoked."},
	{Code: "new-role.rule", NeutralEnglish: "Rule \"{rule}\" needs {requires}. You approve with a passkey, and the vault signs."},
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
	{Code: "new-role.recipient", NeutralEnglish: "Recipient (invitation code or identity)"},
	{Code: "new-role.recipient.placeholder", NeutralEnglish: "e.g. K7QX-2M"},
	{Code: "new-role.role", NeutralEnglish: "Role"},
	{Code: "new-role.role.placeholder", NeutralEnglish: "Choose a role"},
	{Code: "new-role.cohort", NeutralEnglish: "Cohort"},
	{Code: "new-role.cohort.placeholder", NeutralEnglish: "Choose a cohort"},
	{Code: "new-role.valid-until", NeutralEnglish: "Valid until"},
	{Code: "new-role.valid-until.placeholder", NeutralEnglish: "yyyy-mm-dd"},
	{Code: "new-role.preview.heading", NeutralEnglish: "What the group signs"},
	{Code: "new-role.submit", NeutralEnglish: "Approve and give role"},
	{Code: "new-role.cancel", NeutralEnglish: "Cancel"},
}
