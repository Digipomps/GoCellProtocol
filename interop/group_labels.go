// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// Iteration 6, localized-labels. Mirrors GroupLabels.swift.
//
// What a person sees for a role, an action class, an ownership agreement
// template or a signed summary is a label, looked up by an id or a code.
// Role labels are in the group's role catalogue; action, template and
// summary labels ship as data (group-labels.v1.json, a byte copy of
// CellProtocol fixtures/interop/v1/group-labels.v1.json). A label is looked
// up as ResolveText does it; a label shown from another language than the
// one asked for is reported as a gap, and when no language has one a neutral
// placeholder with a fingerprint of the id is shown. A label never decides
// anything.

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

//go:embed group-labels.v1.json
var groupLabelsJSON []byte

// GroupLabelsJSON is the shipped label file, byte for byte.
func GroupLabelsJSON() []byte { return append([]byte{}, groupLabelsJSON...) }

const (
	GroupLabelsSchema    = "haven.localization-catalog.v1"
	GroupLabelsNamespace = "haven.group-labels"
	// GroupLabelLocaleNeutral is the language of CellBase's own message
	// table, and what a group that names no language is shown in.
	GroupLabelLocaleNeutral       = "en-US"
	GroupLabelLocaleMaximumLength = 35
)

// IsValidGroupLabelLocale is GroupLabelLocale.isValid: two or three ASCII
// letters, then any number of "-" and one to eight ASCII letters or digits.
func IsValidGroupLabelLocale(tag string) bool {
	if len(tag) > GroupLabelLocaleMaximumLength {
		return false
	}
	letter := func(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
	digit := func(b byte) bool { return b >= '0' && b <= '9' }
	parts := strings.Split(tag, "-")
	if len(parts[0]) < 2 || len(parts[0]) > 3 {
		return false
	}
	for i := 0; i < len(parts[0]); i++ {
		if !letter(parts[0][i]) {
			return false
		}
	}
	for _, part := range parts[1:] {
		if len(part) < 1 || len(part) > 8 {
			return false
		}
		for i := 0; i < len(part); i++ {
			if !letter(part[i]) && !digit(part[i]) {
				return false
			}
		}
	}
	return true
}

// Gap kinds.
const (
	GroupGapRole      = "role"
	GroupGapAction    = "action"
	GroupGapTemplate  = "template"
	GroupGapAdmission = "admission"
	GroupGapMessage   = "message"
)

// GroupLabelGap is a label shown from another language than the one asked
// for (ShownLocale set), or not at all (ShownLocale nil).
type GroupLabelGap struct {
	Kind        string
	ID          string
	Locale      string
	ShownLocale *string
}

func (g GroupLabelGap) equal(other GroupLabelGap) bool {
	return g.Kind == other.Kind && g.ID == other.ID && g.Locale == other.Locale && sameOptionalString(g.ShownLocale, other.ShownLocale)
}

// GroupLabel is a label as shown, with its gap if any.
type GroupLabel struct {
	Text string
	Gap  *GroupLabelGap
}

// GroupLabels holds key -> language tag -> text.
type GroupLabels struct {
	Messages map[string]map[string]string
}

// ShippedGroupLabels are the labels this build ships. Empty when the data
// cannot be read, which a test rules out.
var ShippedGroupLabels = func() GroupLabels {
	labels, err := ParseGroupLabels(groupLabelsJSON)
	if err != nil {
		return GroupLabels{Messages: map[string]map[string]string{}}
	}
	return labels
}()

// ParseGroupLabels reads a label file in the haven.localization-catalog.v1
// envelope. Translations under a key that is not a language tag are left out.
func ParseGroupLabels(data []byte) (GroupLabels, error) {
	var catalog struct {
		Schema    string `json:"schema"`
		Namespace string `json:"namespace"`
		Messages  map[string]struct {
			Translations map[string]struct {
				Value string `json:"value"`
			} `json:"translations"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		return GroupLabels{}, err
	}
	if catalog.Schema != GroupLabelsSchema || catalog.Namespace != GroupLabelsNamespace {
		return GroupLabels{}, fmt.Errorf("interop: not the group labels")
	}
	out := GroupLabels{Messages: map[string]map[string]string{}}
	for key, message := range catalog.Messages {
		values := map[string]string{}
		for locale, translation := range message.Translations {
			if IsValidGroupLabelLocale(locale) {
				values[locale] = translation.Value
			}
		}
		out.Messages[key] = values
	}
	return out, nil
}

type resolvedLabel struct {
	text, shownLocale string
	isGap             bool
}

func resolveLabel(values map[string]string, locale string) (resolvedLabel, bool) {
	resolved, ok := ResolveText(values, locale)
	if !ok {
		return resolvedLabel{}, false
	}
	requested, _ := NormalizedLocale(locale)
	return resolvedLabel{resolved.Value, resolved.ResolvedLocale, resolved.ResolvedLocale != requested}, true
}

func (l GroupLabels) message(key, locale string) (resolvedLabel, bool) {
	return resolveLabel(l.Messages[key], locale)
}

// Sentence is the text for key with each {name} replaced once; a key no
// language has gives the key itself, and a gap.
func (l GroupLabels) Sentence(key string, values map[string]string, locale string, gaps *[]GroupLabelGap) string {
	found, ok := l.message(key, locale)
	if !ok {
		*gaps = append(*gaps, GroupLabelGap{Kind: GroupGapMessage, ID: key, Locale: locale})
		return key
	}
	if found.isGap {
		shown := found.shownLocale
		*gaps = append(*gaps, GroupLabelGap{Kind: GroupGapMessage, ID: key, Locale: locale, ShownLocale: &shown})
	}
	return fillLabel(found.text, values)
}

// fillLabel is GroupLabels.fill: "{name}" with a value is replaced, one
// without is kept, a "{" with no "}" after it ends the scan.
func fillLabel(pattern string, values map[string]string) string {
	var out strings.Builder
	rest := pattern
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			break
		}
		out.WriteString(rest[:open])
		closeAt := strings.IndexByte(rest[open+1:], '}')
		if closeAt < 0 {
			out.WriteString(rest[open:])
			return out.String()
		}
		name := rest[open+1 : open+1+closeAt]
		if value, ok := values[name]; ok {
			out.WriteString(value)
		} else {
			out.WriteString(rest[open : open+2+closeAt])
		}
		rest = rest[open+2+closeAt:]
	}
	out.WriteString(rest)
	return out.String()
}

// GroupLabelFingerprint is GroupLabels.fingerprint: the first three bytes of
// SHA-256 in hex, as "7f3a·c2".
func GroupLabelFingerprint(text string) string {
	sum := sha256.Sum256([]byte(text))
	digits := hex.EncodeToString(sum[:3])
	return digits[:4] + "·" + digits[4:]
}

func (l GroupLabels) placeholder(unknownKey, id, locale string, gaps *[]GroupLabelGap) string {
	return l.Sentence("label.placeholder", map[string]string{
		"name":        l.Sentence(unknownKey, nil, locale, gaps),
		"fingerprint": GroupLabelFingerprint(id),
	}, locale, gaps)
}

func (l GroupLabels) label(key, kind, id, unknownKey, locale string) GroupLabel {
	if found, ok := l.message(key, locale); ok {
		label := GroupLabel{Text: found.text}
		if found.isGap {
			shown := found.shownLocale
			label.Gap = &GroupLabelGap{Kind: kind, ID: id, Locale: locale, ShownLocale: &shown}
		}
		return label
	}
	var gaps []GroupLabelGap
	text := l.placeholder(unknownKey, id, locale, &gaps)
	return GroupLabel{Text: text, Gap: &GroupLabelGap{Kind: kind, ID: id, Locale: locale}}
}

// ActionName is the name of an action class.
func (l GroupLabels) ActionName(actionClass, locale string) GroupLabel {
	return l.label("action."+actionClass, GroupGapAction, actionClass, "action.unknown", locale)
}

// TemplateName is the name of an ownership agreement template, by its id.
func (l GroupLabels) TemplateName(templateID, locale string) GroupLabel {
	return l.label("template."+templateID, GroupGapTemplate, templateID, "template.unknown", locale)
}

// AdmissionName is how a member was admitted, by admittedVia. An unknown
// route is named as one, not with a fingerprint.
func (l GroupLabels) AdmissionName(admittedVia, locale string) GroupLabel {
	found := l.label("admitted-via."+admittedVia, GroupGapAdmission, admittedVia, "admitted-via.unknown", locale)
	if found.Gap != nil && found.Gap.ShownLocale == nil {
		var gaps []GroupLabelGap
		return GroupLabel{Text: l.Sentence("admitted-via.unknown", nil, locale, &gaps), Gap: found.Gap}
	}
	return found
}

// RoleName is the name of a role: its label in the catalogue; when it has
// none, the name of its place in policy (owner, moderator, member role),
// read from the policy's fields, never from the id; otherwise a placeholder.
func (l GroupLabels) RoleName(roleID string, catalogue GroupRoleCatalogue, policy *GovernancePolicy, locale string) GroupLabel {
	gapFor := func(found resolvedLabel) *GroupLabelGap {
		if !found.isGap {
			return nil
		}
		shown := found.shownLocale
		return &GroupLabelGap{Kind: GroupGapRole, ID: roleID, Locale: locale, ShownLocale: &shown}
	}
	if role, ok := catalogue.Role(roleID); ok {
		if found, ok := resolveLabel(role.Labels, locale); ok {
			return GroupLabel{Text: found.text, Gap: gapFor(found)}
		}
	}
	if policy != nil {
		place := ""
		switch {
		case roleID == policy.OwnerRoleID:
			place = "role.owner"
		case contains(policy.ModeratorRoleIDs(), roleID):
			place = "role.moderator"
		case policy.MemberRoleID != nil && roleID == *policy.MemberRoleID:
			place = "role.member"
		}
		if place != "" {
			if found, ok := l.message(place, locale); ok {
				return GroupLabel{Text: found.text, Gap: gapFor(found)}
			}
		}
	}
	var gaps []GroupLabelGap
	text := l.placeholder("role.unknown", roleID, locale, &gaps)
	return GroupLabel{Text: text, Gap: &GroupLabelGap{Kind: GroupGapRole, ID: roleID, Locale: locale}}
}

// identityName is an identity as named in names, or by its suffix. With
// withSuffix, a named identity is said with its suffix too (Swift
// identityName(withSuffix:)). The suffix is the last four characters of the
// identity's did:key, whichever id a summary keys it by: keys maps a uuid to
// the DID of the key the group has for it.
func (l GroupLabels) identityName(id string, names map[string]string, keys map[string]string, locale string, withSuffix bool, gaps *[]GroupLabelGap) string {
	key := id
	if did, ok := keys[id]; ok {
		key = did
	}
	suffix := IdentitySuffix(key)
	name := names[id]
	if name == "" {
		name = names[key]
	}
	if name != "" {
		if withSuffix {
			return l.Sentence("identity.named", map[string]string{"name": name, "suffix": suffix}, locale, gaps)
		}
		return name
	}
	return l.Sentence("identity.short", map[string]string{"suffix": suffix}, locale, gaps)
}

// IdentitySuffix is the suffix an identity is shown by: the last four
// characters of id, which is its did:key wherever the group has its key
// (Swift GroupLabels.identitySuffix).
func IdentitySuffix(id string) string { return lastCharacters(id, 4) }

// IdentityKeys maps the uuid of every member of policies to the did:key of
// their key (Swift GroupLabels.identityKeys): a summary that names people by
// uuid shows them by the suffix of their key, as a role summary that names
// them by DID does.
func IdentityKeys(policies ...*GovernancePolicy) map[string]string {
	keys := map[string]string{}
	for _, policy := range policies {
		if policy == nil {
			continue
		}
		for _, member := range policy.Members {
			if _, seen := keys[member.Identity.UUID]; seen {
				continue
			}
			if did, err := DIDKey(member.Identity); err == nil {
				keys[member.Identity.UUID] = did
			}
		}
	}
	return keys
}

// lastCharacters is Swift's String.suffix(n), counted in scalars here: ids
// are ASCII.
func lastCharacters(text string, n int) string {
	runes := []rune(text)
	if len(runes) <= n {
		return text
	}
	return string(runes[len(runes)-n:])
}

func (l GroupLabels) date(iso, timeZoneID, locale string, gaps *[]GroupLabelGap) string {
	moment, ok := groupDate(iso)
	if !ok {
		return iso
	}
	zone, err := time.LoadLocation(timeZoneID)
	if err != nil {
		zone = time.UTC
	}
	return formatDatePattern(moment.In(zone), l.Sentence("format.date", nil, locale, gaps))
}

// formatDatePattern is DateFormatter (en_US_POSIX) for the letters a date
// pattern may hold: y, M, d, H, m; anything else is written as is.
func formatDatePattern(moment time.Time, pattern string) string {
	var out strings.Builder
	runes := []rune(pattern)
	for i := 0; i < len(runes); {
		r := runes[i]
		j := i
		for j < len(runes) && runes[j] == r {
			j++
		}
		count := j - i
		var value int
		switch r {
		case 'y':
			value = moment.Year()
			if count == 2 {
				value %= 100
			}
		case 'M':
			value = int(moment.Month())
		case 'd':
			value = moment.Day()
		case 'H':
			value = moment.Hour()
		case 'm':
			value = moment.Minute()
		default:
			out.WriteString(string(runes[i:j]))
			i = j
			continue
		}
		out.WriteString(fmt.Sprintf("%0*d", count, value))
		i = j
	}
	return out.String()
}

// ---- Summary text ----------------------------------------------------------------------

// GroupSummaryCredential is what one revoked credential was.
type GroupSummaryCredential struct {
	RoleID string
	Holder string
}

// GroupSummaryContext is what a summary is shown with. It only names.
type GroupSummaryContext struct {
	Locale      string
	Catalogue   GroupRoleCatalogue
	Policy      *GovernancePolicy
	NextPolicy  *GovernancePolicy
	Names       map[string]string
	Credentials map[string]GroupSummaryCredential
	TimeZoneID  string
	// PreviousCatalogue, for a catalogue proposal: the catalogue in force,
	// so that a role that keeps its id and changes its label is said to
	// change.
	PreviousCatalogue *GroupRoleCatalogue
	// Now is when it is shown (ISO 8601), so that a date that is today is
	// said as today. Empty: every date is said as a date.
	Now string
	// Journal is for a line in the group's journal rather than for an
	// approver: names without their identity suffix, no dates on what an
	// amendment grants, and no line saying which version becomes which.
	Journal bool
}

// GroupSummaryText is a signed summary as an approver reads it.
type GroupSummaryText struct {
	// Code is nil for a summary this build cannot read.
	Code        *string
	Text        string
	Fingerprint string
	Display     string
	Gaps        []GroupLabelGap
}

// Render is GroupLabels.render: the summary an approver signs over, as text
// in context.Locale, with the fingerprint of the signed summary.
func (l GroupLabels) Render(payloadSummary string, context GroupSummaryContext) GroupSummaryText {
	locale := context.Locale
	var gaps []GroupLabelGap
	fingerprint := GroupLabelFingerprint(payloadSummary)
	var parts []string
	summary, readable := DecodeOrganizationSummary(payloadSummary)
	separator := l.Sentence("separator.list", nil, locale, &gaps)

	role := func(id string, policy *GovernancePolicy) string {
		found := l.RoleName(id, context.Catalogue, policy, locale)
		if found.Gap != nil {
			gaps = append(gaps, *found.Gap)
		}
		return found.Text
	}
	keys := IdentityKeys(context.Policy, context.NextPolicy)
	name := func(id string) string {
		return l.identityName(id, context.Names, keys, locale, !context.Journal, &gaps)
	}
	say := func(key string, values map[string]string) {
		parts = append(parts, l.Sentence(key, values, locale, &gaps))
	}
	text := func(name string) string {
		if value, ok := summary.TextArg(name); ok {
			return value
		}
		return "?"
	}
	join := func(items []string) string { return strings.Join(items, separator) }

	code := ""
	if readable {
		code = summary.Code
	}
	switch code {
	case SummaryRoleIssue:
		values := map[string]string{
			"group":  text("group"),
			"holder": name(text("holder")),
			"role":   role(text("role"), context.Policy),
		}
		values["validUntil"] = l.date(text("validUntil"), context.TimeZoneID, locale, &gaps)
		key := "summary.role-issue"
		if via, ok := summary.TextArg("admittedVia"); ok {
			found := l.AdmissionName(via, locale)
			if found.Gap != nil {
				gaps = append(gaps, *found.Gap)
			}
			values["admittedVia"] = found.Text
			key = "summary.member-admit"
		}
		if cohort, ok := summary.TextArg("cohort"); ok {
			values["cohort"] = cohort
			key += "-cohort"
		}
		say(key, values)
	case SummaryRoleRevoke:
		var credentials []string
		for _, id := range summary.ListArg("credentials") {
			if known, ok := context.Credentials[id]; ok {
				values := map[string]string{"role": role(known.RoleID, context.Policy)}
				values["holder"] = name(known.Holder)
				credentials = append(credentials, l.Sentence("summary.credential", values, locale, &gaps))
				continue
			}
			credentials = append(credentials, l.Sentence("credential.short", map[string]string{"suffix": lastCharacters(id, 4)}, locale, &gaps))
		}
		// One credential is said as the role it was; more as a count.
		key := "summary.role-revoke"
		if text("count") == "1" {
			key = "summary.role-revoke-one"
		}
		say(key, map[string]string{
			"group": text("group"), "count": text("count"), "credentials": join(credentials), "sequence": text("sequence"),
		})
	case SummaryStatusListGenesis:
		say("summary.status-list-genesis", nil)
	case SummaryPolicyAmend:
		date := func(iso string) string { return l.date(iso, context.TimeZoneID, locale, &gaps) }
		l.renderAmendment(summary, context, separator, role, name, date, say, func(gap GroupLabelGap) { gaps = append(gaps, gap) })
	case SummaryCatalogue:
		version := text("version")
		var roles []string
		for _, id := range summary.ListArg("roles") {
			roles = append(roles, role(id, context.Policy))
		}
		say("summary.catalogue", map[string]string{"version": version, "roles": join(roles)})
		if previous := context.PreviousCatalogue; previous != nil && !previous.Open {
			for _, id := range summary.ListArg("roles") {
				old, found := previous.Role(id)
				if !found {
					continue
				}
				if _, proposed := context.Catalogue.Role(id); !proposed {
					continue
				}
				before := l.RoleName(id, GroupRoleCatalogue{Roles: []GroupRole{old}}, nil, locale)
				after := l.RoleName(id, context.Catalogue, nil, locale)
				if before.Text == after.Text {
					continue
				}
				if before.Gap != nil {
					gaps = append(gaps, *before.Gap)
				}
				if after.Gap != nil {
					gaps = append(gaps, *after.Gap)
				}
				say("summary.catalogue-relabel", map[string]string{
					"from": before.Text, "to": after.Text, "fingerprint": GroupLabelFingerprint(id),
				})
			}
		}
	case SummaryCatalogueOpen:
		say("summary.catalogue-open", map[string]string{"version": text("version")})
	default:
		gaps = append(gaps, GroupLabelGap{Kind: GroupGapMessage, ID: "summary", Locale: locale})
		say("summary.unknown", nil)
	}
	body := strings.Join(parts, " ")
	reference := l.Sentence("summary.reference", map[string]string{"fingerprint": fingerprint}, locale, &gaps)
	var unique []GroupLabelGap
	for _, gap := range gaps {
		seen := false
		for _, kept := range unique {
			if kept.equal(gap) {
				seen = true
				break
			}
		}
		if !seen {
			unique = append(unique, gap)
		}
	}
	out := GroupSummaryText{Text: body, Fingerprint: fingerprint, Display: body + " " + reference, Gaps: unique}
	if readable {
		readCode := summary.Code
		out.Code = &readCode
	}
	return out
}

func (l GroupLabels) renderAmendment(summary OrganizationSummary, context GroupSummaryContext, separator string,
	role func(string, *GovernancePolicy) string, name func(string) string, date func(string) string,
	say func(string, map[string]string), note func(GroupLabelGap)) {
	locale := context.Locale
	after := context.NextPolicy
	if after == nil {
		after = context.Policy
	}
	text := func(key string) string {
		if value, ok := summary.TextArg(key); ok {
			return value
		}
		return "?"
	}
	type grouped struct {
		role string
		ids  []string
	}
	// "<roleID> <uuid>" pairs, said once per role, in the order first seen.
	byRole := func(pairs []string) []grouped {
		var out []grouped
		for _, pair := range pairs {
			space := strings.IndexByte(pair, ' ')
			if space < 0 {
				continue
			}
			roleID, id := pair[:space], pair[space+1:]
			if roleID == "" || id == "" {
				// Swift's split omits empty pieces, so the pair has fewer than two.
				pieces := strings.FieldsFunc(pair, func(r rune) bool { return r == ' ' })
				if len(pieces) < 2 {
					continue
				}
				roleID = pieces[0]
				id = strings.TrimLeft(pair, " ")[len(roleID):]
				id = strings.TrimLeft(id, " ")
			}
			found := false
			for i := range out {
				if out[i].role == roleID {
					out[i].ids = append(out[i].ids, id)
					found = true
					break
				}
			}
			if !found {
				out = append(out, grouped{roleID, []string{id}})
			}
		}
		return out
	}
	names := func(ids []string) string {
		shown := make([]string, len(ids))
		for i, id := range ids {
			shown[i] = name(id)
		}
		return strings.Join(shown, separator)
	}
	// Who gets a role is said first, with the day they get it from when all
	// of them get it from the same day, and that day as today when it is the
	// day the summary is shown. A member's validFrom is when the change was
	// proposed; nobody gets a role before the vault signs it, so a day
	// already past is said as the day the summary is shown (the later of
	// validFrom and now).
	today, hasToday := "", context.Now != ""
	if hasToday {
		today = date(context.Now)
	}
	shownAt, hasShownAt := groupDate(context.Now)
	since := func(validFrom string) string {
		if at, ok := groupDate(validFrom); ok && hasShownAt && hasToday && at.Before(shownAt) {
			return date(context.Now)
		}
		return date(validFrom)
	}
	for _, entry := range byRole(summary.ListArg("granted")) {
		values := map[string]string{"names": names(entry.ids)}
		values["role"] = role(entry.role, after)
		key := "summary.policy.role-granted"
		// The distinct days; "" stands for a member the proposed policy does
		// not have.
		days := map[string]bool{}
		for _, id := range entry.ids {
			day := ""
			if context.NextPolicy != nil {
				for _, member := range context.NextPolicy.Members {
					if member.Identity.UUID == id {
						day = "\x00" + since(member.ValidFrom)
						break
					}
				}
			}
			days[day] = true
		}
		if !context.Journal && len(days) == 1 {
			for day := range days {
				if day != "" {
					shown := day[1:]
					if hasToday && shown == today {
						key = "summary.policy.role-granted-today"
					} else {
						key = "summary.policy.role-granted-from"
						values["date"] = shown
					}
				}
			}
		}
		say(key, values)
	}
	for _, entry := range byRole(summary.ListArg("withdrawn")) {
		values := map[string]string{"names": names(entry.ids)}
		values["role"] = role(entry.role, context.Policy)
		say("summary.policy.role-withdrawn", values)
	}
	if !context.Journal {
		say("summary.policy-amend", map[string]string{"from": text("from"), "to": text("to")})
	}
	if changed := summary.ListArg("membersChanged"); len(changed) > 0 {
		say("summary.policy.members-changed", map[string]string{"names": names(changed)})
	}
	if rule, ok := summary.TextArg("membershipRule"); ok {
		switch rule {
		case "added":
			say("summary.policy.membership-rule-added", nil)
		case "removed":
			say("summary.policy.membership-rule-removed", nil)
		case "changed":
			say("summary.policy.membership-rule-changed", nil)
		}
	}
	if actions := summary.ListArg("actions"); len(actions) > 0 {
		var shown []string
		for _, action := range actions {
			found := l.ActionName(action, locale)
			if found.Gap != nil {
				note(*found.Gap)
			}
			if !contains(shown, found.Text) {
				shown = append(shown, found.Text)
			}
		}
		say("summary.policy.rules-changed", map[string]string{"actions": strings.Join(shown, separator)})
	}
	if rule, ok := summary.TextArg("amendmentRuleID"); ok {
		say("summary.policy.amendment-rule", map[string]string{"fingerprint": GroupLabelFingerprint(rule)})
	}
	if owner, ok := summary.TextArg("ownerRoleID"); ok {
		say("summary.policy.owner-role", map[string]string{"role": role(owner, after)})
	}
	if member, ok := summary.TextArg("memberRoleID"); ok {
		if member == "" {
			say("summary.policy.member-role-removed", nil)
		} else {
			say("summary.policy.member-role", map[string]string{"role": role(member, after)})
		}
	}
	if template, ok := summary.TextArg("template"); ok {
		found := l.TemplateName(template, locale)
		if found.Gap != nil {
			note(*found.Gap)
		}
		say("summary.policy.template", map[string]string{"template": found.Text})
	}
	if added := summary.ListArg("rolesAdded"); len(added) > 0 {
		shown := make([]string, len(added))
		for i, id := range added {
			shown[i] = role(id, after)
		}
		say("summary.policy.roles-added", map[string]string{"roles": strings.Join(shown, separator)})
	}
	if removed := summary.ListArg("rolesRemoved"); len(removed) > 0 {
		shown := make([]string, len(removed))
		for i, id := range removed {
			shown[i] = role(id, context.Policy)
		}
		say("summary.policy.roles-removed", map[string]string{"roles": strings.Join(shown, separator)})
	}
}
