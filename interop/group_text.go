// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// The group entity (CellBase/Organization/GroupEntity, CellProtocol 37f1d37):
// the two values that name a group (its anchor and the names of its two
// cells) and the rules every text of a group is held to. Mirrors
// GroupAnchor.swift.

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// GroupNameError reason codes.
const (
	GroupInvalidAnchor    = "invalid_anchor"
	GroupInvalidCellName  = "invalid_cell_name"
	GroupCellNamesCollide = "cell_names_collide"
	GroupReservedCellName = "reserved_cell_name"
)

const (
	GroupAnchorPrefix           = "entity:"
	GroupRuntimeSlugPrefix      = "g-"
	GroupCustodianContextSuffix = ":custodian"
	groupSlugMinimum            = 3
	groupSlugMaximum            = 48
	groupCellNameMinimum        = 3
	groupCellNameMaximum        = 64
	GroupDerivedGroupPrefix     = "Group-"
	GroupDerivedVaultPrefix     = "GroupVault-"
	// GroupDirectoryCellName is the node's group directory cell.
	GroupDirectoryCellName = "Groups"
)

// GroupAnchor is `entity:<slug>`, the slug 3 to 48 of a-z, 0-9 and `-`,
// starting and ending with a letter or digit.
type GroupAnchor struct{ ID string }

// ParseGroupAnchor is GroupAnchor(validating:).
func ParseGroupAnchor(id string) (GroupAnchor, error) {
	if !strings.HasPrefix(id, GroupAnchorPrefix) || !IsValidGroupSlug(id[len(GroupAnchorPrefix):]) {
		return GroupAnchor{}, fail(GroupInvalidAnchor)
	}
	return GroupAnchor{ID: id}, nil
}

// GroupAnchorFromSlug is GroupAnchor(slug:).
func GroupAnchorFromSlug(slug string) (GroupAnchor, error) {
	return ParseGroupAnchor(GroupAnchorPrefix + slug)
}

func isLowercaseLetterOrDigit(r rune) bool { return (r >= 'a' && r <= 'z') || isASCIIDigit(r) }
func isASCIILetter(r rune) bool            { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }
func isASCIIDigit(r rune) bool             { return r >= '0' && r <= '9' }

// IsValidGroupSlug is GroupAnchor.isValidSlug.
func IsValidGroupSlug(slug string) bool {
	runes := []rune(slug)
	if len(runes) < groupSlugMinimum || len(runes) > groupSlugMaximum ||
		!isLowercaseLetterOrDigit(runes[0]) || !isLowercaseLetterOrDigit(runes[len(runes)-1]) {
		return false
	}
	for _, r := range runes {
		if !isLowercaseLetterOrDigit(r) && r != '-' {
			return false
		}
	}
	return true
}

func (a GroupAnchor) Slug() string { return strings.TrimPrefix(a.ID, GroupAnchorPrefix) }

// IsRuntimeCreated is true for an anchor in the range reserved for groups created at runtime.
func (a GroupAnchor) IsRuntimeCreated() bool {
	return strings.HasPrefix(a.Slug(), GroupRuntimeSlugPrefix)
}

// OwnerContext is the identity context of the identity that owns both cells.
func (a GroupAnchor) OwnerContext() string { return a.ID }

// CustodianContext is the identity context of the key the vault signs with.
func (a GroupAnchor) CustodianContext() string { return a.ID + GroupCustodianContextSuffix }

// GroupNames are the names of a group's two cells.
type GroupNames struct {
	Group string `wire:"group"`
	Vault string `wire:"vault"`
}

func (*GroupNames) ExcludedFromSignature() []string { return nil }

// DerivedGroupNames is GroupNames(derivedFrom:).
func DerivedGroupNames(anchor GroupAnchor) GroupNames {
	return GroupNames{Group: GroupDerivedGroupPrefix + anchor.Slug(), Vault: GroupDerivedVaultPrefix + anchor.Slug()}
}

// ValidateGroupNames is GroupNames(validatingGroup:vault:).
func ValidateGroupNames(group, vault string) (GroupNames, error) {
	if !IsValidGroupCellName(group) || !IsValidGroupCellName(vault) {
		return GroupNames{}, fail(GroupInvalidCellName)
	}
	if FoldedCellName(group) == FoldedCellName(vault) {
		return GroupNames{}, fail(GroupCellNamesCollide)
	}
	if isReservedCellName(group) || isReservedCellName(vault) {
		return GroupNames{}, fail(GroupReservedCellName)
	}
	return GroupNames{Group: group, Vault: vault}, nil
}

func isReservedCellName(name string) bool {
	return FoldedCellName(name) == FoldedCellName(GroupDirectoryCellName)
}

// IsValidGroupCellName: 3 to 64 ASCII characters, a letter first, then letters, digits, `-` or `_`.
func IsValidGroupCellName(name string) bool {
	runes := []rune(name)
	if len(runes) < groupCellNameMinimum || len(runes) > groupCellNameMaximum || !isASCIILetter(runes[0]) {
		return false
	}
	for _, r := range runes {
		if !isASCIILetter(r) && !isASCIIDigit(r) && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// FoldedCellName is the form two cell names are compared in. Names are ASCII.
func FoldedCellName(name string) string { return strings.ToLower(name) }

// GroupCellEndpoint is `cell:///<name>`.
func GroupCellEndpoint(name string) string { return "cell:///" + name }

func (n GroupNames) GroupEndpoint() string { return GroupCellEndpoint(n.Group) }
func (n GroupNames) VaultEndpoint() string { return GroupCellEndpoint(n.Vault) }

// FoldedNames is both names, folded.
func (n GroupNames) FoldedNames() []string {
	return []string{FoldedCellName(n.Group), FoldedCellName(n.Vault)}
}

// ---- Text rules (GroupNameRules) --------------------------------------------------

// GroupMaximumUnicodeAge: a scalar assigned after Unicode 15.0 is refused.
// Go's unicode tables are 15.0.0 (Go 1.21 to 1.25); group_test.go checks it.
const GroupMaximumUnicodeAge = "15.0"

// GroupJoiners: zero width non-joiner, zero width joiner, emoji variation selector.
var GroupJoiners = []rune{0x200C, 0x200D, 0xFE0F}

// GroupInvisibleRanges: Default_Ignorable_Code_Point as of 15.0, and U+2800.
var GroupInvisibleRanges = [][2]rune{
	{0x00AD, 0x00AD}, {0x034F, 0x034F}, {0x061C, 0x061C}, {0x115F, 0x1160},
	{0x17B4, 0x17B5}, {0x180B, 0x180F}, {0x200B, 0x200F}, {0x202A, 0x202E},
	{0x2060, 0x206F}, {0x2800, 0x2800}, {0x3164, 0x3164}, {0xFE00, 0xFE0F},
	{0xFEFF, 0xFEFF}, {0xFFA0, 0xFFA0}, {0xFFF0, 0xFFF8}, {0x1BCA0, 0x1BCA3},
	{0x1D173, 0x1D17A}, {0xE0000, 0xE0FFF},
}

func isGroupJoiner(r rune) bool { return r == 0x200C || r == 0x200D || r == 0xFE0F }

// isWhite is Unicode White_Space: Swift's isWhitespace and Foundation's
// whitespacesAndNewlines are the same set.
func isWhite(r rune) bool { return unicode.Is(unicode.White_Space, r) }

func trimWhite(text string) string { return strings.TrimFunc(text, isWhite) }

// groupTextLength is the length every limit is stated in: Unicode scalars.
func groupTextLength(text string) int { return utf8.RuneCountInString(text) }

// isAssigned is false for Cn: a scalar no category of the 15.0 tables holds.
func isAssigned(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.C)
}

// isUnprintable is GroupNameRules.isUnprintable: Cc, Cf, Zl, Zp, Cs, Co, Cn,
// newer than 15.0, or listed as invisible.
func isUnprintable(r rune) bool {
	if !utf8.ValidRune(r) || !isAssigned(r) {
		return true
	}
	if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Cs, unicode.Co) {
		return true
	}
	for _, span := range GroupInvisibleRanges {
		if r >= span[0] && r <= span[1] {
			return true
		}
	}
	return false
}

// hasUnprintable is the rule for an identifier.
func hasUnprintable(text string) bool {
	for _, r := range text {
		if isUnprintable(r) {
			return true
		}
	}
	return !utf8.ValidString(text)
}

// hasUnprintableInDisplayText is the rule for text a person reads: a joiner
// is let through when it is not first, does not follow white space and does
// not follow itself.
func hasUnprintableInDisplayText(text string) bool {
	if !utf8.ValidString(text) {
		return true
	}
	previous := rune(-1)
	for _, r := range text {
		if isGroupJoiner(r) {
			if previous < 0 || previous == r || isWhite(previous) {
				return true
			}
		} else if isUnprintable(r) {
			return true
		}
		previous = r
	}
	return false
}

func mapFull(text string, full map[rune]string, simple func(rune) rune) string {
	var out strings.Builder
	for _, r := range text {
		if mapped, ok := full[r]; ok {
			out.WriteString(mapped)
		} else {
			out.WriteRune(simple(r))
		}
	}
	return out.String()
}

// FoldGroupDisplayName is GroupNameFolding.fold: NFKC, lower, upper, lower
// (full, context-free mappings), final sigma as sigma, NFKC, the joiners
// taken out, white space runs as one space, ends trimmed.
func FoldGroupDisplayName(displayName string) string {
	text := nfkc(displayName)
	text = mapFull(text, fullLowerMappings, unicode.ToLower)
	text = mapFull(text, fullUpperMappings, unicode.ToUpper)
	text = mapFull(text, fullLowerMappings, unicode.ToLower)
	text = strings.ReplaceAll(text, "ς", "σ")
	text = nfkc(text)
	var words []string
	var word strings.Builder
	for _, r := range text {
		if isGroupJoiner(r) {
			continue
		}
		if isWhite(r) {
			if word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
			}
			continue
		}
		word.WriteRune(r)
	}
	if word.Len() > 0 {
		words = append(words, word.String())
	}
	return strings.Join(words, " ")
}

// cgj is U+034F, which x/text's normalizer inserts after 30 non-starters in
// a row (the Stream-Safe Text Format). Swift and Python do not.
const cgj = "\u034F"

// nfkc is Unicode NFKC without the stream-safe insertion: x/text when it
// inserted nothing, else a full decompose, reorder and compose.
func nfkc(text string) string {
	fast := norm.NFKC.String(text)
	if strings.Count(fast, cgj) == strings.Count(text, cgj) {
		return fast
	}
	return string(composeNFKC(text))
}

func combiningClass(r rune) uint8 { return norm.NFD.PropertiesString(string(r)).CCC() }

// composeNFKC is UAX #15 NFKC over unbounded runs of combining marks.
func composeNFKC(text string) []rune {
	// Full compatibility decomposition, one scalar at a time (each is short).
	var runes []rune
	for _, r := range text {
		runes = append(runes, []rune(norm.NFKD.String(string(r)))...)
	}
	classes := make([]uint8, len(runes))
	for i, r := range runes {
		classes[i] = combiningClass(r)
	}
	// Canonical ordering: a stable sort of each run of non-starters by class.
	for start := 0; start < len(runes); {
		if classes[start] == 0 {
			start++
			continue
		}
		end := start
		for end < len(runes) && classes[end] != 0 {
			end++
		}
		run := runes[start:end]
		runClasses := classes[start:end]
		sort.Stable(byClass{run, runClasses})
		start = end
	}
	// Canonical composition.
	var out []rune
	var outClasses []uint8
	starter := -1
	for i, r := range runes {
		class := classes[i]
		if starter >= 0 {
			adjacent := len(out)-1 == starter
			last := outClasses[len(out)-1]
			if adjacent || (last != 0 && last < class) {
				if composite, ok := primaryComposite(out[starter], r); ok {
					out[starter] = composite
					continue
				}
			}
		}
		if class == 0 {
			starter = len(out)
		}
		out = append(out, r)
		outClasses = append(outClasses, class)
	}
	return out
}

type byClass struct {
	runes   []rune
	classes []uint8
}

func (b byClass) Len() int           { return len(b.runes) }
func (b byClass) Less(i, j int) bool { return b.classes[i] < b.classes[j] }
func (b byClass) Swap(i, j int) {
	b.runes[i], b.runes[j] = b.runes[j], b.runes[i]
	b.classes[i], b.classes[j] = b.classes[j], b.classes[i]
}

// primaryComposite is the composite of a starter (or the composite so far)
// and r, read from x/text's NFC of the pair, kept only when its canonical
// decomposition is exactly the pair's.
func primaryComposite(starter, r rune) (rune, bool) {
	pair := string(starter) + string(r)
	composed := []rune(norm.NFC.String(pair))
	if len(composed) != 1 || norm.NFD.String(string(composed[0])) != norm.NFD.String(string(starter))+string(r) {
		return 0, false
	}
	return composed[0], true
}

// GroupTextRulesDigest is textRules.tableSHA256Hex: one line per scalar text
// may hold, `<hex>;<fold scalars in hex>\n`, hashed.
func GroupTextRulesDigest() string {
	hasher := sha256.New()
	var line []byte
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		text := string(r)
		if hasUnprintableInDisplayText("a" + text) {
			continue
		}
		line = line[:0]
		line = strconv.AppendInt(line, int64(r), 16)
		line = append(line, ';')
		for i, f := range FoldGroupDisplayName(text) {
			if i > 0 {
				line = append(line, ' ')
			}
			line = strconv.AppendInt(line, int64(f), 16)
		}
		line = append(line, '\n')
		hasher.Write(line)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

// characterPrefix is Swift's String.hasPrefix followed by a character count
// above the prefix's: text starts with prefix, and what follows starts a new
// character (it does not begin with a mark or joiner that would extend the
// prefix's last character). Returns the rest.
func characterPrefix(text, prefix string) (string, bool) {
	if !strings.HasPrefix(text, prefix) {
		return "", false
	}
	rest := text[len(prefix):]
	if rest == "" {
		return "", true
	}
	first, _ := utf8.DecodeRuneInString(rest)
	if unicode.In(first, unicode.M, unicode.Other_Grapheme_Extend) || first == 0x200D {
		return "", false
	}
	return rest, true
}
