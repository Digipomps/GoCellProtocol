// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package cellprotocol

// Pure vault note rules, mirrored from Swift CellBase VaultNoteText and VaultArchive
// (PDD notathvelv WP6, test.hvelv.interop-fixtures). Every function must give the same
// answer as Swift for interop/fixtures/vault/vault_notebook_text.v1.json, copied
// unchanged from CellProtocol Tests/CellBaseTests/Fixtures/VaultNotebook/.

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	VaultWorkbenchPrefix     = "wb:"
	VaultTrashRetentionDays  = 30
	vaultDayMs               = int64(86_400_000)
	vaultUntitledFileName    = "Uten tittel"
	vaultForbiddenFileChars  = "/\\:*?\"<>|#^[]"
	vaultYAMLQuoteCharacters = ":#[]{},\"'&*!|>%@`"
)

type VaultWikiReference struct {
	Target  string
	Heading *string
	Alias   *string
	Start   int // byte offsets of the whole [[…]]
	End     int
}

func vaultTrimSpaces(text string) string { return strings.Trim(text, " \t\u00a0") }

type vaultSpan struct {
	start, end int
	inner      string
}

func vaultBracketSpans(text string) []vaultSpan {
	spans := []vaultSpan{}
	search := 0
	for {
		open := strings.Index(text[search:], "[[")
		if open < 0 {
			break
		}
		open += search
		closeAt := strings.Index(text[open+2:], "]]")
		if closeAt < 0 {
			break
		}
		closeAt += open + 2
		inner := text[open+2 : closeAt]
		if strings.Contains(inner, "\n") || strings.Contains(inner, "[[") {
			search = open + 2
			continue
		}
		spans = append(spans, vaultSpan{open, closeAt + 2, inner})
		search = closeAt + 2
	}
	return spans
}

func VaultWikiReferences(text string) []VaultWikiReference {
	result := []VaultWikiReference{}
	for _, span := range vaultBracketSpans(text) {
		body := span.inner
		var alias, heading *string
		if bar := strings.Index(body, "|"); bar >= 0 {
			a := vaultTrimSpaces(body[bar+1:])
			alias = &a
			body = body[:bar]
		}
		if hash := strings.Index(body, "#"); hash >= 0 {
			h := vaultTrimSpaces(body[hash+1:])
			heading = &h
			body = body[:hash]
		}
		target := vaultTrimSpaces(body)
		if target == "" {
			continue
		}
		result = append(result, VaultWikiReference{Target: target, Heading: heading, Alias: alias, Start: span.start, End: span.end})
	}
	return result
}

// VaultExternalTarget turns `wb:HD-0741` into `HD-0741`; "" for an ordinary note reference.
func VaultExternalTarget(target string) string {
	if !strings.HasPrefix(strings.ToLower(target), VaultWorkbenchPrefix) {
		return ""
	}
	return vaultTrimSpaces(target[len(VaultWorkbenchPrefix):])
}

func VaultNormalizedPath(raw string) string {
	parts := []string{}
	for _, part := range strings.Split(raw, "/") {
		trimmed := vaultTrimSpaces(part)
		if trimmed == "" || trimmed == "." || trimmed == ".." {
			continue
		}
		parts = append(parts, trimmed)
	}
	return strings.Join(parts, "/")
}

func VaultKey(text string) string { return strings.ToLower(vaultTrimSpaces(text)) }

func VaultKeys(title, path string) []string {
	t := VaultKey(title)
	p := VaultNormalizedPath(path)
	if p == "" {
		return []string{t}
	}
	return []string{t, VaultKey(p + "/" + vaultTrimSpaces(title))}
}

func VaultRewritingReferences(text string, oldKeys map[string]bool, newTarget string) string {
	refs := VaultWikiReferences(text)
	output := text
	for i := len(refs) - 1; i >= 0; i-- {
		ref := refs[i]
		if !oldKeys[VaultKey(ref.Target)] {
			continue
		}
		replacement := "[[" + newTarget
		if ref.Heading != nil && *ref.Heading != "" {
			replacement += "#" + *ref.Heading
		}
		if ref.Alias != nil && *ref.Alias != "" {
			replacement += "|" + *ref.Alias
		}
		replacement += "]]"
		output = output[:ref.Start] + replacement + output[ref.End:]
	}
	return output
}

// VaultTextOutsideLinks blanks every [[…]] with one space per character.
func VaultTextOutsideLinks(text string) string {
	output := text
	spans := vaultBracketSpans(text)
	for i := len(spans) - 1; i >= 0; i-- {
		span := spans[i]
		count := len([]rune(text[span.start:span.end]))
		output = output[:span.start] + strings.Repeat(" ", count) + output[span.end:]
	}
	return output
}

func vaultIsWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' }

func vaultIsTagChar(r rune) bool { return vaultIsWord(r) || r == '-' || r == '/' }

func vaultLowerRunes(runes []rune) []rune {
	out := make([]rune, len(runes))
	for i, r := range runes {
		out[i] = unicode.ToLower(r)
	}
	return out
}

func vaultIndexRunes(haystack, needle []rune, from int) int {
	for i := from; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// vaultFindWholePhrase returns the rune index of the first case-insensitive whole-phrase match, or -1.
func vaultFindWholePhrase(needle string, haystack []rune) int {
	lowered := vaultLowerRunes(haystack)
	wanted := vaultLowerRunes([]rune(needle))
	search := 0
	for {
		found := vaultIndexRunes(lowered, wanted, search)
		if found < 0 {
			return -1
		}
		end := found + len(wanted)
		beforeOK := found == 0 || !vaultIsWord(haystack[found-1])
		afterOK := end == len(haystack) || !vaultIsWord(haystack[end])
		if beforeOK && afterOK {
			return found
		}
		search = end
	}
}

// VaultMentionSnippet: first whole-phrase mention outside links with 40 characters of
// context, whitespace runs collapsed. ok=false when the title does not occur.
func VaultMentionSnippet(title, text string) (string, bool) {
	needle := vaultTrimSpaces(title)
	if len([]rune(needle)) < 3 {
		return "", false
	}
	haystack := []rune(VaultTextOutsideLinks(text))
	found := vaultFindWholePhrase(needle, haystack)
	if found < 0 {
		return "", false
	}
	end := found + len([]rune(needle))
	start := found - 40
	if start < 0 {
		start = 0
	}
	stop := end + 40
	if stop > len(haystack) {
		stop = len(haystack)
	}
	core := strings.Join(strings.FieldsFunc(string(haystack[start:stop]), func(r rune) bool { return r == ' ' || r == '\n' || r == '\t' }), " ")
	if start > 0 {
		core = "…" + core
	}
	if stop < len(haystack) {
		core += "…"
	}
	return core, true
}

func VaultLinkingFirstMention(title, text string) (string, bool) {
	needle := vaultTrimSpaces(title)
	if len([]rune(needle)) < 3 {
		return "", false
	}
	haystack := []rune(VaultTextOutsideLinks(text))
	found := vaultFindWholePhrase(needle, haystack)
	if found < 0 {
		return "", false
	}
	original := []rune(text)
	end := found + len([]rune(needle))
	wording := string(original[found:end])
	link := "[[" + needle + "]]"
	if wording != needle {
		link = "[[" + needle + "|" + wording + "]]"
	}
	return string(original[:found]) + link + string(original[end:]), true
}

func VaultInlineTags(text string) []string {
	plain := []rune(VaultTextOutsideLinks(text))
	tags := []string{}
	previous := '\n'
	index := 0
	for index < len(plain) {
		r := plain[index]
		if r == '#' && !vaultIsWord(previous) && previous != '#' {
			end := index + 1
			for end < len(plain) && vaultIsTagChar(plain[end]) {
				end++
			}
			tag := plain[index+1 : end]
			hasNonNumber := false
			for _, c := range tag {
				if !unicode.IsNumber(c) {
					hasNonNumber = true
					break
				}
			}
			if len(tag) > 0 && hasNonNumber {
				tags = append(tags, string(tag))
			}
			previous = plain[end-1]
			index = end
			continue
		}
		previous = r
		index++
	}
	return tags
}

// MARK: archive

type VaultArchiveFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type VaultImportedNote struct {
	ID      *string  `json:"id"`
	Title   string   `json:"title"`
	Path    string   `json:"path"`
	Content string   `json:"content"`
	Tags    []string `json:"tags"`
}

func VaultSafeFileName(title string) string {
	var b strings.Builder
	for _, r := range title {
		if strings.ContainsRune(vaultForbiddenFileChars, r) {
			b.WriteRune('-')
		} else {
			b.WriteRune(r)
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return vaultUntitledFileName
	}
	return cleaned
}

func vaultYAMLScalar(value string) string {
	needs := value == "" || strings.ContainsAny(value, vaultYAMLQuoteCharacters) || strings.HasPrefix(value, " ") || strings.HasSuffix(value, " ")
	if !needs {
		return value
	}
	return "\"" + strings.ReplaceAll(strings.ReplaceAll(value, "\\", "\\\\"), "\"", "\\\"") + "\""
}

func VaultMarkdown(note VaultNoteRecord, fileTitle string) string {
	lines := []string{"---", "id: " + vaultYAMLScalar(note.ID)}
	if fileTitle != "" && fileTitle != note.Title {
		lines = append(lines, "title: "+vaultYAMLScalar(note.Title))
	}
	if len(note.Tags) > 0 {
		quoted := make([]string, len(note.Tags))
		for i, tag := range note.Tags {
			quoted[i] = vaultYAMLScalar(tag)
		}
		lines = append(lines, "tags: ["+strings.Join(quoted, ", ")+"]")
	}
	lines = append(lines, "---")
	return strings.Join(lines, "\n") + "\n" + note.Content
}

func VaultExportFiles(notes []VaultNoteRecord) []VaultArchiveFile {
	sorted := append([]VaultNoteRecord(nil), notes...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		return a.ID < b.ID
	})
	used := map[string]bool{}
	files := []VaultArchiveFile{}
	for _, note := range sorted {
		folder := VaultNormalizedPath(note.Path)
		base := VaultSafeFileName(note.Title)
		name := base
		qualified := func(n string) string {
			if folder == "" {
				return n
			}
			return folder + "/" + n
		}
		for counter := 2; used[VaultKey(qualified(name))]; counter++ {
			name = fmt.Sprintf("%s (%d)", base, counter)
		}
		used[VaultKey(qualified(name))] = true
		files = append(files, VaultArchiveFile{Path: qualified(name) + ".md", Content: VaultMarkdown(note, name)})
	}
	return files
}

func vaultUnquote(value string) string {
	if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
		return value[1 : len(value)-1]
	}
	return value
}

func vaultUnquoteYAML(value string) string {
	if !(len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"') {
		return vaultUnquote(value)
	}
	var b strings.Builder
	escaped := false
	for _, r := range value[1 : len(value)-1] {
		switch {
		case escaped:
			b.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func vaultHasPrefixFold(text, prefix string) bool {
	return len(text) >= len(prefix) && strings.EqualFold(text[:len(prefix)], prefix)
}

// VaultSplitFrontMatter returns id, title (nil when absent), tags and the body.
func VaultSplitFrontMatter(content string) (*string, *string, []string, string) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(normalized, "---\n") {
		return nil, nil, []string{}, normalized
	}
	rest := normalized[4:]
	var yaml, body string
	if end := strings.Index(rest, "\n---\n"); end >= 0 {
		yaml, body = rest[:end], rest[end+5:]
	} else if strings.HasSuffix(rest, "\n---") {
		end := strings.LastIndex(rest, "\n---")
		yaml, body = rest[:end], rest[end+4:]
	} else {
		return nil, nil, []string{}, normalized
	}
	var id, title *string
	tags := []string{}
	kept := []string{}
	inList := false
	for _, line := range strings.Split(yaml, "\n") {
		trimmed := vaultTrimSpaces(line)
		if inList && strings.HasPrefix(trimmed, "- ") {
			tags = append(tags, vaultUnquote(trimmed[2:]))
			continue
		}
		inList = false
		switch {
		case vaultHasPrefixFold(trimmed, "id:"):
			if v := vaultUnquoteYAML(vaultTrimSpaces(trimmed[3:])); v != "" {
				id = &v
			} else {
				id = nil
			}
		case vaultHasPrefixFold(trimmed, "title:"):
			if v := vaultUnquoteYAML(vaultTrimSpaces(trimmed[6:])); v != "" {
				title = &v
			} else {
				title = nil
			}
		case vaultHasPrefixFold(trimmed, "tags:"):
			value := vaultTrimSpaces(trimmed[5:])
			if value == "" {
				inList = true
			} else {
				inner := value
				if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
					inner = value[1 : len(value)-1]
				}
				for _, part := range strings.Split(inner, ",") {
					tags = append(tags, vaultUnquote(vaultTrimSpaces(part)))
				}
			}
		case trimmed != "":
			kept = append(kept, line)
		}
	}
	if len(kept) > 0 {
		body = "---\n" + strings.Join(kept, "\n") + "\n---\n" + body
	}
	cleaned := []string{}
	for _, tag := range tags {
		tag = strings.TrimPrefix(tag, "#")
		if tag != "" {
			cleaned = append(cleaned, tag)
		}
	}
	return id, title, cleaned, body
}

func VaultImportedNoteFrom(file VaultArchiveFile) (VaultImportedNote, bool) {
	path := VaultNormalizedPath(file.Path)
	if !strings.HasSuffix(strings.ToLower(path), ".md") {
		return VaultImportedNote{}, false
	}
	components := strings.Split(path, "/")
	fileName := components[len(components)-1]
	components = components[:len(components)-1]
	fileTitle := vaultTrimSpaces(fileName[:len(fileName)-3])
	id, frontTitle, tags, body := VaultSplitFrontMatter(file.Content)
	title := fileTitle
	if frontTitle != nil {
		title = *frontTitle
	}
	title = vaultTrimSpaces(title)
	if title == "" {
		return VaultImportedNote{}, false
	}
	set := map[string]bool{}
	for _, tag := range tags {
		if t := vaultTrimSpaces(tag); t != "" {
			set[t] = true
		}
	}
	unique := mapKeysSorted(set)
	return VaultImportedNote{ID: id, Title: title, Path: strings.Join(components, "/"), Content: body, Tags: unique}, true
}

func mapKeysSorted(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// MARK: zip (stored, no compression), byte-identical to Swift VaultArchive.zip

func vaultDOSDateTime(epochSeconds int64) (uint16, uint16) {
	t := time.Unix(epochSeconds, 0).UTC()
	year := t.Year() - 1980
	if year < 0 {
		year = 0
	}
	dosTime := t.Hour()<<11 | t.Minute()<<5 | t.Second()/2
	dosDate := year<<9 | int(t.Month())<<5 | t.Day()
	return uint16(dosTime), uint16(dosDate)
}

func VaultZipStored(files []VaultArchiveFile, modifiedEpochSeconds int64) []byte {
	dosTime, dosDate := vaultDOSDateTime(modifiedEpochSeconds)
	var local, central bytes.Buffer
	le := binary.LittleEndian
	for _, file := range files {
		name := []byte(file.Path)
		data := []byte(file.Content)
		crc := crc32.ChecksumIEEE(data)
		offset := uint32(local.Len())
		for _, v := range []any{uint32(0x04034b50), uint16(20), uint16(0x0800), uint16(0), dosTime, dosDate, crc, uint32(len(data)), uint32(len(data)), uint16(len(name)), uint16(0)} {
			_ = binary.Write(&local, le, v)
		}
		local.Write(name)
		local.Write(data)
		for _, v := range []any{uint32(0x02014b50), uint16(20), uint16(20), uint16(0x0800), uint16(0), dosTime, dosDate, crc, uint32(len(data)), uint32(len(data)), uint16(len(name)), uint16(0), uint16(0), uint16(0), uint16(0), uint32(0), offset} {
			_ = binary.Write(&central, le, v)
		}
		central.Write(name)
	}
	centralOffset := uint32(local.Len())
	centralSize := uint32(central.Len())
	local.Write(central.Bytes())
	for _, v := range []any{uint32(0x06054b50), uint16(0), uint16(0), uint16(len(files)), uint16(len(files)), centralSize, centralOffset, uint16(0)} {
		_ = binary.Write(&local, le, v)
	}
	return local.Bytes()
}

func VaultUnzipStored(data []byte) ([]VaultArchiveFile, bool) {
	files := []VaultArchiveFile{}
	le := binary.LittleEndian
	at := 0
	for at+30 <= len(data) && le.Uint32(data[at:]) == 0x04034b50 {
		if le.Uint16(data[at+8:]) != 0 {
			return nil, false
		}
		size := int(le.Uint32(data[at+18:]))
		nameLen := int(le.Uint16(data[at+26:]))
		extraLen := int(le.Uint16(data[at+28:]))
		start := at + 30 + nameLen + extraLen
		if start+size > len(data) {
			return nil, false
		}
		files = append(files, VaultArchiveFile{Path: string(data[at+30 : at+30+nameLen]), Content: string(data[start : start+size])})
		at = start + size
	}
	return files, true
}

func VaultZipBase64(files []VaultArchiveFile, modifiedEpochSeconds int64) string {
	return base64.StdEncoding.EncodeToString(VaultZipStored(files, modifiedEpochSeconds))
}

// VaultUnzip reads any ordinary zip (stored or DEFLATE) like Swift VaultArchive.unzip: folders,
// __MACOSX/ and dot-file components are left out, a single shared top folder is dropped, and
// entries that are not UTF-8 come back with empty content.
func VaultUnzip(data []byte) ([]VaultArchiveFile, bool) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, false
	}
	type entry struct {
		name string
		body []byte
	}
	entries := []entry{}
	for _, file := range reader.File {
		name := file.Name
		skip := strings.HasSuffix(name, "/")
		for _, component := range strings.Split(name, "/") {
			if component != "" && (strings.HasPrefix(component, ".") || component == "__MACOSX") {
				skip = true
			}
		}
		if skip {
			continue
		}
		if file.Method != zip.Store && file.Method != zip.Deflate {
			return nil, false
		}
		rc, err := file.Open()
		if err != nil {
			return nil, false
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, false
		}
		entries = append(entries, entry{name, body})
	}
	tops := map[string]bool{}
	allNested := true
	for _, e := range entries {
		tops[strings.SplitN(e.name, "/", 2)[0]] = true
		if !strings.Contains(e.name, "/") {
			allNested = false
		}
	}
	dropTop := len(tops) == 1 && allNested
	files := make([]VaultArchiveFile, 0, len(entries))
	for _, e := range entries {
		path := e.name
		if dropTop {
			path = strings.SplitN(e.name, "/", 2)[1]
		}
		content := ""
		if utf8.Valid(e.body) {
			content = string(e.body)
		}
		files = append(files, VaultArchiveFile{Path: path, Content: content})
	}
	return files, true
}
