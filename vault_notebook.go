// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package cellprotocol

// Notebook operations on the vault (PDD notathvelv WP2–WP4, Go side of WP6), mirroring
// Swift CellBase VaultCell+Notebook: folders, rename and move that keep [[links]] working,
// a trash, links that follow the text, unlinked mentions, daily note, export and import.
// New keys answer {status, operation, result} like Swift.

import (
	"encoding/base64"
	"sort"
	"strings"
	"time"
)

var VaultNotebookOperations = []string{
	"vault.note.rename", "vault.note.move", "vault.note.delete", "vault.note.restore",
	"vault.note.daily", "vault.mentions.unlinked", "vault.mentions.link",
	"vault.export", "vault.import",
}

func vaultSuccess(operation string, result any) map[string]any {
	return map[string]any{"status": "ok", "operation": operation, "result": result}
}

func vaultLinkKey(link map[string]any) string {
	from, _ := link["fromNoteID"].(string)
	relationship, _ := link["relationship"].(string)
	if ref, _ := link["toRef"].(string); ref != "" {
		return from + "|" + relationship + "|ref:" + ref
	}
	to, _ := link["toNoteID"].(string)
	return from + "|" + relationship + "|" + to
}

func containsAllFold(values, required []string) bool {
	seen := map[string]bool{}
	for _, value := range values {
		seen[strings.ToLower(value)] = true
	}
	for _, value := range required {
		if !seen[strings.ToLower(value)] {
			return false
		}
	}
	return true
}

func vaultNoteJSON(note VaultNoteRecord) map[string]any {
	encoded := map[string]any{
		"id": note.ID, "title": note.Title, "content": note.Content, "tags": note.Tags,
		"createdAtEpochMs": note.CreatedAtEpochMs, "updatedAtEpochMs": note.UpdatedAtEpochMs,
	}
	if note.Tags == nil {
		encoded["tags"] = []string{}
	}
	if note.Slug != "" {
		encoded["slug"] = note.Slug
	}
	if note.Path != "" {
		encoded["path"] = note.Path
	}
	return encoded
}

func (c *VaultCell) trashList() []any {
	ids := make([]string, 0, len(c.trash))
	for id := range c.trash {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]any, len(ids))
	for i, id := range ids {
		out[i] = c.trash[id]
	}
	return out
}

func (c *VaultCell) resolve(target string, source VaultNoteRecord) string {
	wanted := VaultKey(target)
	candidates := []VaultNoteRecord{}
	for _, note := range c.notes {
		for _, key := range VaultKeys(note.Title, note.Path) {
			if key == wanted {
				candidates = append(candidates, note)
				break
			}
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].ID < candidates[j].ID })
	folder := VaultNormalizedPath(source.Path)
	for _, note := range candidates {
		if VaultNormalizedPath(note.Path) == folder {
			return note.ID
		}
	}
	return candidates[0].ID
}

func (c *VaultCell) resyncWikiLinks(now int64) bool {
	desired := map[string]map[string]any{}
	order := []string{}
	ids := make([]string, 0, len(c.notes))
	for id := range c.notes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		note := c.notes[id]
		for _, ref := range VaultWikiReferences(note.Content) {
			var link map[string]any
			if external := VaultExternalTarget(ref.Target); external != "" {
				link = map[string]any{"fromNoteID": note.ID, "toNoteID": "", "relationship": "wiki", "createdAtEpochMs": now, "toRef": VaultWorkbenchPrefix + external}
			} else if targetID := c.resolve(ref.Target, note); targetID != "" && targetID != note.ID {
				link = map[string]any{"fromNoteID": note.ID, "toNoteID": targetID, "relationship": "wiki", "createdAtEpochMs": now}
			} else {
				continue
			}
			key := vaultLinkKey(link)
			if _, seen := desired[key]; !seen {
				order = append(order, key)
			}
			desired[key] = link
		}
	}
	current := map[string]bool{}
	kept := make([]map[string]any, 0, len(c.links))
	for _, link := range c.links {
		key := vaultLinkKey(link)
		current[key] = true
		if link["relationship"] != "wiki" || desired[key] != nil {
			kept = append(kept, link)
		}
	}
	changed := len(kept) != len(c.links)
	for _, key := range order {
		if !current[key] {
			kept = append(kept, desired[key])
			changed = true
		}
	}
	c.links = kept
	return changed
}

func (c *VaultCell) unresolvedReferences() map[string][]string {
	result := map[string][]string{}
	for _, note := range c.notes {
		missing := map[string]bool{}
		for _, ref := range VaultWikiReferences(note.Content) {
			if VaultExternalTarget(ref.Target) == "" && c.resolve(ref.Target, note) == "" {
				missing[ref.Target] = true
			}
		}
		if len(missing) > 0 {
			result[note.ID] = mapKeysSorted(missing)
		}
	}
	return result
}

func (c *VaultCell) purgeExpiredTrash(now int64) {
	for id, entry := range c.trash {
		if purge, _ := entry["purgeAtEpochMs"].(int64); purge <= now {
			delete(c.trash, id)
		}
	}
}

func (c *VaultCell) rewriteReferences(oldKeys map[string]bool, newTarget string, now int64) []string {
	rewritten := []string{}
	for id, note := range c.notes {
		updated := VaultRewritingReferences(note.Content, oldKeys, newTarget)
		if updated == note.Content {
			continue
		}
		note.Content = updated
		note.UpdatedAtEpochMs = max64(now, note.UpdatedAtEpochMs+1)
		c.notes[id] = note
		rewritten = append(rewritten, id)
	}
	sort.Strings(rewritten)
	return rewritten
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func (c *VaultCell) finish(operation string, id string, now int64, requester *Identity, extra map[string]any) map[string]any {
	c.purgeExpiredTrash(now)
	c.resyncWikiLinks(now)
	c.mutate(operation, "note", id, requester)
	result := vaultNoteJSON(c.notes[id])
	for key, value := range extra {
		result[key] = value
	}
	return vaultSuccess(operation, result)
}

func (c *VaultCell) noteFor(operation string, payload map[string]any) (VaultNoteRecord, map[string]any) {
	id, _ := payload["id"].(string)
	if id == "" {
		id, _ = payload["noteID"].(string)
	}
	note, ok := c.notes[id]
	if !ok {
		return VaultNoteRecord{}, c.vaultError(operation, "not_found", "Note not found", map[string]any{"id": "not_found"})
	}
	return note, nil
}

func (c *VaultCell) notebook(keypath string, payload map[string]any, requester *Identity) map[string]any {
	switch keypath {
	case "vault.note.rename":
		return c.rename(payload, requester)
	case "vault.note.move":
		return c.move(payload, requester)
	case "vault.note.delete":
		return c.deleteNote(payload, requester)
	case "vault.note.restore":
		return c.restore(payload, requester)
	case "vault.note.daily":
		return c.daily(payload, requester)
	case "vault.mentions.unlinked":
		return c.unlinkedMentions(payload)
	case "vault.mentions.link":
		return c.linkMention(payload, requester)
	case "vault.export":
		return c.export(payload)
	default:
		return c.importFiles(payload, requester)
	}
}

func (c *VaultCell) rename(payload map[string]any, requester *Identity) map[string]any {
	const operation = "vault.note.rename"
	note, failure := c.noteFor(operation, payload)
	if failure != nil {
		return failure
	}
	title, _ := payload["title"].(string)
	title = strings.TrimSpace(title)
	if title == "" {
		return c.vaultError(operation, "validation_failed", "title is required", map[string]any{"title": "missing"})
	}
	now := nowMillis()
	oldKeys := map[string]bool{}
	for _, key := range VaultKeys(note.Title, note.Path) {
		oldKeys[key] = true
	}
	note.Title = title
	note.UpdatedAtEpochMs = max64(now, note.UpdatedAtEpochMs+1)
	c.notes[note.ID] = note
	rewritten := c.rewriteReferences(oldKeys, title, now)
	return c.finish(operation, note.ID, now, requester, map[string]any{"rewrittenNoteIDs": rewritten})
}

func (c *VaultCell) move(payload map[string]any, requester *Identity) map[string]any {
	const operation = "vault.note.move"
	note, failure := c.noteFor(operation, payload)
	if failure != nil {
		return failure
	}
	now := nowMillis()
	oldPath := VaultNormalizedPath(note.Path)
	raw, _ := payload["path"].(string)
	newPath := VaultNormalizedPath(raw)
	rewritten := []string{}
	if oldPath != newPath {
		note.Path = newPath
		note.UpdatedAtEpochMs = max64(now, note.UpdatedAtEpochMs+1)
		c.notes[note.ID] = note
		if oldPath != "" {
			target := note.Title
			if newPath != "" {
				target = newPath + "/" + note.Title
			}
			rewritten = c.rewriteReferences(map[string]bool{VaultKey(oldPath + "/" + note.Title): true}, target, now)
		}
	}
	return c.finish(operation, note.ID, now, requester, map[string]any{"rewrittenNoteIDs": rewritten})
}

func (c *VaultCell) deleteNote(payload map[string]any, requester *Identity) map[string]any {
	const operation = "vault.note.delete"
	note, failure := c.noteFor(operation, payload)
	if failure != nil {
		return failure
	}
	now := nowMillis()
	touching := []map[string]any{}
	kept := []map[string]any{}
	for _, link := range c.links {
		if link["fromNoteID"] == note.ID || link["toNoteID"] == note.ID {
			touching = append(touching, link)
		} else {
			kept = append(kept, link)
		}
	}
	sort.Slice(touching, func(i, j int) bool { return vaultLinkKey(touching[i]) < vaultLinkKey(touching[j]) })
	c.links = kept
	delete(c.notes, note.ID)
	entry := map[string]any{
		"note": vaultNoteJSON(note), "links": touching,
		"deletedAtEpochMs": now, "purgeAtEpochMs": now + VaultTrashRetentionDays*vaultDayMs,
	}
	c.trash[note.ID] = entry
	c.purgeExpiredTrash(now)
	c.resyncWikiLinks(now)
	c.mutate(operation, "note", note.ID, requester)
	return vaultSuccess(operation, entry)
}

func (c *VaultCell) restore(payload map[string]any, requester *Identity) map[string]any {
	const operation = "vault.note.restore"
	now := nowMillis()
	c.purgeExpiredTrash(now)
	id, _ := payload["id"].(string)
	entry, ok := c.trash[id]
	if !ok {
		return c.vaultError(operation, "not_found", "Note not found", map[string]any{"id": "not_found"})
	}
	if _, exists := c.notes[id]; exists {
		return c.vaultError(operation, "conflict", "A note with this id exists again", map[string]any{"id": "duplicate"})
	}
	delete(c.trash, id)
	raw := entry["note"].(map[string]any)
	note := VaultNoteRecord{ID: id}
	note.Title, _ = raw["title"].(string)
	note.Content, _ = raw["content"].(string)
	note.Slug, _ = raw["slug"].(string)
	note.Path, _ = raw["path"].(string)
	note.Tags, _ = raw["tags"].([]string)
	note.CreatedAtEpochMs, _ = raw["createdAtEpochMs"].(int64)
	note.UpdatedAtEpochMs, _ = raw["updatedAtEpochMs"].(int64)
	c.notes[id] = note
	for _, link := range entry["links"].([]map[string]any) {
		if link["relationship"] == "wiki" {
			continue
		}
		other, _ := link["fromNoteID"].(string)
		if other == id {
			other, _ = link["toNoteID"].(string)
		}
		_, otherExists := c.notes[other]
		if ref, _ := link["toRef"].(string); ref != "" || otherExists {
			c.links = append(c.links, link)
		}
	}
	return c.finish(operation, id, now, requester, nil)
}

func vaultIsISODate(text string) bool {
	parts := strings.Split(text, "-")
	if len(parts) != 3 || len(parts[0]) != 4 || len(parts[1]) != 2 || len(parts[2]) != 2 {
		return false
	}
	for _, part := range parts {
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func (c *VaultCell) daily(payload map[string]any, requester *Identity) map[string]any {
	const operation = "vault.note.daily"
	now := nowMillis()
	date, _ := payload["date"].(string)
	if !vaultIsISODate(date) {
		date = time.UnixMilli(now).UTC().Format("2006-01-02")
	}
	id := "daily-" + date
	if existing, ok := c.notes[id]; ok {
		return vaultSuccess(operation, vaultNoteJSON(existing))
	}
	if _, ok := c.trash[id]; ok {
		return c.vaultError(operation, "in_trash", "Today's note is in the trash; restore it instead", map[string]any{"id": "in_trash"})
	}
	prefix, _ := payload["titlePrefix"].(string)
	prefix = strings.TrimSpace(prefix)
	title := date
	if prefix != "" {
		title = prefix + " " + date
	}
	content, _ := payload["content"].(string)
	path, _ := payload["path"].(string)
	set := map[string]bool{}
	for _, tag := range stringList(payload["tags"]) {
		if t := strings.TrimSpace(tag); t != "" {
			set[t] = true
		}
	}
	c.notes[id] = VaultNoteRecord{ID: id, Title: title, Content: content, Tags: mapKeysSorted(set), CreatedAtEpochMs: now, UpdatedAtEpochMs: now, Path: VaultNormalizedPath(path)}
	return c.finish(operation, id, now, requester, nil)
}

func (c *VaultCell) unlinkedMentions(payload map[string]any) map[string]any {
	const operation = "vault.mentions.unlinked"
	target, failure := c.noteFor(operation, payload)
	if failure != nil {
		return failure
	}
	linkedFrom := map[string]bool{}
	for _, link := range c.links {
		if link["toNoteID"] == target.ID {
			from, _ := link["fromNoteID"].(string)
			linkedFrom[from] = true
		}
	}
	notes := make([]VaultNoteRecord, 0, len(c.notes))
	for _, note := range c.notes {
		notes = append(notes, note)
	}
	sort.Slice(notes, func(i, j int) bool {
		if notes[i].Title != notes[j].Title {
			return notes[i].Title < notes[j].Title
		}
		return notes[i].ID < notes[j].ID
	})
	rows := []any{}
	for _, note := range notes {
		if note.ID == target.ID || linkedFrom[note.ID] {
			continue
		}
		if snippet, ok := VaultMentionSnippet(target.Title, note.Content); ok {
			rows = append(rows, map[string]any{"id": note.ID, "title": note.Title, "snippet": snippet})
		}
	}
	return vaultSuccess(operation, map[string]any{"id": target.ID, "count": len(rows), "mentions": rows})
}

func (c *VaultCell) linkMention(payload map[string]any, requester *Identity) map[string]any {
	const operation = "vault.mentions.link"
	target, failure := c.noteFor(operation, payload)
	if failure != nil {
		return failure
	}
	fromID, _ := payload["fromID"].(string)
	source, ok := c.notes[fromID]
	if !ok {
		return c.vaultError(operation, "not_found", "Note not found", map[string]any{"id": "not_found"})
	}
	updated, ok := VaultLinkingFirstMention(target.Title, source.Content)
	if !ok {
		return c.vaultError(operation, "not_found", "The note no longer mentions this title", map[string]any{"fromID": "no_mention"})
	}
	now := nowMillis()
	source.Content = updated
	source.UpdatedAtEpochMs = max64(now, source.UpdatedAtEpochMs+1)
	c.notes[fromID] = source
	return c.finish(operation, fromID, now, requester, nil)
}

func (c *VaultCell) export(payload map[string]any) map[string]any {
	notes := make([]VaultNoteRecord, 0, len(c.notes))
	folder := ""
	if raw, ok := payload["path"].(string); ok {
		folder = VaultNormalizedPath(raw)
	}
	for _, note := range c.notes {
		notePath := VaultNormalizedPath(note.Path)
		if folder == "" || notePath == folder || strings.HasPrefix(notePath, folder+"/") {
			notes = append(notes, note)
		}
	}
	files := VaultExportFiles(notes)
	data := VaultZipStored(files, nowMillis()/1000)
	name, _ := payload["fileName"].(string)
	if name == "" {
		name = "vault"
	}
	paths := make([]any, len(files))
	for i, file := range files {
		paths[i] = map[string]any{"path": file.Path}
	}
	return vaultSuccess("vault.export", map[string]any{
		"fileName": VaultSafeFileName(name) + ".zip", "mimeType": "application/zip",
		"base64": base64.StdEncoding.EncodeToString(data), "byteCount": len(data),
		"noteCount": len(files), "files": paths,
	})
}

func (c *VaultCell) importFiles(payload map[string]any, requester *Identity) map[string]any {
	const operation = "vault.import"
	rawFiles, hasFiles := payload["files"].([]any)
	if archive, ok := payload["archiveBase64"].(string); ok {
		data, err := base64.StdEncoding.DecodeString(archive)
		var unpacked []VaultArchiveFile
		if err == nil {
			unpacked, ok = VaultUnzip(data)
		}
		if err != nil || !ok {
			return c.vaultError(operation, "validation_failed", "The zip file could not be read", map[string]any{"archiveBase64": "unreadable_archive"})
		}
		for _, file := range unpacked {
			rawFiles = append(rawFiles, map[string]any{"path": file.Path, "content": file.Content})
		}
	}
	if len(rawFiles) == 0 && !hasFiles {
		return c.vaultError(operation, "validation_failed", "Expected files or archiveBase64", map[string]any{"files": "missing"})
	}
	now := nowMillis()
	created, updated := []string{}, []string{}
	issues := []any{}
	for _, raw := range rawFiles {
		object, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		path, ok := object["path"].(string)
		if !ok {
			continue
		}
		content, _ := object["content"].(string)
		imported, ok := VaultImportedNoteFrom(VaultArchiveFile{Path: path, Content: content})
		if !ok {
			issues = append(issues, map[string]any{"path": path, "code": "not_markdown", "message": "Only Markdown notes are imported; the file was left out."})
			continue
		}
		var existing *VaultNoteRecord
		if imported.ID != nil {
			if note, found := c.notes[*imported.ID]; found {
				existing = &note
			}
		} else {
			for _, note := range c.notes {
				if VaultNormalizedPath(note.Path) == imported.Path && VaultKey(note.Title) == VaultKey(imported.Title) {
					n := note
					existing = &n
					break
				}
			}
		}
		if existing != nil {
			existing.Title, existing.Content, existing.Tags, existing.Path = imported.Title, imported.Content, imported.Tags, imported.Path
			existing.UpdatedAtEpochMs = max64(now, existing.UpdatedAtEpochMs+1)
			c.notes[existing.ID] = *existing
			updated = append(updated, existing.ID)
			continue
		}
		id := NewUUID()
		if imported.ID != nil {
			id = *imported.ID
		}
		_, inNotes := c.notes[id]
		_, inTrash := c.trash[id]
		if inNotes || inTrash {
			id = NewUUID()
		}
		c.notes[id] = VaultNoteRecord{ID: id, Title: imported.Title, Content: imported.Content, Tags: imported.Tags, CreatedAtEpochMs: now, UpdatedAtEpochMs: now, Path: imported.Path}
		created = append(created, id)
	}
	c.resyncWikiLinks(now)
	touched := map[string]bool{}
	for _, id := range append(append([]string{}, created...), updated...) {
		touched[id] = true
	}
	unresolved := c.unresolvedReferences()
	noteIDs := make([]string, 0, len(unresolved))
	for id := range unresolved {
		noteIDs = append(noteIDs, id)
	}
	sort.Strings(noteIDs)
	for _, id := range noteIDs {
		if !touched[id] {
			continue
		}
		for _, target := range unresolved[id] {
			issues = append(issues, map[string]any{"noteID": id, "target": target, "code": "unresolved_link", "message": "The link points to a note that is not in the vault."})
		}
	}
	linkCount := 0
	for _, link := range c.links {
		if from, _ := link["fromNoteID"].(string); touched[from] {
			linkCount++
		}
	}
	sort.Strings(created)
	sort.Strings(updated)
	result := map[string]any{
		"created": len(created), "updated": len(updated), "createdIDs": created, "updatedIDs": updated,
		"linkCount": linkCount, "issues": issues,
	}
	if len(touched) > 0 {
		c.mutate(operation, "import", "import", requester)
	}
	return vaultSuccess(operation, result)
}
