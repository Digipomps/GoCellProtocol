// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package cellprotocol

// PDD notathvelv WP6: Go VaultCell notebook operations behave like Swift VaultNotebookTests.

import (
	"context"
	"encoding/base64"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type vaultHarness struct {
	t     *testing.T
	ctx   context.Context
	owner *Identity
	cell  *VaultCell
}

func newVaultHarness(t *testing.T) *vaultHarness {
	ctx := context.Background()
	owner, _ := NewInMemoryIdentityVault().Identity(ctx, "owner", true)
	return &vaultHarness{t: t, ctx: ctx, owner: owner, cell: NewVaultCell(owner)}
}

func (h *vaultHarness) call(key string, value map[string]any) map[string]any {
	h.t.Helper()
	out, err := h.cell.Set(h.ctx, key, value, h.owner)
	if err != nil {
		h.t.Fatal(err)
	}
	return out.(map[string]any)
}

func (h *vaultHarness) ok(key string, value map[string]any) map[string]any {
	h.t.Helper()
	out := h.call(key, value)
	if out["status"] != "ok" {
		h.t.Fatalf("%s: %#v", key, out)
	}
	if result, ok := out["result"].(map[string]any); ok {
		return result
	}
	return out
}

func (h *vaultHarness) create(id, title, content, path string, tags ...any) {
	h.t.Helper()
	payload := map[string]any{"id": id, "title": title, "content": content, "tags": tags}
	if path != "" {
		payload["path"] = path
	}
	h.ok("vault.note.create", payload)
}

func (h *vaultHarness) update(id, content string) {
	h.t.Helper()
	h.ok("vault.note.update", map[string]any{"id": id, "content": content})
}

func (h *vaultHarness) content(id string) string {
	return h.ok("vault.note.get", map[string]any{"id": id})["note"].(VaultNoteRecord).Content
}

func (h *vaultHarness) edges(relationship string) []string {
	out := []string{}
	for _, link := range h.cell.links {
		if link["relationship"] != relationship {
			continue
		}
		if ref, _ := link["toRef"].(string); ref != "" {
			out = append(out, link["fromNoteID"].(string)+">ref:"+ref)
		} else {
			out = append(out, link["fromNoteID"].(string)+">"+link["toNoteID"].(string))
		}
	}
	sort.Strings(out)
	return out
}

func expectEqual(t *testing.T, got, want any, what string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v, want %#v", what, got, want)
	}
}

func TestVaultWikiLinksFollowTheText(t *testing.T) {
	h := newVaultHarness(t)
	h.create("a", "Aktør-nettverksteori", "", "")
	h.create("b", "Latour 2005", "", "")
	h.create("c", "Utkast", "Se [[Latour 2005]] og [[aktør-nettverksteori|ANT]] og [[Finnes ikke]].", "")
	expectEqual(t, h.edges("wiki"), []string{"c>a", "c>b"}, "edges")
	h.update("c", "Bare [[Latour 2005#Kapittel 1]] nå.")
	expectEqual(t, h.edges("wiki"), []string{"c>b"}, "edges after edit")
	h.create("d", "Finnes ikke", "", "")
	h.update("c", "[[Latour 2005]] [[Finnes ikke]] [[wb:HD-0741]]")
	expectEqual(t, h.edges("wiki"), []string{"c>b", "c>d", "c>ref:wb:HD-0741"}, "edges with workbench")
	h.ok("vault.link.add", map[string]any{"fromNoteID": "c", "toRef": "wb:P-sara", "relationship": "workbench"})
	h.update("c", "ingen lenker")
	expectEqual(t, h.edges("workbench"), []string{"c>ref:wb:P-sara"}, "hand-made link survives")
	if h.call("vault.link.add", map[string]any{"fromNoteID": "c", "toNoteID": "a", "toRef": "wb:x"})["status"] != "error" {
		t.Fatal("toNoteID and toRef together must fail")
	}
}

func TestVaultRenameMoveAndList(t *testing.T) {
	h := newVaultHarness(t)
	h.create("t", "Unik representasjon", "", "")
	h.create("u", "Bruker", "[[Unik representasjon]], [[unik representasjon#Kilder|kildene]] og [[Annet]]", "")
	result := h.ok("vault.note.rename", map[string]any{"id": "t", "title": "Unik representasjon av personer"})
	expectEqual(t, result["rewrittenNoteIDs"], []string{"u"}, "rewritten")
	expectEqual(t, h.content("u"), "[[Unik representasjon av personer]], [[Unik representasjon av personer#Kilder|kildene]] og [[Annet]]", "content")

	h.create("a", "A", "", "Lesenotater")
	h.create("b", "B", "[[Lesenotater/A]]", "/Utkast//")
	h.create("c", "C", "", "Lesenotater/2025")
	expectEqual(t, h.cell.notes["b"].Path, "Utkast", "normalized path")
	moved := h.ok("vault.note.move", map[string]any{"id": "a", "path": "Begreper"})
	expectEqual(t, moved["path"], "Begreper", "moved path")
	expectEqual(t, h.content("b"), "[[Begreper/A]]", "folder link follows")
	expectEqual(t, h.ok("vault.note.list", map[string]any{"path": "Lesenotater"})["count"], 0, "shallow")
	expectEqual(t, h.ok("vault.note.list", map[string]any{"path": "Lesenotater", "includeSubfolders": true})["count"], 1, "deep")
}

func TestVaultTrashMentionsAndDaily(t *testing.T) {
	h := newVaultHarness(t)
	h.create("a", "A", "", "")
	h.create("b", "B", "[[A]]", "")
	h.ok("vault.link.add", map[string]any{"fromNoteID": "a", "toNoteID": "b", "relationship": "related"})
	trashed := h.ok("vault.note.delete", map[string]any{"id": "a"})
	expectEqual(t, trashed["purgeAtEpochMs"].(int64)-trashed["deletedAtEpochMs"].(int64), int64(VaultTrashRetentionDays)*vaultDayMs, "retention")
	expectEqual(t, len(h.cell.links), 0, "links leave with the note")
	if h.call("vault.note.create", map[string]any{"id": "a", "title": "Ny", "content": ""})["status"] != "error" {
		t.Fatal("an id in the trash cannot be reused")
	}
	h.ok("vault.note.restore", map[string]any{"id": "a"})
	expectEqual(t, h.edges("wiki"), []string{"b>a"}, "wiki after restore")
	expectEqual(t, h.edges("related"), []string{"a>b"}, "related after restore")

	h.create("t", "Unik representasjon", "", "")
	h.create("m", "Metode", "Vi spør om unik representasjon av personer.", "")
	h.create("l", "Lenket", "[[Unik representasjon]] og unik representasjon igjen", "")
	mentions := h.ok("vault.mentions.unlinked", map[string]any{"id": "t"})["mentions"].([]any)
	if len(mentions) != 1 || mentions[0].(map[string]any)["id"] != "m" {
		t.Fatalf("mentions = %#v", mentions)
	}
	h.ok("vault.mentions.link", map[string]any{"id": "t", "fromID": "m"})
	expectEqual(t, h.content("m"), "Vi spør om [[Unik representasjon|unik representasjon]] av personer.", "linked mention")

	first := h.ok("vault.note.daily", map[string]any{"date": "2026-12-18", "titlePrefix": "Dagbok", "path": "Dagbok"})
	expectEqual(t, []any{first["id"], first["title"], first["path"]}, []any{"daily-2026-12-18", "Dagbok 2026-12-18", "Dagbok"}, "daily")
	h.update("daily-2026-12-18", "skrevet")
	expectEqual(t, h.ok("vault.note.daily", map[string]any{"date": "2026-12-18"})["content"], "skrevet", "daily again")
}

func TestVaultExportImportRoundTrip(t *testing.T) {
	h := newVaultHarness(t)
	h.create("a", "Latour 2005", "Om [[ANT]] #lesing", "Lesenotater", "kilde")
	h.create("b", "ANT", "Begrep", "Begreper")
	h.create("c", "Samme navn", "1", "X")
	h.create("d", "Samme navn", "2", "X")
	export := h.ok("vault.export", map[string]any{"fileName": "hvelv"})
	expectEqual(t, export["fileName"], "hvelv.zip", "file name")
	raw, _ := base64.StdEncoding.DecodeString(export["base64"].(string))
	files, ok := VaultUnzipStored(raw)
	if !ok {
		t.Fatal("not a readable zip")
	}
	paths := []string{}
	payload := []any{}
	for _, f := range files {
		paths = append(paths, f.Path)
		payload = append(payload, map[string]any{"path": f.Path, "content": f.Content})
	}
	sort.Strings(paths)
	expectEqual(t, paths, []string{"Begreper/ANT.md", "Lesenotater/Latour 2005.md", "X/Samme navn (2).md", "X/Samme navn.md"}, "paths")

	other := newVaultHarness(t)
	result := other.ok("vault.import", map[string]any{"files": payload})
	expectEqual(t, result["created"], 4, "created")
	summary := func(c *VaultCell) []string {
		out := []string{}
		for _, n := range c.notes {
			out = append(out, n.ID+"|"+n.Path+"|"+n.Title+"|"+strings.Join(n.Tags, ",")+"|"+n.Content)
		}
		sort.Strings(out)
		return out
	}
	expectEqual(t, summary(other.cell), summary(h.cell), "notes")
	expectEqual(t, other.edges("wiki"), h.edges("wiki"), "links")

	obsidian := newVaultHarness(t)
	folder := []any{
		map[string]any{"path": "Master/Lesing/Habermas.md", "content": "---\ntags:\n  - kilde\naliases: [H]\n---\nSe [[Metode]] og [[Mangler]]. #teori"},
		map[string]any{"path": "Master/Metode.md", "content": "# Metode\nIngen tagger her."},
		map[string]any{"path": "Master/bilder/figur.png", "content": ""},
	}
	imported := obsidian.ok("vault.import", map[string]any{"files": folder})
	expectEqual(t, imported["created"], 2, "obsidian created")
	codes := []string{}
	for _, issue := range imported["issues"].([]any) {
		codes = append(codes, issue.(map[string]any)["code"].(string))
	}
	sort.Strings(codes)
	expectEqual(t, codes, []string{"not_markdown", "unresolved_link"}, "issues")
	expectEqual(t, obsidian.ok("vault.note.list", map[string]any{"tags": []any{"teori"}})["count"], 1, "inline tag filter")
	again := obsidian.ok("vault.import", map[string]any{"files": folder})
	expectEqual(t, []any{again["created"], again["updated"]}, []any{0, 2}, "second import updates")
}
