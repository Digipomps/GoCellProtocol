// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package cellprotocol

// test.hvelv.interop-fixtures (Go): the vault text rules match Swift exactly.
// testdata/vault/vault_notebook_text.v1.json is copied unchanged from CellProtocol
// Tests/CellBaseTests/Fixtures/VaultNotebook/ (written by VaultNotebookFixtureTests).

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type vaultFixture struct {
	Schema             string `json:"schema"`
	WorkbenchPrefix    string `json:"workbenchPrefix"`
	TrashRetentionDays int    `json:"trashRetentionDays"`
	WikiReferences     []struct {
		Text       string `json:"text"`
		References []struct {
			Target  string  `json:"target"`
			Heading *string `json:"heading"`
			Alias   *string `json:"alias"`
		} `json:"references"`
		External     []*string `json:"external"`
		OutsideLinks string    `json:"outsideLinks"`
	} `json:"wikiReferences"`
	NormalizedPath []struct {
		Input      *string `json:"input"`
		Normalized string  `json:"normalized"`
	} `json:"normalizedPath"`
	Keys []struct {
		Title string   `json:"title"`
		Path  string   `json:"path"`
		Keys  []string `json:"keys"`
	} `json:"keys"`
	RewritingReferences []struct {
		Text      string   `json:"text"`
		OldKeys   []string `json:"oldKeys"`
		NewTarget string   `json:"newTarget"`
		Output    string   `json:"output"`
	} `json:"rewritingReferences"`
	Mentions []struct {
		Title   string  `json:"title"`
		Text    string  `json:"text"`
		Snippet *string `json:"snippet"`
		Linked  *string `json:"linked"`
	} `json:"mentions"`
	InlineTags []struct {
		Text string   `json:"text"`
		Tags []string `json:"tags"`
	} `json:"inlineTags"`
	SafeFileName []struct {
		Title    string `json:"title"`
		FileName string `json:"fileName"`
	} `json:"safeFileName"`
	Export struct {
		Notes []struct {
			ID      string   `json:"id"`
			Title   string   `json:"title"`
			Content string   `json:"content"`
			Tags    []string `json:"tags"`
			Path    *string  `json:"path"`
		} `json:"notes"`
		Files []VaultArchiveFile `json:"files"`
	} `json:"export"`
	Import []struct {
		Path    string             `json:"path"`
		Content string             `json:"content"`
		Note    *VaultImportedNote `json:"note"`
	} `json:"import"`
	Unzip struct {
		Base64 string             `json:"base64"`
		Files  []VaultArchiveFile `json:"files"`
	} `json:"unzip"`
	Zip struct {
		Files        []VaultArchiveFile `json:"files"`
		Base64       string             `json:"base64"`
		CRC32OfFirst uint32             `json:"crc32OfFirst"`
	} `json:"zip"`
}

func loadVaultFixture(t *testing.T) vaultFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/vault/vault_notebook_text.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture vaultFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func optionalString(value string, ok bool) *string {
	if !ok {
		return nil
	}
	return &value
}

func sameOptional(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func TestVaultFixtureTextRulesMatchSwift(t *testing.T) {
	f := loadVaultFixture(t)
	if f.Schema != "haven.vault.notebook.fixtures.v1" || f.WorkbenchPrefix != VaultWorkbenchPrefix || f.TrashRetentionDays != VaultTrashRetentionDays {
		t.Fatalf("constants differ: %q %q %d", f.Schema, f.WorkbenchPrefix, f.TrashRetentionDays)
	}
	for _, c := range f.WikiReferences {
		refs := VaultWikiReferences(c.Text)
		if len(refs) != len(c.References) {
			t.Fatalf("%q: %d refs, want %d", c.Text, len(refs), len(c.References))
		}
		for i, ref := range refs {
			want := c.References[i]
			if ref.Target != want.Target || !sameOptional(ref.Heading, want.Heading) || !sameOptional(ref.Alias, want.Alias) {
				t.Fatalf("%q ref %d = %+v, want %+v", c.Text, i, ref, want)
			}
			external := VaultExternalTarget(ref.Target)
			if !sameOptional(optionalString(external, external != ""), c.External[i]) {
				t.Fatalf("%q external %d = %q", c.Text, i, external)
			}
		}
		if got := VaultTextOutsideLinks(c.Text); got != c.OutsideLinks {
			t.Fatalf("outside links %q = %q, want %q", c.Text, got, c.OutsideLinks)
		}
	}
	for _, c := range f.NormalizedPath {
		input := ""
		if c.Input != nil {
			input = *c.Input
		}
		if got := VaultNormalizedPath(input); got != c.Normalized {
			t.Fatalf("path %v = %q, want %q", c.Input, got, c.Normalized)
		}
	}
	for _, c := range f.Keys {
		if got := VaultKeys(c.Title, c.Path); !reflect.DeepEqual(got, c.Keys) {
			t.Fatalf("keys %q %q = %q, want %q", c.Title, c.Path, got, c.Keys)
		}
	}
	for _, c := range f.RewritingReferences {
		old := map[string]bool{}
		for _, k := range c.OldKeys {
			old[k] = true
		}
		if got := VaultRewritingReferences(c.Text, old, c.NewTarget); got != c.Output {
			t.Fatalf("rewrite %q = %q, want %q", c.Text, got, c.Output)
		}
	}
	for _, c := range f.Mentions {
		if got := optionalString(VaultMentionSnippet(c.Title, c.Text)); !sameOptional(got, c.Snippet) {
			t.Fatalf("snippet %q in %q = %v, want %v", c.Title, c.Text, vaultDeref(got), vaultDeref(c.Snippet))
		}
		if got := optionalString(VaultLinkingFirstMention(c.Title, c.Text)); !sameOptional(got, c.Linked) {
			t.Fatalf("linked %q in %q = %v, want %v", c.Title, c.Text, vaultDeref(got), vaultDeref(c.Linked))
		}
	}
	for _, c := range f.InlineTags {
		if got := VaultInlineTags(c.Text); !reflect.DeepEqual(got, c.Tags) {
			t.Fatalf("tags %q = %q, want %q", c.Text, got, c.Tags)
		}
	}
}

func vaultDeref(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func TestVaultFixtureArchiveMatchesSwift(t *testing.T) {
	f := loadVaultFixture(t)
	for _, c := range f.SafeFileName {
		if got := VaultSafeFileName(c.Title); got != c.FileName {
			t.Fatalf("file name %q = %q, want %q", c.Title, got, c.FileName)
		}
	}
	notes := []VaultNoteRecord{}
	for _, n := range f.Export.Notes {
		path := ""
		if n.Path != nil {
			path = *n.Path
		}
		notes = append(notes, VaultNoteRecord{ID: n.ID, Title: n.Title, Content: n.Content, Tags: n.Tags, Path: path})
	}
	if got := VaultExportFiles(notes); !reflect.DeepEqual(got, f.Export.Files) {
		t.Fatalf("export = %#v\nwant %#v", got, f.Export.Files)
	}
	for _, c := range f.Import {
		got, ok := VaultImportedNoteFrom(VaultArchiveFile{Path: c.Path, Content: c.Content})
		if !ok {
			if c.Note != nil {
				t.Fatalf("import %q: no note, want %+v", c.Path, *c.Note)
			}
			continue
		}
		if c.Note == nil {
			t.Fatalf("import %q = %+v, want none", c.Path, got)
		}
		want := *c.Note
		if !sameOptional(got.ID, want.ID) || got.Title != want.Title || got.Path != want.Path || got.Content != want.Content || !reflect.DeepEqual(got.Tags, want.Tags) {
			t.Fatalf("import %q = %+v (id %v), want %+v (id %v)", c.Path, got, vaultDeref(got.ID), want, vaultDeref(want.ID))
		}
	}
	if got := VaultZipBase64(f.Zip.Files, 0); got != f.Zip.Base64 {
		t.Fatalf("zip differs from Swift:\n%s\n%s", got, f.Zip.Base64)
	}
	raw, _ := base64.StdEncoding.DecodeString(f.Zip.Base64)
	files, ok := VaultUnzipStored(raw)
	if !ok || !reflect.DeepEqual(files, f.Zip.Files) {
		t.Fatalf("unzip = %#v", files)
	}
}

func TestVaultFixtureUnzipMatchesSwift(t *testing.T) {
	f := loadVaultFixture(t)
	raw, _ := base64.StdEncoding.DecodeString(f.Unzip.Base64)
	files, ok := VaultUnzip(raw)
	if !ok || !reflect.DeepEqual(files, f.Unzip.Files) {
		t.Fatalf("unzip = %#v\nwant %#v", files, f.Unzip.Files)
	}
	h := newVaultHarness(t)
	result := h.ok("vault.import", map[string]any{"archiveBase64": f.Unzip.Base64})
	expectEqual(t, result["created"], 4, "created from zip")
	expectEqual(t, h.call("vault.import", map[string]any{"archiveBase64": "aGVp"})["status"], "error", "bad zip")
}
