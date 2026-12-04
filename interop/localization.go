// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// LocalizationDefaults.resolveText (HavenCoreSchemas/LocalizationContracts.swift):
// a text in the language asked for, its base language, then the fallback
// order. Keys are read in sorted order, so when two keys normalize to the
// same language the same one wins in every runtime.

import (
	"sort"
	"strings"
)

// LocalizationFallbackLocales is LocalizationDefaults.fallbackLocales.
var LocalizationFallbackLocales = []string{"nb-NO", "nb", "en-US", "en"}

// NormalizedLocale is LocalizationDefaults.normalizedLocale: trimmed, and
// absent ("" with false) when nothing is left.
func NormalizedLocale(locale string) (string, bool) {
	trimmed := trimWhite(locale)
	return trimmed, trimmed != ""
}

func uniqueLocales(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		trimmed := trimWhite(value)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

// CandidateLocales is LocalizationDefaults.candidateLocales.
func CandidateLocales(requested string, fallback []string) []string {
	var candidates []string
	if locale, ok := NormalizedLocale(requested); ok {
		candidates = append(candidates, locale)
		// Swift's split omits empty pieces: the first non-empty one.
		for _, piece := range strings.Split(locale, "-") {
			if piece != "" {
				candidates = append(candidates, piece)
				break
			}
		}
	}
	candidates = append(candidates, fallback...)
	return uniqueLocales(candidates)
}

// ResolvedText is ResolvedLocalizedText, without the fallback value case.
type ResolvedText struct {
	Value          string
	ResolvedLocale string
}

// ResolveText is LocalizationDefaults.resolveText with the default fallback
// order and no fallback value: false when no language has a text.
func ResolveText(values map[string]string, requested string) (ResolvedText, bool) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	normalized := map[string]string{}
	for _, key := range keys {
		value := values[key]
		locale, ok := NormalizedLocale(key)
		if !ok || trimWhite(value) == "" {
			continue
		}
		if _, taken := normalized[locale]; taken {
			continue
		}
		normalized[locale] = value
	}
	for _, candidate := range CandidateLocales(requested, LocalizationFallbackLocales) {
		if value, ok := normalized[candidate]; ok {
			return ResolvedText{Value: value, ResolvedLocale: candidate}, true
		}
	}
	if len(normalized) == 0 {
		return ResolvedText{}, false
	}
	locales := make([]string, 0, len(normalized))
	for locale := range normalized {
		locales = append(locales, locale)
	}
	sort.Strings(locales)
	return ResolvedText{Value: normalized[locales[0]], ResolvedLocale: locales[0]}, true
}
