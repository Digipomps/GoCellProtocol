// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// purpose://candidate.medlemsbevis-gruppe.national-id-admits.one-per-number
//
// The group keeps an HMAC of a national identity number under its own key,
// never the number. Whoever holds the key can try every number, so the key
// must stay secret. A second nationality, a D-nummer that became a
// fødselsnummer, or a new number after a change of legal gender are different
// numbers and so different pseudonyms.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// NationalIDPseudonymDomain separates this HMAC from any other use of the key.
const NationalIDPseudonymDomain = "haven.group-national-id-pseudonym.v1"

// GroupNationalIDPseudonym is GroupNationalIDPseudonym.derive: hex
// HMAC-SHA256 under key of the domain, group anchor id, country and number
// (spaces removed), each as a 4-byte big-endian length and its UTF-8 bytes.
// Only country "NO" is supported.
func GroupNationalIDPseudonym(key []byte, groupAnchorID, country, number string) (string, error) {
	if len(key) < 32 {
		return "", fail("keyTooShort")
	}
	if country != "NO" {
		return "", fail("unknownCountry", country)
	}
	digits := strings.ReplaceAll(number, " ", "")
	if len(digits) != 11 {
		return "", fail("malformedNumber")
	}
	for _, ch := range digits {
		if ch < '0' || ch > '9' {
			return "", fail("malformedNumber")
		}
	}
	mac := hmac.New(sha256.New, key)
	for _, field := range []string{NationalIDPseudonymDomain, groupAnchorID, country, digits} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		mac.Write(length[:])
		mac.Write([]byte(field))
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}
