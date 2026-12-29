package crypto

import (
	"bytes"
	"strings"

	"github.com/justinnevins/xrplbak/internal/crypto/shamir"
)

// OwnSecret names the xrplbak secret that a file holds, or returns "" when
// it holds none. backup uses it to keep them out of the bundle (F-117).
//
// It recognizes a key file, plain or wrapped, by its first bytes; a file
// that is the 24 recovery words and nothing else but list numbers and
// punctuation; and a recovery share anywhere in the text, because a share
// has a checksum. Words inside a longer text are not recognized: ordinary
// prose is full of BIP39 words.
func OwnSecret(raw []byte) string {
	if bytes.HasPrefix(raw, keyMagic) || bytes.HasPrefix(raw, wrappedMagic) {
		return "an xrplbak key file"
	}
	text := string(raw)
	if isWordList(text) {
		return "the 24 recovery words"
	}
	if hasShare(text) {
		return "a recovery share"
	}
	return ""
}

// isWordList reports whether the letters in text spell exactly 24 BIP39
// words. The BIP39 checksum is not asked for: a list with one word copied
// wrong still gives most of the key away.
func isWordList(text string) bool {
	words := 0
	for w := range strings.FieldsFuncSeq(text, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') }) {
		if _, ok := wordIndex[strings.ToLower(w)]; !ok {
			return false
		}
		if words++; words > WordCount {
			return false
		}
	}
	return words == WordCount
}

// shareChars is the length of a share without its separators.
var shareChars = crockford.EncodedLen(3 + KeyLen + shamir.ShareOverhead + 2)

// hasShare looks for a share as one run of characters, as a line, after a
// "share 2 of 3:" label, and as the whole text, for one broken over lines.
func hasShare(text string) bool {
	if isShare(text) {
		return true
	}
	for line := range strings.Lines(text) {
		if isShare(line) {
			return true
		}
		for field := range strings.FieldsSeq(line) {
			if isShare(field) {
				return true
			}
		}
	}
	return false
}

func isShare(s string) bool {
	if len(s) < shareChars || len(s) > 4*shareChars { // room for any label and separators
		return false
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[i+1:]
	}
	s = strings.Join(strings.Fields(s), "")
	s = strings.TrimFunc(s, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') })
	if len(NormalizeShare(s)) != shareChars {
		return false
	}
	threshold, _, _, err := decodeShare(s)
	return err == nil && threshold >= 2 && threshold <= MaxShares
}
