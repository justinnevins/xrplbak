package crypto

import (
	"bytes"
	"regexp"
	"strings"
)

// OwnSecret names the xrplbak secret that a file holds, or returns "" when
// it holds none. backup uses it to keep them out of the bundle (F-117).
//
// It must not refuse an ordinary file, however large, so it looks only for
// forms that do not turn up by chance: the first bytes of a key file, the
// 24 recovery words in a row, and a recovery share in the groups init
// prints. Other encodings of the same secrets are not recognized.
func OwnSecret(raw []byte) string {
	if bytes.HasPrefix(raw, keyMagic) || bytes.HasPrefix(raw, wrappedMagic) {
		return "an xrplbak key file"
	}
	text := string(raw)
	if hasWords(text) {
		return "the 24 recovery words"
	}
	// A second look joins the lines, for a share an editor wrapped.
	if bareShare.MatchString(text) && isShare(text) || findShare(shareForm, text) ||
		findShare(shareJoined, strings.NewReplacer("\r", "", "\n", "").Replace(text)) {
		return "a recovery share"
	}
	return ""
}

// maxWordRun bounds the longer runs of BIP39 words that hasWords tries. A
// longer one is a word list, not somebody's copy of a key.
const maxWordRun = 4 * WordCount

// hasWords looks for the recovery words among the runs of BIP39 words in
// text, taking digits and punctuation for list numbers and separators.
// English prose does not hold 24 such words in a row: the list has no "a",
// "the", "of" or "is". A run of exactly 24 is refused even when its
// checksum is wrong, because a list with one word copied wrong still gives
// most of the key away. In a longer run the checksum has to pick them out.
func hasWords(text string) bool {
	var run []string
	found := func() bool {
		if len(run) == WordCount {
			return true
		}
		for i := 0; len(run) <= maxWordRun && i+WordCount <= len(run); i++ {
			if _, err := FromWords(run[i : i+WordCount]); err == nil {
				return true
			}
		}
		return false
	}
	for w := range strings.FieldsFuncSeq(text, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') }) {
		if len(w) <= 8 { // the longest BIP39 word
			if _, ok := wordIndex[strings.ToLower(w)]; ok {
				if len(run) <= maxWordRun {
					run = append(run, w)
				}
				continue
			}
		}
		if found() {
			return true
		}
		run = run[:0]
	}
	return found()
}

// shareForm is a share the way init prints it: eight groups of seven and
// one of five, with hyphens or spaces between them. shareJoined is the same
// where the next line may have been joined to its end. bareShare is a file
// that is one share typed without separators. The checksum has only 16
// bits, so trying every run of 61 characters would refuse a large log by
// chance.
var (
	shareForm   = regexp.MustCompile(`\b(?:[0-9A-Za-z]{7}(?:\s*-\s*|\s+)){8}[0-9A-Za-z]{5}\b`)
	shareJoined = regexp.MustCompile(`\b(?:[0-9A-Za-z]{7}(?:\s*-\s*|\s+)){8}[0-9A-Za-z]{5}`)
	bareShare   = regexp.MustCompile(`^\s*[0-9A-Za-z]{61}\s*$`)
)

// findShare reports whether any match of form in text is a share.
func findShare(form *regexp.Regexp, text string) bool {
	for {
		at := form.FindStringIndex(text)
		if at == nil {
			return false
		}
		if isShare(text[at[0]:at[1]]) {
			return true
		}
		text = text[at[0]+1:]
		// Do not start inside the word just tried.
		text = strings.TrimLeft(text, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
	}
}

// isShare decodes s. A share is random, so one with no letter past F would
// turn up once in 2^61: that is a table of numbers or short hashes.
func isShare(s string) bool {
	if !strings.ContainsAny(NormalizeShare(s), "GHJKMNPQRSTVWXYZ") {
		return false
	}
	threshold, _, _, err := decodeShare(strings.Join(strings.Fields(s), ""))
	return err == nil && threshold >= 2 && threshold <= MaxShares
}
