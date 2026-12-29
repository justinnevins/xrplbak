package crypto

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
)

// maxSecretText is the largest text OwnSecret reads for words and shares.
// A saved copy of a recovery key is a few lines. The limit keeps a chance
// match out of large logs and tables, and keeps the check fast.
const maxSecretText = 64 << 10

// OwnSecret names the xrplbak secret that a file holds, or returns "" when
// it holds none. backup uses it to keep them out of the bundle (F-117).
//
// There is no override, so it must not refuse an ordinary file. It looks
// only for forms that do not turn up by chance: the first bytes of a key
// file, the 24 recovery words in a row, and a recovery share in the groups
// init prints. It is a guard against a mistake, not against someone who
// hides a key: other encodings and larger files pass.
func OwnSecret(raw []byte) string {
	if bytes.HasPrefix(raw, keyMagic) || bytes.HasPrefix(raw, wrappedMagic) {
		return "an xrplbak key file"
	}
	if len(raw) > maxSecretText {
		return ""
	}
	text := terminalColor.ReplaceAllString(plainer.Replace(string(raw)), "")
	switch {
	case hasWords(text, ""), hasWords(text, "word"):
		return "the 24 recovery words"
	case hasShare(text):
		return "a recovery share"
	}
	return ""
}

// plainer undoes what word processors, web pages and JSON do to a copy.
var plainer = strings.NewReplacer(
	"\u2010", "-", "\u2011", "-", "\u2012", "-", "\u2013", "-", "\u2014", "-", "\u2212", "-",
	"\u00a0", " ", "\u202f", " ", "_", " ", `\n`, "\n", `\r`, "\n", `\t`, " ")

var terminalColor = regexp.MustCompile("\x1b\\[[0-9;]*m")

// minDistinct is how many different words a recovery key has at the least.
// 24 random picks from 2048 words with more than four repeats do not happen.
// A log that says "normal" or "error" on every line has one or two: those
// are BIP39 words too.
const minDistinct = 20

// maxWordRun is the longest run searched for a key. Each start in a run has
// one chance in 256 to pass the checksum, so a long table of such words
// would be refused by chance.
const maxWordRun = 4 * WordCount

// hasWords looks for the recovery words among the runs of BIP39 words in
// text. Anything that is not a letter separates words, and so do one and
// two letters, as in <li> or "w1", and the word skip, for "Word 1:" labels.
// A run of exactly 24 counts even when its checksum is wrong, because a
// list with one word copied wrong still gives most of the key away. In a
// longer run, with a title or a second copy, the checksum has to pick the
// words out. Words in alphabetical order are a page of a dictionary.
func hasWords(text, skip string) bool {
	var run []string
	isKey := func(w []string) bool {
		s := slices.Clone(w)
		slices.Sort(s)
		return !slices.Equal(s, w) && len(slices.Compact(s)) >= minDistinct
	}
	found := func() bool {
		if len(run) == WordCount {
			return isKey(run)
		}
		for i := 0; len(run) <= maxWordRun && i+WordCount <= len(run); i++ {
			if w := run[i : i+WordCount]; isKey(w) {
				if _, err := FromWords(w); err == nil {
					return true
				}
			}
		}
		return false
	}
	for w := range strings.FieldsFuncSeq(strings.ToLower(text), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if len(w) < 3 || w == skip {
			continue
		}
		if _, ok := wordIndex[w]; ok {
			run = append(run, w)
			continue
		}
		if found() {
			return true
		}
		run = run[:0]
	}
	return found()
}

// wrap stands for a line end, with the indent or quote marks after it, so
// that a share an editor wrapped in the middle of a group is still whole.
const wrap = "\x01"

var (
	lineEnd = regexp.MustCompile(`\r?\n[ \t>]*`)
	// shareForm is a share the way init prints it: eight groups of seven
	// and one of five, with hyphens or spaces between them. bareShare is a
	// file that is one share typed without separators.
	shareForm = regexp.MustCompile(`\b(?:(?:[0-9A-Za-z]\x01?){7}(?:[\s\x01]*-[\s\x01]*|[\s\x01]+)){8}(?:[0-9A-Za-z]\x01?){4}[0-9A-Za-z]\b`)
	bareShare = regexp.MustCompile(`^\s*[0-9A-Za-z]{61}\s*$`)
)

func hasShare(text string) bool {
	if bareShare.MatchString(text) {
		return isShare(text)
	}
	for _, view := range []string{text, lineEnd.ReplaceAllString(text, wrap)} {
		for {
			at := shareForm.FindStringIndex(view)
			if at == nil {
				break
			}
			if isShare(view[at[0]:at[1]]) {
				return true
			}
			view = view[at[0]+1:]
		}
	}
	return false
}

// minLetters is how many letters past F a share has at the least. About
// half of its 61 characters are; fewer than 12 happens once in millions of
// shares. A table of counters or short hashes has almost none.
const minLetters = 12

// isShare decodes s. The checksum has only 16 bits, so it is the last test.
func isShare(s string) bool {
	s = strings.ReplaceAll(strings.Join(strings.Fields(s), ""), wrap, "")
	letters := 0
	for _, r := range NormalizeShare(s) {
		if r > 'F' {
			letters++
		}
	}
	if letters < minLetters {
		return false
	}
	threshold, _, _, err := decodeShare(s)
	return err == nil && threshold >= 2 && threshold <= MaxShares
}
