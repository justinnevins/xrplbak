package main

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/justinnevins/xrplbak/internal/backup"
	"github.com/justinnevins/xrplbak/internal/container"
	"github.com/justinnevins/xrplbak/internal/crypto"
	"github.com/justinnevins/xrplbak/internal/testsupport/posix"
)

// includeFile runs a backup dry run with one --include of this content,
// under a name that says nothing.
func includeFile(t *testing.T, w *world, body []byte) result {
	t.Helper()
	p := filepath.Join(t.TempDir(), "notes.txt")
	must(t, os.WriteFile(p, body, 0o600))
	return w.run("", "backup", "--config", w.cfgPath, "--validators", w.valPath, "--key", w.keyFile, "--no-settings", "--out", t.TempDir(), "--include", p)
}

func wantRefused(t *testing.T, r result, what string) {
	t.Helper()
	if r.code == exitOK || !strings.Contains(r.out, "refused") || !strings.Contains(r.out, what) {
		t.Errorf("exit %d, want a refusal that says %q", r.code, what)
	}
	if strings.Contains(r.out, "bundle written") {
		t.Error("a bundle was written")
	}
}

// initOutput runs the real init and returns what it prints, so the tests
// use the list the operator copies.
func initOutput(t *testing.T, extra ...string) string {
	t.Helper()
	posix.Need(t)
	w := &world{t: t}
	r := w.run("", append([]string{"init", "--out", t.TempDir(), "--yes"}, extra...)...)
	if r.code != exitOK {
		t.Fatalf("init: exit %d", r.code)
	}
	return r.out
}

func utf16le(s string) []byte {
	b := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

// F-117: --include accepted the tool's own key file under any name that
// does not end in .key.
func TestF117KeyFileAsInclude(t *testing.T) {
	w := newWorld(t, 117)
	plain := w.key.Encode()
	wrapped, err := w.key.EncodeWrapped([]byte("pass"))
	must(t, err)
	damaged := append([]byte{}, plain[:60]...)
	for name, b := range map[string][]byte{"plain": plain, "wrapped": wrapped, "cut off": damaged} {
		t.Run(name, func(t *testing.T) { wantRefused(t, includeFile(t, w, b), "xrplbak key file") })
	}
}

// F-117: the 24 recovery words were accepted in any form.
func TestF117RecoveryWordsAsInclude(t *testing.T) {
	w := newWorld(t, 118)
	words := w.root.ToWords()
	line := strings.Join(words, " ")
	var numbered []string
	for _, l := range strings.Split(initOutput(t), "\n") {
		if regexp.MustCompile(`^\s+\d+\. [a-z]`).MatchString(l) {
			numbered = append(numbered, l)
		}
	}
	if len(numbered) != 4 {
		t.Fatalf("init printed %d lines of numbered words, want 4", len(numbered))
	}
	list := strings.Join(numbered, "\n") + "\n"
	wrong := append([]string{}, words...)
	wrong[3], wrong[4] = "zoo", "zoo"
	for name, body := range map[string]string{
		"one line":            line + "\n",
		"no newline":          line,
		"one per line":        strings.Join(words, "\n") + "\n",
		"Windows lines":       strings.Join(words, "\r\n") + "\r\n",
		"commas":              strings.Join(words, ", "),
		"the list init shows": list,
		"numbers touch":       strings.ReplaceAll(list, ". ", "."),
		"numbers, brackets":   strings.ReplaceAll(list, ". ", ") "),
		"upper case":          strings.ToUpper(list),
		"a word is wrong":     strings.Join(wrong, " "),
		"UTF-16":              string(utf16le(list)),
		// Found in review: init says to keep the account address with the
		// words, so this is what a saved file looks like.
		"with the account":  list + "\n  writer account:  " + w.writer.Address() + "\n  epoch:           0\n",
		"all init prints":   initOutput(t),
		"under a title":     "Recovery key for the validator\n\n" + list,
		"in JSON":           `{"words":"` + line + `"}`,
		"pasted twice":      line + "\n" + line + "\n",
		"UTF-8 with a mark": "\ufeff" + line,
		// Found in a second review: labels, web pages and terminals.
		"Word 1: labels":    labelled("Word %d: %s\n", words),
		"word1= labels":     labelled("word%d=%s\n", words),
		"HTML list":         labelled("<li id=\"%d\">%s</li>\n", words),
		"JSON with escapes": `{"note":"` + strings.Join(words, `\n`) + `"}`,
		"terminal colors":   labelled("%2d. \x1b[1m%s\x1b[0m\n", words),
	} {
		t.Run(name, func(t *testing.T) { wantRefused(t, includeFile(t, w, []byte(body)), "24 recovery words") })
	}
}

// labelled writes each word with its number in the given form.
func labelled(form string, words []string) string {
	var b strings.Builder
	for i, w := range words {
		fmt.Fprintf(&b, form, i+1, w)
	}
	return b.String()
}

// F-117: a share has a checksum, so it is recognized wherever it stands.
func TestF117RecoveryShareAsInclude(t *testing.T) {
	w := newWorld(t, 119)
	shares, err := w.root.Split(3, 2)
	must(t, err)
	s := shares[1]
	out := initOutput(t, "--shares", "3")
	i := strings.Index(out, "  share 2 of 3:")
	if i < 0 {
		t.Fatal("init printed no share 2 of 3")
	}
	printed := strings.SplitN(out[i:], "\n", 2)[0]
	mid := strings.Index(s[30:], "-") + 31
	for name, body := range map[string]string{
		"alone":             s + "\n",
		"all of them":       strings.Join(shares, "\n") + "\n",
		"as init shows it":  printed + "\n",
		"in a longer note":  "Keep this safe.\nMy share is " + s + ", the others are with Ann.\n",
		"lower case":        strings.ToLower(s),
		"spaces":            "share 2 of 3: " + strings.ReplaceAll(s, "-", " "),
		"spaces, in a note": "shares\nshare 2 of 3: " + strings.ReplaceAll(s, "-", " ") + "\nend\n",
		"no groups":         strings.ReplaceAll(s, "-", ""),
		"over two lines":    s[:mid] + "\n" + s[mid:] + "\n",
		"O and I typed":     strings.NewReplacer("0", "O", "1", "I").Replace(s),
		"UTF-16":            string(utf16le(printed + "\r\n")),
		// Found in review: the text around a share must not hide it.
		"label after":         s + ": Ann has it\n",
		"numbered, no space":  "2)" + s + "\n",
		"assignment":          "SHARE2=" + s + "\n",
		"CSV":                 "2," + s + ",Ann\n",
		"joined":              strings.Join(shares, ";"),
		"JSON":                `[{"share":"` + s + `","holder":"Ann"}]`,
		"HTML":                "<td>" + s + "</td>",
		"spaces, then a name": "share 2 of 3: " + strings.ReplaceAll(s, "-", " ") + " (Ann)\n",
		"wrapped in a group":  "Shares\n  share 2 of 3:  " + s[:mid+3] + "\n" + s[mid+3:] + "\nend\n",
		// Found in a second review: word processors and quoted mail.
		"non-breaking hyphens": strings.ReplaceAll(s, "-", "\u2011"),
		"en dashes":            strings.ReplaceAll(s, "-", "\u2013"),
		"non-breaking spaces":  strings.ReplaceAll(s, "-", "\u00a0"),
		"italics":              "_" + s + "_",
		"JSON with escapes":    `{"note":"mine\n` + s + `\nend"}`,
		"terminal colors":      "\x1b[1m" + s + "\x1b[0m",
		"wrapped, quoted":      "> share 2 of 3:  " + s[:mid+3] + "\n> " + s[mid+3:] + "\n",
	} {
		t.Run(name, func(t *testing.T) { wantRefused(t, includeFile(t, w, []byte(body)), "recovery share") })
	}
}

// Ordinary files must still go in, byte for byte, among them ones that
// only resemble the refused forms.
func TestF117OrdinaryIncludesStillWork(t *testing.T) {
	w := newWorld(t, 120)
	words := w.root.ToWords()
	sorted := slices.Clone(words)
	slices.Sort(sorted)
	backwards := slices.Clone(words)
	slices.Reverse(backwards)
	shares, err := w.root.Split(3, 2)
	must(t, err)
	broken := []byte(shares[0])
	if broken[0]++; broken[10] == 'A' {
		broken[10] = 'B'
	} else {
		broken[10] = 'A'
	}
	cfg, err := os.ReadFile(w.cfgPath)
	must(t, err)
	for name, body := range map[string][]byte{
		"empty":                   nil,
		"23 words":                []byte(strings.Join(words[:23], " ")),
		"25 words, not a key":     []byte(strings.Join(backwards, " ") + " zoo"),
		"a word list":             []byte(strings.Join(slices.Repeat(backwards, 20), "\n")),
		"24 words, one not BIP39": []byte(strings.Join(words[:23], " ") + " rippled"),
		// Found in a second review: status words are BIP39 words too.
		"a status per hour":     []byte(hours("normal")),
		"changing statuses":     []byte(hours("normal", "ready", "error", "online", "idle", "pass")),
		"a dictionary page":     []byte("3.\n" + strings.Join(sorted, "\n") + "\n"),
		"a config":              cfg,
		"magic later in a file": []byte("# XBKK is the key file magic\n"),
		"a bundle":              w.plan.Bundle,
		"base32 without a sum":  broken,
		"sha256 sums":           []byte(strings.Repeat("0123456789abcdef", 4) + "  file.txt\n"),
		"a systemd unit":        []byte("[Unit]\nDescription=xrpld\nAfter=network-online.target\n\n[Service]\nExecStart=/usr/bin/xrpld\nRestart=on-failure\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if r := includeFile(t, w, body); r.code != exitOK {
				t.Errorf("exit %d, want 0", r.code)
			}
			// The bundle holds the file's own bytes.
			p := filepath.Join(t.TempDir(), "notes.txt")
			must(t, os.WriteFile(p, body, 0o600))
			plan, err := backup.Build(backup.Options{ConfigPath: w.cfgPath, Includes: []string{p}, Key: w.key, Seq: 1})
			must(t, err)
			kb := w.key.Key.BundleKey(plan.BackupID)
			packed, err := crypto.OpenBundle(kb, plan.BackupID, plan.Bundle)
			must(t, err)
			raw, err := container.Unpack(packed)
			must(t, err)
			entries, err := container.Decode(raw)
			must(t, err)
			i := slices.IndexFunc(entries, func(e container.Entry) bool { return e.Path == p })
			if i < 0 || !bytes.Equal(entries[i].Data, body) {
				t.Error("the bundle does not hold the file's own bytes")
			}
		})
	}
}

// hours is one status line for each hour of a day.
func hours(states ...string) string {
	var b strings.Builder
	for h := range 24 {
		fmt.Fprintf(&b, "%02d:00 %s\n", h, states[h%len(states)])
	}
	return b.String()
}

// Found in review: a share's checksum has 16 bits, so a file with many
// candidates is refused by chance, and there is no override. Each shape is
// tried as many small files and as one large file.
func TestF117NoFileIsRefusedByChance(t *testing.T) {
	r := rand.New(rand.NewSource(117))
	id := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[r.Intn(32)]
		}
		return string(b)
	}
	sevens := func(cell func() string, last func() string) string {
		var b strings.Builder
		for range 8 {
			b.WriteString(cell() + " ")
		}
		return b.String() + last() + "\n"
	}
	counter := func() string { return fmt.Sprintf("1%06d", r.Intn(1e6)) }
	states := []string{"normal", "critical", "ready", "error", "idle", "online", "true", "pass"}
	for name, line := range map[string]func() string{
		"trace log": func() string {
			return fmt.Sprintf("%013d %016x%016x %016x\n", 1_700_000_000_000+r.Int63n(1e9), r.Uint64(), r.Uint64(), r.Uint64())
		},
		"61 digits":           func() string { return fmt.Sprintf("2026%057d\n", r.Uint64()) },
		"counters, a number":  func() string { return sevens(counter, func() string { return fmt.Sprintf("%05d", r.Intn(1e5)) }) },
		"counters, a state":   func() string { return sevens(counter, func() string { return "READY" }) },
		"serial numbers":      func() string { return id(7) + "\n" },
		"serial numbers, row": func() string { return id(7) + " " },
		"status log": func() string {
			return fmt.Sprintf("2026-12-29 %02d:%02d %s\n", r.Intn(24), r.Intn(60), states[r.Intn(len(states))])
		},
		"mostly one status": func() string {
			if r.Intn(24) == 0 {
				return "12:00 critical\n"
			}
			return "12:00 normal\n"
		},
	} {
		fill := func(size int) []byte {
			var b strings.Builder
			for b.Len() < size {
				b.WriteString(line())
			}
			return []byte(b.String())
		}
		for i := range 40 {
			if own := crypto.OwnSecret(fill(30_000)); own != "" {
				t.Errorf("%s: small file %d refused as %s", name, i, own)
				break
			}
		}
		big := bytes.Repeat(fill(1<<20), 50)
		start := time.Now()
		if own := crypto.OwnSecret(big); own != "" {
			t.Errorf("%s: large file refused as %s", name, own)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %d MB took %v", name, len(big)>>20, d)
		}
	}
}

// Found in a third review: in a long table whose only words are BIP39 words,
// one of the many runs of 24 passes the 8-bit checksum.
func TestF117InventoryIsNotRefused(t *testing.T) {
	items := strings.Fields("apple banana bread butter cabbage carbon cherry coconut coffee copper corn cotton cream diamond diesel egg fruit garlic ginger glass grape honey lemon mango olive onion orange paper")
	r := rand.New(rand.NewSource(117))
	for i := range 100 {
		var b strings.Builder
		for n := range 1500 {
			fmt.Fprintf(&b, "%d,%s,%d\n", n, items[r.Intn(len(items))], r.Intn(500))
		}
		if own := crypto.OwnSecret([]byte(b.String())); own != "" {
			t.Fatalf("inventory %d refused as %s", i, own)
		}
	}
}

// Every split init allows is recognized, not only the one above.
func TestF117EveryShareSizeIsRecognized(t *testing.T) {
	w := newWorld(t, 121)
	for _, n := range []int{2, crypto.MaxShares} {
		shares, err := w.root.Split(n, n)
		must(t, err)
		wantRefused(t, includeFile(t, w, []byte(shares[n-1])), "recovery share")
	}
}
