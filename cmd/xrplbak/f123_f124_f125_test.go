package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/justinnevins/xrplbak/internal/backup"
	"github.com/justinnevins/xrplbak/internal/chunk"
	"github.com/justinnevins/xrplbak/internal/crypto"
	"github.com/justinnevins/xrplbak/internal/discover"
	"github.com/justinnevins/xrplbak/internal/pubattest"
	"github.com/justinnevins/xrplbak/internal/testsupport/fake"
	"github.com/justinnevins/xrplbak/internal/xrpl"
	"github.com/justinnevins/xrplbak/internal/xrpl/codec"
)

// manifestTxs returns the indexes in the ledger's history of the
// transactions that carry manifest parts of backup id.
func (w *world) manifestTxs(id []byte) []int {
	var at []int
	for i, tx := range w.ledger.Txs {
		for _, m := range tx.Memos {
			if p, ok := chunk.Decode(m); ok && p.Type == chunk.TypeManifest && p.BackupID == [16]byte(id) {
				at = append(at, i)
			}
		}
	}
	return at
}

// F-123: attest-verify judges which attestation key is current by the order
// of the transactions it reads. A dump whose entries are out of ledger order
// made a replaced key read as current.
func TestF123DumpOrderDoesNotChangeTheAttestation(t *testing.T) {
	w := newWorld(t, 3)
	noSleep(t)
	w.ledger.Batch = true // delegation, attestation and anchor share a ledger
	vpk, master := validatorKey(t)
	account := w.writer.Address()
	newKey := func(dseq uint32) *attestKey {
		_, priv, err := ed25519.GenerateKey(nil)
		must(t, err)
		return &attestKey{VPK: vpk, DSeq: dseq, Priv: priv}
	}
	seq := uint32(1)
	submit := func(k *attestKey) {
		seq++
		sig := hex.EncodeToString(ed25519.Sign(master, []byte(pubattest.DelegationString(vpk, account, k.pub(), k.DSeq))))
		o := backup.Options{ConfigPath: w.cfgPath, ValidatorsPath: w.valPath, Key: w.key, Seq: seq}
		must(t, doSubmit(o, w.ledger, "fake", w.writer, t.TempDir(), 0, false, true, "auto", "", "", nil, k, sig, "", "", submitExtras{}))
	}
	k1 := newKey(1)
	submit(k1)
	submit(newKey(2)) // replaces key 1
	// Whoever kept key 1 posts an attestation with it.
	seq++
	p := w.build(seq, w.cfgPath, w.valPath)
	memo, err := pubattest.DelegatedMemo(vpk, account, k1.Priv, 1, p.Manifest.Epoch, p.Manifest.Seq, p.Manifest.BackupID)
	must(t, err)
	s := &backup.Submitter{Client: w.ledger, Writer: w.writer, Key: w.key, Sleep: func(time.Duration) {}, AttestMemo: &memo}
	must(t, s.Submit(p))

	verdict := func(name string) string {
		r := w.run("", "attest-verify", "--dump", w.dumpFile(name), "--account", account, "--validator-key", vpk)
		return fmt.Sprintf("exit %d\n%s", r.code, strings.ReplaceAll(r.out, name, "NAME"))
	}
	honest := verdict("honest")
	if !strings.Contains(honest, "attestation key 2") {
		t.Fatalf("the honest history does not name key 2:\n%s", honest)
	}
	orig := slices.Clone(w.ledger.Txs)
	for i := range orig { // each transaction in turn moves to the end of the file
		w.ledger.Txs = append(slices.Delete(slices.Clone(orig), i, i+1), orig[i])
		if got := verdict(fmt.Sprintf("moved%d", i)); got != honest {
			t.Errorf("entry %d moved to the end changes the verdict", i)
		}
	}
	slices.Reverse(w.ledger.Txs)
	if got := verdict("reversed"); got != honest {
		t.Error("a reversed file changes the verdict")
	}
	// A server that does not list the oldest first gets the same verdict.
	srv := ledgerServer(w, false)
	defer srv.Close()
	for i := range orig {
		w.ledger.Txs = append(slices.Delete(slices.Clone(orig), i, i+1), orig[i])
		r := w.run("", "attest-verify", "--rpc", srv.URL, "--account", account, "--validator-key", vpk)
		if r.code != exitOK || !strings.Contains(r.out, "attestation key 2") {
			t.Errorf("server lists entry %d last: exit %d, or another verdict", i, r.code)
		}
	}

	// Found in review: whoever kept key 1 posts with a ticket, which has
	// Sequence 0, in the ledger that replaced key 1. It still comes after.
	w.ledger.Txs = slices.Clone(orig)
	var replaced uint32
	for i := range w.ledger.Txs {
		for _, m := range w.ledger.Txs[i].Memos {
			if d, ok := pubattest.DecodeDelegation(m); ok && d.DSeq == 2 {
				replaced = w.ledger.Txs[i].LedgerIndex
			}
			if string(m.Data) == string(memo.Data) {
				w.ledger.Txs[i].LedgerIndex, w.ledger.Txs[i].Sequence = replaced, 0
			}
		}
	}
	if got := verdict("ticket"); !strings.Contains(got, "attestation key 2") || !strings.Contains(got, "WARNING") {
		t.Errorf("a ticketed attestation by the replaced key is not reported:\n%s", got)
	}
}

// ownSlice hands out its own record slice, as a client may.
type ownSlice struct{ *fake.Ledger }

func (o ownSlice) AccountTx(string) ([]xrpl.TxRecord, xrpl.Range, error) {
	return o.Txs, xrpl.Range{Min: 1000, Max: 9999}, nil
}

// F-123, inside discovery: a replayed copy of the selected backup's own
// manifest part, listed first, moved the backup to the copy's ledger and
// hid that a manifest landed after it. The finding's repro does not go
// through a dump, so discovery must not depend on its client's order.
func TestF123ReplayListedFirstHidesNothing(t *testing.T) {
	w := newWorld(t, 41)
	w.postAt(w.keyAt(1), 1, false) // epoch 1, not readable with the epoch 0 key
	keys := discover.FileKeys{E: 0, Key: w.key.Key}
	run := func() (uint32, int, int) {
		res, err := discover.Run(ownSlice{w.ledger}, keys, w.writer.Address(), 0)
		must(t, err)
		return res.Latest.Ledger, res.RejectedAfter, len(res.Warnings)
	}
	cp := w.ledger.Txs[w.manifestTxs(w.plan.BackupID)[0]]
	cp.Hash, cp.LedgerIndex = strings.Repeat("CD", 32), 5000
	orig := w.ledger.Txs
	w.ledger.Txs = append(slices.Clone(orig), cp)
	l1, a1, n1 := run()
	if a1 != 1 {
		t.Fatalf("RejectedAfter %d in ledger order, want 1", a1)
	}
	w.ledger.Txs = append([]xrpl.TxRecord{cp}, orig...)
	first := w.ledger.Txs[1].Hash
	if l2, a2, n2 := run(); l2 != l1 || a2 != a1 || n2 != n1 {
		t.Errorf("replay first: ledger %d, RejectedAfter %d, %d warnings; in ledger order %d, %d, %d", l2, a2, n2, l1, a1, n1)
	}
	if w.ledger.Txs[1].Hash != first || w.ledger.Txs[0].Hash != cp.Hash {
		t.Error("discovery reordered its client's own records")
	}
}

// sameLedgerWorld puts an epoch 1 manifest in the ledger that holds part 0
// of the epoch 0 backup, or shift ledgers away from it.
func sameLedgerWorld(t *testing.T, shift int) *world {
	t.Helper()
	w := newWorld(t, 42)
	p := w.postAt(w.keyAt(1), 1, false)
	l0 := w.ledger.Txs[w.manifestTxs(w.plan.BackupID)[0]].LedgerIndex
	for _, i := range w.manifestTxs(p.BackupID) {
		w.ledger.Txs[i].LedgerIndex = uint32(int(l0) + shift)
	}
	return w
}

// F-124: a manifest that does not open and shares the selected backup's
// ledger may be the newer one, so it counts as landed after.
func TestF124SameLedgerCountsAsAfter(t *testing.T) {
	for shift, want := range map[int]int{-1: 0, 0: 1, 1: 1} {
		w := sameLedgerWorld(t, shift)
		res, err := discover.Run(w.ledger, discover.FileKeys{E: 0, Key: w.key.Key}, w.writer.Address(), 0)
		must(t, err)
		if res.RejectedAfter != want {
			t.Errorf("%+d ledgers: RejectedAfter %d, want %d", shift, res.RejectedAfter, want)
		}
		r := w.run("", "verify", "--dump", w.dumpFile("v"), "--key", w.keyFile)
		if got := strings.Contains(r.out, "may not be the newest"); r.code != exitOK || got != (want == 1) {
			t.Errorf("%+d ledgers: exit %d, warned %v", shift, r.code, got)
		}
	}
}

// The tombstone check reads the same count, so it refuses in that case too.
func TestF124SameLedgerTombstoneIsFlagged(t *testing.T) {
	for shift, want := range map[int]bool{-1: false, 0: true} {
		w := sameLedgerWorld(t, shift)
		w.dropAnchor() // the epoch 1 anchor alone would flag it
		o := backup.Options{ConfigPath: w.cfgPath, Key: w.key, Tombstone: true}
		_, err := bindPlan(&o, w.ledger, w.key, w.writer.Address())
		if got := err != nil && strings.Contains(err.Error(), "landed after the newest backup"); got != want {
			t.Errorf("%+d ledgers: flagged %v, want %v (%v)", shift, got, want, err)
		}
	}
}

// cutOptions is a seq 2 backup with a manifest of several parts.
func (w *world) cutOptions() backup.Options {
	w.t.Helper()
	var incs []string
	for i := 0; i < 12; i++ {
		p := filepath.Join(w.dir, fmt.Sprintf("inc-with-a-fairly-long-descriptive-name-%04d.conf", i))
		must(w.t, os.WriteFile(p, []byte(fmt.Sprintf("v=%d\n", i)), 0o600))
		incs = append(incs, p)
	}
	return backup.Options{ConfigPath: w.cfgPath, ValidatorsPath: w.valPath, Includes: incs, Key: w.key, Seq: 2}
}

// cutRun submits o one transaction at a time and loses the connection after
// parts manifest parts landed. It returns the plan and the --out folder.
func (w *world) cutRun(o backup.Options, parts int) (*backup.Plan, string) {
	w.t.Helper()
	p, err := backup.Build(o)
	must(w.t, err)
	out := w.t.TempDir()
	noSleep(w.t)
	c := &diesAfter{w.ledger, len(p.Chunks) + parts}
	if err := doSubmit(o, c, "fake", w.writer, out, 0, false, true, "off", "", "", nil, nil, "", "", "", submitExtras{}); err == nil {
		w.t.Fatal("the cut run reported success")
	}
	if n := len(w.manifestTxs(p.BackupID)); n != parts || parts >= p.ManifestParts {
		w.t.Fatalf("%d of %d manifest parts landed, want %d and an incomplete set", n, p.ManifestParts, parts)
	}
	return p, out
}

const incompleteNewer = "newer backup was started but is incomplete"

// newerWarning returns the F-125 warning line in out, or "".
func newerWarning(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "WARNING") && strings.Contains(l, incompleteNewer) {
			return l
		}
	}
	return ""
}

// F-125: a run cut off between two manifest parts leaves a newer backup
// that cannot be opened. Justin's decision, 2026-12-29: verify and restore
// carry on with the older complete backup, exit 0, and say so clearly. A
// host that dies during a backup is when someone needs the last good one.
func TestF125CutRunWarnsAndCarriesOn(t *testing.T) {
	for _, parts := range []int{1, 3} {
		w := newWorld(t, 125)
		p, _ := w.cutRun(w.cutOptions(), parts)
		check := func(state string) {
			t.Helper()
			for _, cmd := range []string{"verify", "restore"} {
				r := w.run("", cmd, "--dump", w.dumpFile("cut"), "--words-file", w.words, "--account", w.writer.Address(), "--bundle", w.bundle)
				if r.code != exitOK || !strings.Contains(r.out, "selected: epoch 0 seq 1, id "+w.plan.Manifest.BackupID[:16]) {
					t.Errorf("%s, %s: exit %d, want 0 on the older backup", state, cmd, r.code)
				}
				l := newerWarning(r.out)
				for _, want := range []string{p.Manifest.BackupID[:16], w.plan.Manifest.BackupID[:16], "may not be the newest", fmt.Sprintf("%d of %d", parts, p.ManifestParts)} {
					if !strings.Contains(l, want) {
						t.Errorf("%s, %s: the warning does not say %q: %q", state, cmd, want, l)
					}
				}
			}
		}
		check("the anchor names the older backup") // what a cut run leaves
		w.dropAnchor()
		check("no anchor")
	}
}

// When the anchor names the incomplete backup, it was complete once, and
// the refusal stays: exit 5.
func TestF125AnchorOnTheIncompleteOneStillRefuses(t *testing.T) {
	w := newWorld(t, 125)
	p, err := backup.Build(w.cutOptions())
	must(t, err)
	w.submit(p)
	w.dropTx(&w.ledger.Txs[w.manifestTxs(p.BackupID)[1]])
	for _, cmd := range []string{"verify", "restore"} {
		r := w.run("", cmd, "--dump", w.dumpFile("a"), "--words-file", w.words, "--account", w.writer.Address())
		if r.code != exitIncomplete {
			t.Errorf("%s: exit %d, want %d", cmd, r.code, exitIncomplete)
		}
		// The refusal says why. "Was started" would be wrong here.
		if l := newerWarning(r.out); l != "" {
			t.Errorf("%s: also prints %q", cmd, l)
		}
	}
}

// What an old cut run left is history once a later backup is complete, and
// a run that was resumed is not a newer backup than itself.
func TestF125NoWarningForHistoryOrAResumedRun(t *testing.T) {
	quiet := func(t *testing.T, w *world, id string) {
		t.Helper()
		r := w.run("", "verify", "--dump", w.dumpFile("q"), "--words-file", w.words, "--account", w.writer.Address())
		if r.code != exitOK || !strings.Contains(r.out, "id "+id[:16]) || newerWarning(r.out) != "" {
			t.Errorf("exit %d, want 0 on %s; warning %q", r.code, id[:16], newerWarning(r.out))
		}
	}
	t.Run("later backup", func(t *testing.T) {
		w := newWorld(t, 125)
		w.cutRun(w.cutOptions(), 2)
		p := w.build(2, w.cfgPath, w.valPath)
		w.submit(p)
		quiet(t, w, p.Manifest.BackupID)
	})
	t.Run("resumed", func(t *testing.T) {
		w := newWorld(t, 125)
		o := w.cutOptions()
		p, out := w.cutRun(o, 2)
		must(t, doSubmit(o, w.ledger, "fake", w.writer, out, 0, false, true, "off", "", "", nil, nil, "", "", "", submitExtras{}))
		quiet(t, w, p.Manifest.BackupID)
		// Even when the abandoned parts are seen again after it.
		cp := w.ledger.Txs[w.manifestTxs(p.BackupID)[0]]
		cp.Hash, cp.LedgerIndex = strings.Repeat("EF", 32), 6000
		w.ledger.Txs = append(w.ledger.Txs, cp)
		quiet(t, w, p.Manifest.BackupID)
	})
}

// "After" is the F-124 rule: one part in the selected backup's ledger or a
// later one is enough.
func TestF125WhichPartsCount(t *testing.T) {
	for _, c := range []struct {
		name string
		at   [2]int // the two landed parts, relative to the selected backup
		warn bool
	}{
		{"both before", [2]int{-2, -1}, false},
		{"last in the same ledger", [2]int{-1, 0}, true},
		{"first in the same ledger", [2]int{0, -1}, true},
	} {
		w := newWorld(t, 125)
		p, _ := w.cutRun(w.cutOptions(), 2)
		l0 := int(w.ledger.Txs[w.manifestTxs(w.plan.BackupID)[0]].LedgerIndex)
		for i, at := range w.manifestTxs(p.BackupID) {
			w.ledger.Txs[at].LedgerIndex = uint32(l0 + c.at[i])
		}
		r := w.run("", "verify", "--dump", w.dumpFile("w"), "--words-file", w.words, "--account", w.writer.Address())
		if got := newerWarning(r.out) != ""; r.code != exitOK || got != c.warn {
			t.Errorf("%s: exit %d, warned %v, want %v", c.name, r.code, got, c.warn)
		}
		if !strings.Contains(r.out, "2 of ") {
			t.Errorf("%s: the incomplete manifest is not mentioned at all", c.name)
		}
	}
}

// A source that gives no ledger index cannot say what landed first, so the
// warning is printed.
func TestF125UnknownLedgerWarns(t *testing.T) {
	for _, c := range []struct {
		name           string
		selected, part bool // which ledger index is unknown
	}{{"incomplete one unknown", false, true}, {"selected one unknown", true, false}} {
		w := newWorld(t, 125)
		p, _ := w.cutRun(w.cutOptions(), 2)
		for _, i := range w.manifestTxs(p.BackupID) {
			w.ledger.Txs[i].LedgerIndex = 1001 // before the selected backup
			if c.part {
				w.ledger.Txs[i].LedgerIndex = 0
			}
		}
		if c.selected {
			for _, i := range w.manifestTxs(w.plan.BackupID) {
				w.ledger.Txs[i].LedgerIndex = 0
			}
		}
		r := w.run("", "verify", "--dump", w.dumpFile("u"), "--words-file", w.words, "--account", w.writer.Address())
		if newerWarning(r.out) == "" {
			t.Errorf("%s: exit %d, no warning", c.name, r.code)
		}
	}
}

// A backup started after a tombstone and cut off: the tombstone still
// decides the exit code, and the warning is still printed.
func TestF125CutRunAfterATombstone(t *testing.T) {
	w := newWorld(t, 125)
	w.postAt(w.key, 2, true)
	o := w.cutOptions()
	o.Seq = 3
	w.cutRun(o, 2)
	r := w.run("", "verify", "--dump", w.dumpFile("t"), "--words-file", w.words, "--account", w.writer.Address())
	if r.code != exitIncomplete || newerWarning(r.out) == "" {
		t.Errorf("exit %d, want %d; warning %q", r.code, exitIncomplete, newerWarning(r.out))
	}
}

// Only a manifest that opened proves that a cut run was finished. A whole
// one with the same id that does not open is junk, and must not take the
// warning away, wherever it landed.
func TestF125JunkDoesNotHideTheWarning(t *testing.T) {
	w := newWorld(t, 125)
	p, _ := w.cutRun(w.cutOptions(), 2)
	memo, err := chunk.Encode(chunk.TypeManifest, p.BackupID, 0, 1, make([]byte, crypto.ManifestNonceLen), make([]byte, 64))
	must(t, err)
	junk := w.ledger.Txs[0]
	junk.Hash, junk.LedgerIndex, junk.Sequence, junk.Memos = strings.Repeat("EE", 32), 1001, 0, []codec.Memo{memo}
	w.ledger.Txs = append([]xrpl.TxRecord{junk}, w.ledger.Txs...)
	r := w.run("", "verify", "--dump", w.dumpFile("j"), "--words-file", w.words, "--account", w.writer.Address())
	if !strings.Contains(r.out, "1 rejected") {
		t.Fatal("the junk manifest was not read as one")
	}
	if l := newerWarning(r.out); !strings.Contains(l, "junk") {
		t.Errorf("exit %d, want the warning, with junk as a possible cause: %q", r.code, l)
	}
}

// The next backup's plan prints the warning too, about the very backup it
// resumes, so the warning has to say how to finish it.
func TestF125WarningSaysHowToFinish(t *testing.T) {
	w := newWorld(t, 125)
	w.cutRun(w.cutOptions(), 2)
	_, _, warns, err := backup.NextSeq(w.ledger, w.key, w.writer.Address())
	must(t, err)
	if got := strings.Join(warns, "\n"); !strings.Contains(got, incompleteNewer) || !strings.Contains(got, "same backup command again") {
		t.Errorf("the plan's warnings do not say how to finish the backup: %q", got)
	}
}

// F-123: one history, one report. The order of these warnings came from a
// map.
func TestF123OversizedWarningsKeepOneOrder(t *testing.T) {
	w := newWorld(t, 125)
	for i := byte(0); i < 6; i++ {
		id := slices.Repeat([]byte{i + 1}, 16)
		memo, err := chunk.Encode(chunk.TypeManifest, id, 0, chunk.MaxManifestParts+1, make([]byte, crypto.ManifestNonceLen), make([]byte, 64))
		must(t, err)
		tx := w.ledger.Txs[0]
		tx.Hash, tx.LedgerIndex, tx.Memos = strings.Repeat(fmt.Sprintf("%02X", i+1), 32), 3000+uint32(i), []codec.Memo{memo}
		w.ledger.Txs = append(w.ledger.Txs, tx)
	}
	first := ""
	for i := 0; i < 20; i++ {
		res, err := discover.Run(w.ledger, discover.FileKeys{E: 0, Key: w.key.Key}, w.writer.Address(), 0)
		must(t, err)
		if got := strings.Join(res.Warnings, "\n"); first == "" {
			first = got
		} else if got != first {
			t.Fatal("the same history gives its warnings in another order")
		}
	}
	if strings.Count(first, "above the limit") != 6 {
		t.Errorf("want 6 oversized warnings: %s", first)
	}
}

// Found in review: anyone holding the writer key can post many oversized
// manifests, and reading them must not take quadratic time.
func TestF123ManyOversizedManifestsReadFast(t *testing.T) {
	w := newWorld(t, 125)
	base := w.ledger.Txs[0]
	for i := 0; i < 200_000; i++ {
		id := fmt.Appendf(nil, "%016d", i)
		memo, err := chunk.Encode(chunk.TypeManifest, id, 0, chunk.MaxManifestParts+1, make([]byte, crypto.ManifestNonceLen), make([]byte, 17))
		must(t, err)
		base.Hash, base.LedgerIndex, base.Memos = fmt.Sprintf("%064d", i), 3000+uint32(i), []codec.Memo{memo}
		w.ledger.Txs = append(w.ledger.Txs, base)
	}
	start := time.Now()
	res, err := discover.Run(w.ledger, discover.FileKeys{E: 0, Key: w.key.Key}, w.writer.Address(), 0)
	must(t, err)
	if d := time.Since(start); res.Rejected != 200_000 || d > 15*time.Second {
		t.Errorf("%d rejected in %v", res.Rejected, d)
	}
}

// Found in review: with a key file one epoch behind, a newer run that was
// cut off and then finished is whole on the ledger but does not open. The
// warning about manifests that do not open covers it; "is incomplete" and
// the advice to finish it would be false.
func TestF125FinishedRunFromANewerEpoch(t *testing.T) {
	w := newWorld(t, 125)
	old := w.key
	w.key = w.keyAt(1)
	o := w.cutOptions()
	o.Seq = 1
	_, out := w.cutRun(o, 2)
	must(t, doSubmit(o, w.ledger, "fake", w.writer, out, 0, false, true, "off", "", "", nil, nil, "", "", "", submitExtras{}))
	w.key = old
	r := w.run("", "verify", "--dump", w.dumpFile("e"), "--key", w.keyFile)
	if r.code != exitOK || !strings.Contains(r.out, unopenedAfter) || newerWarning(r.out) != "" {
		t.Errorf("exit %d; want only the warning about a manifest that does not open, also got %q", r.code, newerWarning(r.out))
	}
}

// Found in review: account_tx also returns other accounts' transactions
// that touch this one. Their tickets say nothing about this account's order.
func TestF123AnotherAccountsTicket(t *testing.T) {
	recs := []xrpl.TxRecord{{LedgerIndex: 5, Account: "rA", Sequence: 3}, {LedgerIndex: 5, Account: "rB"}, {LedgerIndex: 5, Account: "rA", Sequence: 2}}
	xrpl.SortOldestFirst(recs, "rA")
	var own []uint32
	for _, r := range recs {
		if r.Account == "rA" {
			own = append(own, r.Sequence)
		}
	}
	if !slices.Equal(own, []uint32{2, 3}) {
		t.Errorf("own sequences in order %v, want 2 then 3", own)
	}
}

// An interrupted backup must not block a tombstone: the count that
// StaleTombstone reads is for manifests that are complete and do not open.
func TestF125CutRunDoesNotFlagATombstone(t *testing.T) {
	w := newWorld(t, 125)
	w.cutRun(w.cutOptions(), 2)
	o := backup.Options{ConfigPath: w.cfgPath, Key: w.key, Tombstone: true}
	if _, err := bindPlan(&o, w.ledger, w.key, w.writer.Address()); err != nil {
		t.Errorf("a tombstone after a cut run is flagged: %v", err)
	}
}
