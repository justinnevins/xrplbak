package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justinnevins/xrplbak/internal/backup"
	"github.com/justinnevins/xrplbak/internal/testsupport/fake"
	"github.com/justinnevins/xrplbak/internal/xrpl"
)

// F-127: submit wrote the bundle only after the anchor landed. A run that
// lost the connection at the anchor left a complete backup on the ledger
// with no bundle anywhere, and told the operator to "re-run the same
// command to resume" when that run starts a new backup at the next seq.

// bundleWatch records whether a bundle was on disk at the first submit.
type bundleWatch struct {
	*fake.Ledger
	dir        string
	sent, seen bool
}

func (b *bundleWatch) Submit(blob []byte) (string, error) {
	if !b.sent {
		m, _ := filepath.Glob(filepath.Join(b.dir, "*.bundle"))
		b.sent, b.seen = true, len(m) == 1
	}
	return b.Ledger.Submit(blob)
}

func TestF127BundleIsOnDiskBeforeAnythingIsSent(t *testing.T) {
	eachBatchMode(t, func(t *testing.T, batch string) {
		noSleep(t)
		w := newWorld(t, 81)
		l := emptyLedger(w)
		l.Batch = batch == "on"
		out := t.TempDir()
		c := &bundleWatch{Ledger: l, dir: out}
		_, err := submitSeq1(t, w, c, batch, out)
		must(t, err)
		if !c.sent || !c.seen {
			t.Fatalf("sent=%v, bundle on disk at the first submit=%v", c.sent, c.seen)
		}
	})
}

// The manifest landed and the anchor did not. The bundle is there, the
// backup restores in full with it, and the message says what a second run
// does.
func TestF127LostAnchorLeavesABackupThatRestores(t *testing.T) {
	noSleep(t)
	w := newWorld(t, 82)
	l := emptyLedger(w)
	out := t.TempDir()
	log, err := submitSeq1(t, w, &diesAfter{l, len(w.plan.Chunks) + w.plan.ManifestParts}, "off", out)
	if exitCode(err) != exitNetwork || !strings.Contains(err.Error(), "anchor") {
		t.Fatalf("setup: the run must stop at the anchor with exit %d, got %v", exitNetwork, err)
	}
	if strings.Contains(log, "to resume") {
		t.Errorf("the output promises a resume, but the next run is a new backup:\n%s", log)
	}
	if !strings.Contains(log, "starts a new backup at the next seq") {
		t.Errorf("the output does not say what the next run does:\n%s", log)
	}
	if m, _ := filepath.Glob(filepath.Join(out, "*.bundle")); len(m) != 1 {
		t.Fatalf("%d bundles written for a backup that is on the ledger, want 1", len(m))
	}
	r := w.run("", "restore", "--dump", onlyFile(t, out, ".dump.json"), "--words-file", w.words, "--account", w.writer.Address(), "--bundle", onlyFile(t, out, ".bundle"))
	if r.code != exitOK || strings.Contains(r.out, "PARTIAL") {
		t.Errorf("the landed backup does not restore in full: exit %d\n%s", r.code, r.out)
	}
	// The message is true: the next plan is seq 2.
	seq, _, _, err := backup.NextSeq(l, w.key, w.writer.Address())
	must(t, err)
	if seq != 2 {
		t.Errorf("the next run plans seq %d; the message says the next seq, 2", seq)
	}
}

// A run cut off before the manifest is complete does resume, and says so.
func TestF127RunCutBeforeTheManifestStillSaysResume(t *testing.T) {
	noSleep(t)
	w := newWorld(t, 83)
	// The last manifest part is missing.
	log, err := submitSeq1(t, w, &diesAfter{emptyLedger(w), len(w.plan.Chunks) + w.plan.ManifestParts - 1}, "off", t.TempDir())
	if err == nil {
		t.Fatal("setup: the run must fail")
	}
	if !strings.Contains(log, "re-run the same command") || strings.Contains(log, "every part of this backup is on the ledger") {
		t.Errorf("a run that can be resumed must say so:\n%s", log)
	}
}

// When the bundle cannot be written, nothing goes to the ledger.
func TestF127NothingIsSentWhenTheBundleCannotBeWritten(t *testing.T) {
	noSleep(t)
	w := newWorld(t, 84)
	l := emptyLedger(w)
	out := t.TempDir()
	// A folder sits where the bundle goes.
	p, err := backup.Build(backup.Options{ConfigPath: w.cfgPath, ValidatorsPath: w.valPath, Key: w.key, Seq: 1})
	must(t, err)
	must(t, os.Mkdir(filepath.Join(out, p.Manifest.BackupID+".bundle"), 0o700))
	if _, err := submitSeq1(t, w, l, "off", out); err == nil {
		t.Fatal("the run reported success without a bundle")
	}
	if l.Submitted != 0 {
		t.Errorf("%d transaction(s) sent for a backup whose bundle could not be written", l.Submitted)
	}
}

// lookupsDown answers every transaction lookup with a network error.
type lookupsDown struct{ *fake.Ledger }

func (lookupsDown) Tx(string) (*xrpl.TxRecord, error) { return nil, errors.New("connection refused") }

// The progress file lists the whole manifest, but this run could not ask
// the ledger about it. The output must not say it is there.
func TestF127UnconfirmedManifestIsNotCalledLanded(t *testing.T) {
	noSleep(t)
	w := newWorld(t, 85)
	l := emptyLedger(w)
	out := t.TempDir()
	_, err := submitSeq1(t, w, l, "off", out)
	must(t, err)
	log, err := submitSeq1(t, w, lookupsDown{l}, "off", out)
	if exitCode(err) != exitNetwork {
		t.Fatalf("setup: want exit %d, got %v", exitNetwork, err)
	}
	if strings.Contains(log, "every part of this backup is on the ledger") {
		t.Errorf("the output vouches for a ledger it could not read:\n%s", log)
	}
}

// losesReply applies submit number n on the ledger, then loses the reply
// and the connection.
type losesReply struct {
	*fake.Ledger
	n int
}

func (l *losesReply) Submit(b []byte) (string, error) {
	l.n--
	if l.n >= 0 {
		code, err := l.Ledger.Submit(b)
		if l.n > 0 {
			return code, err
		}
	}
	return "", errors.New("connection lost")
}

// The last manifest part landed but its reply was lost, so this run cannot
// know that the next one is a new backup. The message must cover both.
func TestF127LostReplyDoesNotPromiseAResume(t *testing.T) {
	noSleep(t)
	w := newWorld(t, 86)
	l := emptyLedger(w)
	log, err := submitSeq1(t, w, &losesReply{l, len(w.plan.Chunks) + w.plan.ManifestParts}, "off", t.TempDir())
	if err == nil {
		t.Fatal("setup: the run must fail")
	}
	seq, _, _, err := backup.NextSeq(l, w.key, w.writer.Address())
	must(t, err)
	if seq != 2 {
		t.Fatalf("setup: the next run plans seq %d, want 2", seq)
	}
	if !strings.Contains(log, "it resumes, or starts a new backup at the next seq") {
		t.Errorf("the output does not say the next run may be a new backup:\n%s", log)
	}
}

// breaksSave makes the dump file unwritable once submit number n is sent.
type breaksSave struct {
	*fake.Ledger
	out string
	n   int
	t   *testing.T
}

func (b *breaksSave) Submit(blob []byte) (string, error) {
	b.n--
	if b.n == 0 {
		must(b.t, os.Mkdir(onlyFile(b.t, b.out, ".dump.json")+".tmp", 0o700))
	}
	return b.Ledger.Submit(blob)
}

// The manifest landed but the dump could not be saved. The output must not
// say that the dump holds it.
func TestF127FailedSaveIsNotCalledSaved(t *testing.T) {
	noSleep(t)
	w := newWorld(t, 87)
	out := t.TempDir()
	log, err := submitSeq1(t, w, &breaksSave{emptyLedger(w), out, len(w.plan.Chunks) + w.plan.ManifestParts, t}, "off", out)
	if err == nil {
		t.Fatal("setup: the run must fail")
	}
	if strings.Contains(log, "saved in") {
		t.Errorf("the output says the dump was saved; it was not:\n%s", log)
	}
}
