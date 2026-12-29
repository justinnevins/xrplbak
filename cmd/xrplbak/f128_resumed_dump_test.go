package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justinnevins/xrplbak/internal/backup"
	"github.com/justinnevins/xrplbak/internal/dump"
	"github.com/justinnevins/xrplbak/internal/testsupport/fake"
	"github.com/justinnevins/xrplbak/internal/xrpl"
)

// F-128: a resumed backup took its decisions from the ledger but copied the
// progress file's entries into the final dump as they were. A damaged
// progress file gave exit 0, a read-back PASS, and an "offline restore
// source" that verify --dump refuses. After any resumed submit that exits
// 0, the dump must verify.

// diesAfter lets ok submits through, then drops the connection.
type diesAfter struct {
	*fake.Ledger
	ok int
}

func (d *diesAfter) Submit(b []byte) (string, error) {
	if d.ok == 0 {
		return "", errors.New("connection lost")
	}
	d.ok--
	return d.Ledger.Submit(b)
}

// emptyLedger is a fresh ledger that has only the funded writer account.
func emptyLedger(w *world) *fake.Ledger {
	l := fake.New()
	l.Fund(w.writer.Address(), 5_000_000)
	return l
}

// submitSeq1 runs backup --submit at seq 1 into out, read-back included.
func submitSeq1(t *testing.T, w *world, c xrpl.Client, batch, out string) (string, error) {
	t.Helper()
	o := backup.Options{ConfigPath: w.cfgPath, ValidatorsPath: w.valPath, Key: w.key, Seq: 1}
	return captureStdout(t, func() error {
		return doSubmit(o, c, "fake", w.writer, out, 0, false, true, batch, "", "", nil, nil, "", "testnet", w.keyFile, submitExtras{ReadBack: true})
	})
}

// onlyFile returns the one file in dir with this suffix.
func onlyFile(t *testing.T, dir, suffix string) string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*"+suffix))
	must(t, err)
	if len(m) != 1 {
		t.Fatalf("%d files end in %s in %s, want 1", len(m), suffix, dir)
	}
	return m[0]
}

func verifyWrittenDump(t *testing.T, w *world, out string) result {
	t.Helper()
	return w.run("", "verify", "--dump", onlyFile(t, out, ".dump.json"), "--words-file", w.words, "--account", w.writer.Address(), "--bundle", onlyFile(t, out, ".bundle"))
}

// eachBatchMode runs f with the resuming run one at a time and batched.
func eachBatchMode(t *testing.T, f func(t *testing.T, batch string)) {
	for _, batch := range []string{"off", "on"} {
		t.Run("batch "+batch, func(t *testing.T) { f(t, batch) })
	}
}

// The run dies after two chunks, and one hex digit of the first chunk's
// memo flips in the progress file.
func TestF128ResumeTakesTheLedgersCopyOfADamagedEntry(t *testing.T) {
	eachBatchMode(t, func(t *testing.T, batch string) {
		noSleep(t)
		w := newWorld(t, 72)
		l := emptyLedger(w)
		out := t.TempDir()
		if _, err := submitSeq1(t, w, &diesAfter{l, 2}, "off", out); err == nil {
			t.Fatal("setup: the first run must fail")
		}
		path := onlyFile(t, out, ".dump.json")
		d, err := dump.Load(path)
		must(t, err)
		var tx map[string]any
		must(t, json.Unmarshal(d.Txs[0].TxJSON, &tx))
		memo := tx["Memos"].([]any)[0].(map[string]any)["Memo"].(map[string]any)
		data := []byte(memo["MemoData"].(string))
		if data[len(data)-1] == '0' {
			data[len(data)-1] = '1'
		} else {
			data[len(data)-1] = '0'
		}
		memo["MemoData"] = string(data)
		d.Txs[0].TxJSON, err = json.Marshal(tx)
		must(t, err)
		d.Txs[0].LedgerIndex += 7
		must(t, d.Save(path))

		l.Batch = batch == "on"
		log, err := submitSeq1(t, w, l, batch, out)
		if err != nil {
			t.Fatalf("resume: %v\n%s", err, log)
		}
		if r := verifyWrittenDump(t, w, out); r.code != exitOK {
			t.Fatalf("backup exit 0, but its dump fails verify: exit %d\n%s", r.code, r.out)
		}
		d, err = dump.Load(path)
		must(t, err)
		for _, e := range d.Txs {
			held, err := l.Tx(e.Hash)
			must(t, err)
			if e.LedgerIndex != held.LedgerIndex {
				t.Errorf("tx %s: dump says ledger %d, the ledger says %d", e.Hash, e.LedgerIndex, held.LedgerIndex)
			}
		}
	})
}

// forgetFirstChunk drops the chunk 1 entry and the anchor from a dump.
func forgetFirstChunk(t *testing.T, path string) {
	t.Helper()
	d, err := dump.Load(path)
	must(t, err)
	d.Txs = d.Txs[1:]
	d.DID = nil
	must(t, d.Save(path))
}

// The progress file holds the whole manifest but not a chunk it names. The
// chunk is on the ledger under the name the manifest gives, so nothing but
// the anchor is sent and the dump gets the chunk back.
func TestF128ResumeFindsTheChunkTheManifestNames(t *testing.T) {
	noSleep(t)
	w := newWorld(t, 73)
	l := emptyLedger(w)
	out := t.TempDir()
	_, err := submitSeq1(t, w, l, "off", out)
	must(t, err)
	forgetFirstChunk(t, onlyFile(t, out, ".dump.json"))
	before := l.Submitted
	log, err := submitSeq1(t, w, l, "off", out)
	if err != nil {
		t.Fatalf("resume: %v\n%s", err, log)
	}
	if r := verifyWrittenDump(t, w, out); r.code != exitOK {
		t.Errorf("backup exit 0, but its dump fails verify: exit %d\n%s", r.code, r.out)
	}
	if n := l.Submitted - before; n != 1 {
		t.Errorf("resume sent %d transactions; only the anchor was missing", n)
	}
}

// The same progress file on the batched path is refused, and the refusal
// sends nothing and leaves the file alone.
func TestF128BatchedResumeRefusesAManifestWithoutItsChunk(t *testing.T) {
	noSleep(t)
	w := newWorld(t, 73)
	l := emptyLedger(w)
	l.Batch = true
	out := t.TempDir()
	_, err := submitSeq1(t, w, l, "on", out)
	must(t, err)
	path := onlyFile(t, out, ".dump.json")
	forgetFirstChunk(t, path)
	want, err := os.ReadFile(path)
	must(t, err)
	before := l.Submitted
	log, err := submitSeq1(t, w, l, "on", out)
	if exitCode(err) == exitOK || !strings.Contains(err.Error(), "refusing to guess") {
		t.Fatalf("want the refusal, got %v\n%s", err, log)
	}
	if l.Submitted != before {
		t.Errorf("the refused resume sent %d transaction(s)", l.Submitted-before)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(want) {
		t.Errorf("the refused resume changed the progress file (read error: %v)", err)
	}
}

// A complete run on one ledger, then a run on another with the same --out
// (or on the same network after a reset) that dies after one transaction.
// The first dump may be the only copy left, so a run that did not finish
// must not cost it. The finished run's dump holds this ledger's
// transactions and nothing else.
func TestF128ForeignEntriesStayUntilTheRunFinishes(t *testing.T) {
	eachBatchMode(t, func(t *testing.T, batch string) {
		noSleep(t)
		w := newWorld(t, 74)
		out := t.TempDir()
		_, err := submitSeq1(t, w, emptyLedger(w), "off", out)
		must(t, err)
		other := emptyLedger(w)
		other.Seq += 5000
		other.Accounts[w.writer.Address()].Sequence += 900
		for i := 1; i <= 2; i++ {
			if _, err := submitSeq1(t, w, &diesAfter{other, 1}, "off", out); err == nil {
				t.Fatal("setup: the run must fail")
			}
			if r := verifyWrittenDump(t, w, out); r.code != exitOK {
				t.Fatalf("failed run %d cost the operator a good dump: verify exit %d\n%s", i, r.code, r.out)
			}
		}
		other.Batch = batch == "on"
		if log, err := submitSeq1(t, w, other, batch, out); err != nil {
			t.Fatalf("resume: %v\n%s", err, log)
		}
		if r := verifyWrittenDump(t, w, out); r.code != exitOK {
			t.Errorf("the finished run's dump fails verify: exit %d\n%s", r.code, r.out)
		}
		d, err := dump.Load(onlyFile(t, out, ".dump.json"))
		must(t, err)
		for _, e := range d.Txs {
			if _, err := other.Tx(e.Hash); err != nil {
				t.Errorf("the finished dump holds tx %s, which this ledger does not", e.Hash)
			}
		}
	})
}

// bareRaw answers tx lookups correctly, except that the raw JSON, which is
// what the dump stores, has no memos.
type bareRaw struct{ *fake.Ledger }

func (b bareRaw) Tx(hash string) (*xrpl.TxRecord, error) {
	rec, err := b.Ledger.Tx(hash)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Raw, &m); err != nil {
		return nil, err
	}
	delete(m, "Memos")
	rec.Raw, err = json.Marshal(m)
	return rec, err
}

// Whatever the cause, a dump that does not restore this backup must stop
// the run before Done calls it the offline restore source.
func TestF128DumpThatDoesNotVerifyIsNotReportedDone(t *testing.T) {
	eachBatchMode(t, func(t *testing.T, batch string) {
		noSleep(t)
		w := newWorld(t, 75)
		l := emptyLedger(w)
		l.Batch = batch == "on"
		log, err := submitSeq1(t, w, bareRaw{l}, batch, t.TempDir())
		if exitCode(err) != exitIncomplete {
			t.Fatalf("want exit %d, got %d (%v)", exitIncomplete, exitCode(err), err)
		}
		if strings.Contains(log, "offline restore source") {
			t.Errorf("a dump that does not verify was named the offline restore source:\n%s", log)
		}
	})
}

// The ledger holds the manifest but not a chunk it names, so the resume
// seals a new manifest. The dump must not keep the old one: an offline
// restore would find it first and miss the chunk.
func TestF128ResealedManifestReplacesTheOldOneInTheDump(t *testing.T) {
	eachBatchMode(t, func(t *testing.T, batch string) {
		noSleep(t)
		w := newWorld(t, 76)
		l := emptyLedger(w)
		out := t.TempDir()
		_, err := submitSeq1(t, w, l, "off", out)
		must(t, err)
		d, err := dump.Load(onlyFile(t, out, ".dump.json"))
		must(t, err)
		for i := range l.Txs {
			if l.Txs[i].Hash == d.Txs[0].Hash {
				l.Txs[i].Result = "tecINSUFFICIENT_FEE"
			}
		}
		// The dump still lists the chunk; the ledger says it failed.
		l.Batch = batch == "on"
		log, err := submitSeq1(t, w, l, batch, out)
		if batch == "on" {
			// The batched path never works around a manifest it cannot reuse.
			if exitCode(err) == exitOK || !strings.Contains(err.Error(), "refusing to guess") {
				t.Fatalf("want the refusal, got %v\n%s", err, log)
			}
			return
		}
		must(t, err)
		if r := verifyWrittenDump(t, w, out); r.code != exitOK {
			t.Fatalf("backup exit 0, but its dump fails verify: exit %d\n%s", r.code, r.out)
		}
	})
}
