package main

import (
	"math"
	"strings"
	"testing"

	"github.com/justinnevins/xrplbak/internal/backup"
	"github.com/justinnevins/xrplbak/internal/chunk"
)

// F-118. The DID anchor is ledger state, so a server that prunes history
// (online_delete) or lags behind still returns it, while the manifests it
// names are history and may be out of reach. The anchor's MAC proves this
// key wrote it, so its (epoch, seq) is a floor the plan must stay above.
// Before the fix, the plan reused the anchored seq or restarted at seq 1
// with no warning, the submit reported read-back PASS, and a full-history
// restore later selected the older backup.

const anchorAhead = "the DID anchor names backup"

func planOn(t *testing.T, w *world) (backup.Options, []string) {
	t.Helper()
	o := backup.Options{ConfigPath: w.cfgPath, ValidatorsPath: w.valPath, Key: w.key}
	warns, err := bindPlan(&o, w.ledger, w.key, w.writer.Address())
	must(t, err)
	return o, warns
}

// The anchored seq 2 manifest is missing from history; seq 1 is there.
func TestF118PlanStaysAboveAnchorWhenItsManifestIsMissing(t *testing.T) {
	w, id2 := withAnchoredManifestGone(t)
	o, warns := planOn(t, w)
	if o.Seq != 3 || o.Supersedes != id2 {
		t.Fatalf("plan seq %d supersedes %q, want seq 3 superseding the anchored backup %s; warnings %q", o.Seq, o.Supersedes, id2[:16], warns)
	}
	if j := strings.Join(warns, "\n"); !strings.Contains(j, anchorAhead) || !strings.Contains(j, id2[:16]) {
		t.Fatalf("the plan must say history does not show the anchored backup; warnings %q", warns)
	}
}

// A pruned server shows no backup at all, only the anchor. The new backup
// must still land above it, and a full-history restore must select it.
func TestF118PlanStaysAboveAnchorOnPrunedHistory(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	w := newWorld(t, 118)
	p2 := w.build(2, w.cfgPath, w.valPath)
	w.submit(p2)
	w.ledger.Prune = w.ledger.Seq + 1
	o, warns := planOn(t, w)
	if o.Seq != 3 || o.Supersedes != p2.Manifest.BackupID {
		t.Fatalf("pruned history: plan seq %d supersedes %q, want seq 3 superseding %s; warnings %q", o.Seq, o.Supersedes, p2.Manifest.BackupID[:16], warns)
	}
	if !strings.Contains(strings.Join(warns, "\n"), anchorAhead) {
		t.Fatalf("pruned history: no warning; warnings %q", warns)
	}
	p3 := w.build(o.Seq, w.cfgPath, w.valPath)
	w.submit(p3)
	w.ledger.Prune = 0
	r := w.restoreWords()
	if r.code != exitOK || !strings.Contains(r.out, "selected: epoch 0 seq 3, id "+p3.Manifest.BackupID[:16]) || strings.Contains(r.out, "rollback") {
		t.Fatalf("full-history restore must select the new seq 3 with no rollback warning, got exit %d:\n%s", r.code, r.out)
	}
}

// An anchored backup at the last seq leaves no seq above it.
func TestF118PlanRefusesAboveAnchorAtLastSeq(t *testing.T) {
	w := newWorld(t, 119)
	pl := w.build(math.MaxUint32, w.cfgPath, w.valPath)
	w.submit(pl)
	for i := len(w.ledger.Txs) - 1; i >= 0; i-- {
		for _, m := range w.ledger.Txs[i].Memos {
			if p, ok := chunk.Decode(m); ok && p.Type == chunk.TypeManifest && p.BackupID == [16]byte(pl.BackupID) {
				w.dropTx(&w.ledger.Txs[i])
				break
			}
		}
	}
	o := backup.Options{ConfigPath: w.cfgPath, ValidatorsPath: w.valPath, Key: w.key}
	if _, err := bindPlan(&o, w.ledger, w.key, w.writer.Address()); err != backup.ErrLastSeq {
		t.Fatalf("anchor at seq %d with its manifest missing: err %v, want ErrLastSeq (plan seq %d)", uint32(math.MaxUint32), err, o.Seq)
	}
}

// F-119. A key file one epoch behind, with nothing of its own epoch on the
// ledger, got only the "expected after a rotation" note, even when the DID
// anchor says a newer epoch exists. The anchor's epoch is readable without
// the key; a writer-seed holder can forge it, so it is a warning only.
func TestF119StaleKeyWarnsWhenAnchorNamesNewerEpoch(t *testing.T) {
	w := newWorld(t, 120)
	w.postAt(w.keyAt(2), 1, false)
	k1 := w.keyAt(1)
	o := backup.Options{ConfigPath: w.cfgPath, ValidatorsPath: w.valPath, Key: k1}
	warns, err := bindPlan(&o, w.ledger, k1, w.writer.Address())
	must(t, err)
	j := strings.Join(warns, "\n")
	if !strings.Contains(j, "names epoch 2") || strings.Contains(j, "expected after a rotation") {
		t.Fatalf("an epoch 1 key file beside an epoch 2 anchor must warn about epoch 2, not reassure; warnings %q", warns)
	}
}

// The normal case after a rotation: the anchor is from the older epoch.
// The reassurance stays, and nothing alarms.
func TestF119NormalRotationStillReassures(t *testing.T) {
	w := newWorld(t, 121)
	k1 := w.keyAt(1)
	o := backup.Options{ConfigPath: w.cfgPath, ValidatorsPath: w.valPath, Key: k1}
	warns, err := bindPlan(&o, w.ledger, k1, w.writer.Address())
	must(t, err)
	if len(warns) != 1 || !strings.Contains(warns[0], "expected after a rotation") || o.Seq != 1 {
		t.Fatalf("first backup after a rotation: seq %d, warnings %q", o.Seq, warns)
	}
}
