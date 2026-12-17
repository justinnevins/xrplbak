package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justinnevins/xrplbak/internal/backup"
)

// F-120. The default restore refuses an account whose newest backup is a
// tombstone. Naming an older backup with --backup-id is a deliberate
// choice, but before the fix it restored the retired backup with exit 0
// and never mentioned the tombstone.
func TestF120BackupIDOfRetiredBackupWarns(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	w := newWorld(t, 122)
	tomb := w.postAt(w.keyAt(0), 2, true)
	id := w.plan.Manifest.BackupID
	r := w.restoreWords("--backup-id", id[:16])
	want := "was retired by tombstone " + tomb.Manifest.BackupID[:16]
	if r.code != exitOK || !strings.Contains(r.out, "WARNING: backup "+id[:16]) || !strings.Contains(r.out, want) {
		t.Fatalf("restore --backup-id of a tombstoned backup must warn %q, got exit %d:\n%s", want, r.code, r.out)
	}
}

// A backup newer than every tombstone is not retired: no warning.
func TestF120BackupIDNewerThanTombstoneDoesNotWarn(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	w := newWorld(t, 123)
	w.postAt(w.keyAt(0), 2, true)
	p3 := w.postAt(w.keyAt(0), 3, false)
	r := w.restoreWords("--backup-id", p3.Manifest.BackupID[:16])
	if r.code != exitOK || strings.Contains(r.out, "retired by tombstone") {
		t.Fatalf("a backup newer than the tombstone is live, got exit %d:\n%s", r.code, r.out)
	}
}

// F-121. A tombstone written with a stale key file (epoch 0) beside a live
// epoch 1 backup ranks below that backup, so it retires nothing, and it
// replaced the epoch 1 anchor. The run printed Done, exit 0. Every signal
// here can be forged by a writer-seed holder, so the refusal has an
// override, --tombstone-anyway.
func staleTombstoneWorld(t *testing.T) (*world, string) {
	t.Helper()
	w := newWorld(t, 124)
	w.postAt(w.keyAt(1), 1, false)
	k0 := filepath.Join(w.dir, "epoch0.key")
	must(t, os.WriteFile(k0, w.keyAt(0).Encode(), 0o600))
	return w, k0
}

func TestF121PlanFlagsStaleKeyTombstone(t *testing.T) {
	w, _ := staleTombstoneWorld(t)
	k0 := w.keyAt(0)
	o := backup.Options{ConfigPath: w.cfgPath, Key: k0, Tombstone: true}
	_, err := bindPlan(&o, w.ledger, k0, w.writer.Address())
	if err == nil || !strings.Contains(err.Error(), "names epoch 1") {
		t.Fatalf("an epoch 0 tombstone beside an epoch 1 anchor must be flagged, got %v", err)
	}
}

func TestF121SubmitRefusesStaleKeyTombstone(t *testing.T) {
	w, k0 := staleTombstoneWorld(t)
	srv := ledgerServer(w, false)
	defer srv.Close()
	before := len(w.ledger.Txs)
	r := w.run("", "backup", "--config", w.cfgPath, "--key", k0, "--rpc", srv.URL, "--no-settings", "--tombstone", "--submit", "--yes")
	if r.code != exitRefused || !strings.Contains(r.out, "--tombstone-anyway") || len(w.ledger.Txs) != before {
		t.Fatalf("stale-key tombstone: exit %d (want %d), %d tx added:\n%s", r.code, exitRefused, len(w.ledger.Txs)-before, r.out)
	}
}

// The override gets past the refusal. The test server takes no submits, so
// the run stops later; what matters is that it is not this refusal.
func TestF121TombstoneAnywayGetsPastTheRefusal(t *testing.T) {
	w, k0 := staleTombstoneWorld(t)
	srv := ledgerServer(w, false)
	defer srv.Close()
	r := w.run("", "backup", "--config", w.cfgPath, "--key", k0, "--rpc", srv.URL, "--no-settings", "--tombstone", "--tombstone-anyway", "--submit", "--yes")
	if strings.Contains(r.out, "Nothing was submitted. Use the newest key file") {
		t.Fatalf("--tombstone-anyway must get past the stale-key refusal:\n%s", r.out)
	}
}

func TestF121TombstoneAnywayNeedsTombstone(t *testing.T) {
	w := newWorld(t, 125)
	r := w.run("", "backup", "--config", w.cfgPath, "--key", w.keyFile, "--tombstone-anyway")
	if r.code != exitUsage || !strings.Contains(r.out, "--tombstone-anyway needs --tombstone") {
		t.Fatalf("exit %d:\n%s", r.code, r.out)
	}
}

// The ordinary flow after a compromise: rotate, then tombstone with the new
// key. The old-epoch anchor does not verify with the new key; that is
// expected and must not be refused.
func TestF121TombstoneAfterRotationIsNotRefused(t *testing.T) {
	w := newWorld(t, 126)
	k1 := w.keyAt(1)
	o := backup.Options{ConfigPath: w.cfgPath, Key: k1, Tombstone: true}
	_, err := bindPlan(&o, w.ledger, k1, w.writer.Address())
	if err != nil {
		t.Fatalf("tombstone with the new key after a rotation must plan cleanly, got %v", err)
	}
}
