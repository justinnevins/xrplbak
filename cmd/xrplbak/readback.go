package main

import (
	"fmt"
	"os"
	"time"

	"github.com/justinnevins/xrplbak/internal/backup"
	"github.com/justinnevins/xrplbak/internal/crypto"
	"github.com/justinnevins/xrplbak/internal/discover"
	"github.com/justinnevins/xrplbak/internal/dump"
	"github.com/justinnevins/xrplbak/internal/restore"
	"github.com/justinnevins/xrplbak/internal/xrpl"
)

// Servers behind a load balancer can answer account_tx from a node that has
// not seen the newest ledger yet. The read-back asks again for up to a
// minute before it calls the backup missing.
const (
	readBackTries = 12
	readBackPoll  = 5 * time.Second
)

// readBack proves a backup that was just submitted by reading it from the
// ledger the way restore does: discovery with the key file, the chunks, the
// bundle from this run, and restore.Build. It passes only when this backup
// is the newest one that authenticates and every file rebuilds to the bytes
// the manifest names. It returns the number of files proved.
//
// Outcomes: nil is PASS. exitNetwork means it could not finish, and the
// backup may well be fine. Any other code means the ledger does not hold a
// backup that restores, and the run must not report success.
func readBack(client xrpl.Client, kf *crypto.KeyFile, account string, p *backup.Plan) (int, error) {
	keys := discover.FileKeys{E: kf.Epoch, Key: kf.Key}
	id := p.Manifest.BackupID
	var res *discover.Result
	var cand *discover.Candidate
	var lastErr error
	for i := 0; i < readBackTries && cand == nil; i++ {
		if i > 0 {
			submitSleep(readBackPoll)
		}
		r, err := discover.Run(client, keys, account, kf.Epoch)
		if err != nil {
			lastErr = err
			continue
		}
		for _, c := range r.Candidates {
			if c.Manifest.BackupID == id {
				res, cand = r, c
			}
		}
	}
	if cand == nil {
		if lastErr != nil {
			return 0, fail(exitNetwork, "backup %s was not found on the ledger after %s (%v)", id, readBackTries*readBackPoll, lastErr)
		}
		return 0, fail(exitNetwork, "backup %s was not found on the ledger after %s", id, readBackTries*readBackPoll)
	}
	return proveBackup(client, keys, res, cand, p, "on the ledger", "read-back FAILED: ")
}

// proveBackup rebuilds p from cand and p's own bundle, and passes only when
// restore would pick cand and every file comes back byte for byte. where and
// prefix word the errors.
func proveBackup(client xrpl.Client, keys discover.Keys, res *discover.Result, cand *discover.Candidate, p *backup.Plan, where, prefix string) (int, error) {
	id := p.Manifest.BackupID
	if res.Latest != cand {
		newest := "none"
		if res.Latest != nil {
			newest = res.Latest.Manifest.BackupID
		}
		return 0, fail(exitIncomplete, "backup %s is %s, but restore would pick %s, not this one", id, where, newest)
	}
	entries, err := discover.Fetch(client, keys, res, cand)
	if err != nil {
		return 0, fetchFail(err, prefix)
	}
	bundle, err := discover.OpenBundle(keys, cand, p.Bundle)
	if err != nil {
		return 0, fail(exitAuth, "%sbundle: %v", prefix, err)
	}
	plan, err := restore.Build(cand.Manifest, entries, bundle)
	if err != nil {
		return 0, fail(exitIncomplete, "%s%v", prefix, err)
	}
	if len(plan.Files) != len(p.Manifest.Files) {
		return 0, fail(exitIncomplete, "%s%d file(s) rebuilt, the backup has %d", prefix, len(plan.Files), len(p.Manifest.Files))
	}
	for _, f := range plan.Files {
		if !f.Complete() {
			return 0, fail(exitIncomplete, "%s%s did not rebuild to the backed-up bytes", prefix, f.Path)
		}
	}
	return len(plan.Files), nil
}

// checkDump proves the dump file at path the way readBack proves the ledger
// copy: read from disk, it must restore this backup with this run's bundle.
// It needs no network.
func checkDump(path string, kf *crypto.KeyFile, account string, p *backup.Plan) error {
	d, err := dump.Load(path)
	if err != nil {
		return err
	}
	client := &dump.Client{D: d}
	keys := discover.FileKeys{E: kf.Epoch, Key: kf.Key}
	res, err := discover.Run(client, keys, account, kf.Epoch)
	if err != nil {
		return err
	}
	for _, c := range res.Candidates {
		if c.Manifest.BackupID == p.Manifest.BackupID {
			_, err := proveBackup(client, keys, res, c, p, "in the dump", "")
			return err
		}
	}
	return fmt.Errorf("it does not hold backup %s", p.Manifest.BackupID)
}

// warnChangedFiles compares each backed-up file with the file on disk now.
// A difference means the file changed while the backup ran, so the backup
// holds the earlier version. That is a warning: the backup is still exact.
func warnChangedFiles(p *backup.Plan) {
	for _, f := range p.Manifest.Files {
		raw, err := os.ReadFile(f.Path)
		if err != nil {
			continue
		}
		if sha256hex(raw) != f.SHA256 {
			fmt.Fprintf(stdout, "  WARNING: %s changed on disk after the backup read it. The backup holds the earlier version. Run backup again to capture the new one.\n", f.Path)
		}
	}
}
