package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"

	"github.com/justinnevins/xrplbak/internal/chunk"
	"github.com/justinnevins/xrplbak/internal/container"
	"github.com/justinnevins/xrplbak/internal/discover"
	"github.com/justinnevins/xrplbak/internal/manifest"
	"github.com/justinnevins/xrplbak/internal/restore"
	"github.com/justinnevins/xrplbak/internal/xrpl"
	"github.com/justinnevins/xrplbak/internal/xrpl/sign"
)

// sourceFlags are shared by verify and restore.
type sourceFlags struct {
	rpcURL, dumpPath, account, key, wordsFile, sharesFile *string
	keyPass                                               *bool
	epoch                                                 *int
	backupID                                              *string
}

func addSourceFlags(fs *flag.FlagSet) *sourceFlags {
	return &sourceFlags{
		rpcURL:     fs.String("rpc", "", "XRPL JSON-RPC URL, or mainnet / testnet / devnet"),
		dumpPath:   fs.String("dump", "", "offline dump file written by backup (instead of --rpc)"),
		account:    fs.String("account", "", "writer account address, from the paper card beside the recovery words (not needed with --key)"),
		key:        fs.String("key", "", "path to xrplbak.key (default: ./xrplbak.key, then next to the config). With a key file no recovery words are needed"),
		keyPass:    fs.Bool("key-passphrase", false, "prompt for the key file passphrase"),
		wordsFile:  fs.String("words-file", "", "file with the 24 recovery words (default: prompt)"),
		sharesFile: fs.String("shares-file", "", "file with recovery shares, one per line (default: prompt)"),
		epoch:      fs.Int("epoch", -1, "epoch to start probing from; -1 means the key file's epoch, or 0 when there is no key file"),
		backupID:   fs.String("backup-id", "", "use this backup (hex id or unique prefix) instead of the newest"),
	}
}

// choose picks the backup to work with: the newest, or the one named by
// --backup-id. A conflict at the newest seq is refused unless named.
func (sf *sourceFlags) choose(res *discover.Result, account string) (*discover.Candidate, error) {
	if want := strings.ToLower(*sf.backupID); want != "" {
		var hit *discover.Candidate
		for _, c := range res.Candidates {
			if strings.HasPrefix(c.Manifest.BackupID, want) {
				if hit != nil {
					return nil, fail(exitUsage, "--backup-id %s matches more than one backup; give more characters", want)
				}
				hit = c
			}
		}
		if hit == nil {
			return nil, fail(exitAuth, "no authenticated backup has id %s", want)
		}
		warnStaleEpoch(res, hit)
		return hit, nil
	}
	if res.Conflict != "" {
		return nil, fail(exitAuth, "%s", res.Conflict)
	}
	if res.AnchorMissing != "" {
		return nil, fail(exitIncomplete, "%s", res.AnchorMissing)
	}
	if res.Latest == nil {
		return nil, fail(exitAuth, "no backup authenticates for %s with this key in the searched range. Check the account address, the recovery key, and the epoch", account)
	}
	return res.Latest, nil
}

// warnStaleEpoch speaks up when --backup-id names a backup from an epoch
// older than the newest one that authenticates. init --rotate keeps
// the writer account and seed, so whoever copied the old key file can keep
// posting old-epoch backups, and the recovery words authenticate them. A
// warning, not a refusal: the operator may be rolling back on purpose.
func warnStaleEpoch(res *discover.Result, hit *discover.Candidate) {
	newest := hit.Epoch
	for _, c := range res.Candidates {
		if c.Epoch > newest {
			newest = c.Epoch
		}
	}
	if newest == hit.Epoch {
		return
	}
	var first *discover.Candidate // earliest-landed backup of the newest epoch
	for _, c := range res.Candidates {
		if c.Epoch == newest && (first == nil || c.Ledger < first.Ledger) {
			first = c
		}
	}
	fmt.Fprintf(stdout, "  WARNING: backup %s is from epoch %d, but a backup from epoch %d exists. Epoch %d means the key was rotated. Anyone who kept the old key file can still post epoch %d backups. Restore this one only if you know you wrote it.\n",
		hit.Manifest.BackupID[:16], hit.Epoch, newest, newest, hit.Epoch)
	if hit.Ledger > 0 && first.Ledger > 0 && hit.Ledger > first.Ledger {
		fmt.Fprintf(stdout, "  WARNING: backup %s landed on the ledger after the first epoch %d backup (ledger %d, after %d). Someone used the old key after the rotation.\n",
			hit.Manifest.BackupID[:16], newest, hit.Ledger, first.Ledger)
	}
}

// firstSet takes value, flag name pairs and returns the name of the first
// flag whose value is set, or "".
func firstSet(pairs ...string) string {
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i] != "" {
			return pairs[i+1]
		}
	}
	return ""
}

type source struct {
	client  xrpl.Client
	name    string
	account string
	keys    discover.Keys
	hint    uint32
}

// useKeyFile opens the key file to read with: the one named with --key, else
// xrplbak.key in the working directory, else the one next to the config this
// host runs. With none of them, s.keys stays nil and the caller asks for the
// recovery key.
func (s *source) useKeyFile(named string, passphrase bool) error {
	kp, where := named, ""
	if kp == "" {
		if kp, where = findSourceKey(); kp == "" {
			return nil
		}
	}
	kf, err := loadKeyFile(kp, passphrase)
	if err != nil {
		if where == "" {
			return err
		}
		// Nobody named this file. xrplbak does not switch to the recovery
		// key on its own, so say where the file came from and how to get
		// past it (F-111).
		hint := "To use the recovery words instead, pass --words-file FILE (or --shares-file FILE)"
		if where == keyInWorkingDir {
			hint += ", or run from a directory that has no xrplbak.key"
		}
		return fail(exitCode(err), "%v\n  This key file was found %s; it was not named with --key. %s", err, where, hint)
	}
	own := sign.EncodeAddress(kf.AccountID[:])
	if where == keyNextToConfig && s.account != "" && s.account != own {
		// The operator is reading another account's backup on this host, so
		// this host's key cannot open it.
		fmt.Fprintf(stdout, "skipping key file %s: it belongs to %s, not to --account %s\n", kp, own, s.account)
		return nil
	}
	s.keys = discover.FileKeys{E: kf.Epoch, Key: kf.Key}
	s.hint = kf.Epoch
	if s.account == "" {
		s.account = own
	}
	fmt.Fprintf(stdout, "using key file %s (epoch %d)\n", kp, kf.Epoch)
	return nil
}

// Where findSourceKey found a key file, as its messages say it.
const (
	keyInWorkingDir = "in the working directory"
	keyNextToConfig = "next to the config"
)

// findSourceKey looks for a key file nobody named: in the working directory,
// then next to the config. It returns "" when there is none.
func findSourceKey() (path, where string) {
	if kp, err := findKeyFile("", ""); err == nil {
		return kp, keyInWorkingDir
	}
	cfgPath, err := findConfig("")
	if err != nil {
		return "", ""
	}
	kp, err := findKeyFile("", cfgPath)
	if err != nil {
		return "", ""
	}
	return kp, keyNextToConfig
}

// resolve turns flags into a client, an account, and keys. A key file is
// used when one is found or named; otherwise the recovery key is asked for.
func (sf *sourceFlags) resolve() (*source, error) {
	// Two recovery sources is a usage error. The key file flags used to be
	// skipped in silence beside the recovery key flags (F-110).
	if recovery := firstSet(*sf.wordsFile, "--words-file", *sf.sharesFile, "--shares-file"); recovery != "" {
		keyFlag := ""
		if *sf.key != "" {
			keyFlag = "--key"
		} else if *sf.keyPass {
			keyFlag = "--key-passphrase"
		}
		if keyFlag != "" {
			return nil, fail(exitUsage, "pass either a key file (--key, --key-passphrase) or the recovery key (--words-file, --shares-file), not both; got %s with %s", keyFlag, recovery)
		}
	}
	c, name, err := openClient(*sf.rpcURL, *sf.dumpPath)
	if err != nil {
		return nil, err
	}
	s := &source{client: c, name: name, account: *sf.account}
	if *sf.wordsFile == "" && *sf.sharesFile == "" {
		if err := s.useKeyFile(*sf.key, *sf.keyPass); err != nil {
			return nil, err
		}
	}
	if s.keys == nil {
		k, _, rerr := recoveryKeys(*sf.wordsFile, *sf.sharesFile)
		if rerr != nil {
			return nil, rerr
		}
		s.keys = k
	}
	if s.account == "" {
		s.account = prompt("Writer account address (r...): ")
	}
	if s.account == "" {
		// Reaching here means no --account, no key file to take it from,
		// and nothing on stdin. Passing the empty string on to the address
		// decoder made the tool report a malformed address when none had
		// been supplied at all.
		return nil, fail(exitUsage, "no writer account: pass --account r..., or --key with the key file that holds it. It is on the paper card beside the recovery words")
	}
	if _, derr := sign.DecodeAddress(s.account); derr != nil {
		return nil, fail(exitUsage, "%v", derr)
	}
	switch {
	case *sf.epoch > math.MaxUint32:
		return nil, fail(exitUsage, "--epoch must be at most %d", uint32(math.MaxUint32))
	case *sf.epoch >= 0:
		s.hint = uint32(*sf.epoch)
	case *sf.epoch != -1:
		// -1 is the unset sentinel. Any other negative value was parsed
		// and then dropped, so the run continued on an epoch the operator
		// had not asked for and was never told about.
		return nil, fail(exitUsage, "--epoch must be zero or greater")
	}
	return s, nil
}

func cmdVerify(args []string) error {
	fs := newFlags("verify", "find and authenticate backups from a server or a dump")
	sf := addSourceFlags(fs)
	bundlePath := fs.String("bundle", "", "also check this bundle file against the latest manifest")
	asJSON := fs.Bool("json", false, "print the latest manifest as JSON")
	if err := fs.Parse(args); err != nil {
		return parseError(err)
	}

	s, err := sf.resolve()
	if err != nil {
		return err
	}
	res, err := discover.Run(s.client, s.keys, s.account, s.hint)
	if err != nil {
		return fail(exitNetwork, "%v", err)
	}
	reportRun(res, s.name)
	latest, err := sf.choose(res, s.account)
	if err != nil {
		return err
	}
	hr("Selected backup")
	reportSelected(latest, *sf.dumpPath != "")
	entries, err := discover.Fetch(s.client, s.keys, res, latest)
	switch {
	case latest.Manifest.Tombstone:
		fmt.Fprintln(stdout, "  tombstone: earlier backups are retired")
	case err != nil:
		return fetchFail(err, "")
	default:
		fmt.Fprintf(stdout, "  on-chain data: complete, %d chunk(s), %d file(s)\n", len(latest.Manifest.OnChain.Chunks), len(entries))
	}
	reportAttestation(latest.Manifest)
	if latest.Manifest.Tombstone {
		// A tombstone carries no data and no bundle, so there is nothing
		// to check a bundle file against.
		fmt.Fprintln(stdout, "  bundle:        none (a tombstone has no bundle)")
		if *asJSON {
			fmt.Fprintln(stdout, string(latest.Plain))
		}
		return fail(exitIncomplete, "the newest backup is a tombstone: the operator retired these backups. Pass --backup-id to verify an older one")
	}
	var bundle []container.Entry
	if *bundlePath != "" {
		b, err := os.ReadFile(*bundlePath)
		if err != nil {
			return err
		}
		if bundle, err = discover.OpenBundle(s.keys, latest, b); err != nil {
			return fail(exitAuth, "bundle: %v", err)
		}
		fmt.Fprintln(stdout, "  bundle:        matches the manifest and decrypts")
	} else {
		fmt.Fprintf(stdout, "  bundle:        not checked (pass --bundle FILE); expected sha256 %s\n", prefix(latest.Manifest.Bundle.CipherSHA256, 16))
	}
	// verify must not pass a backup that restore would refuse, so it runs
	// the build restore runs: every path checked, every entry listed, and
	// with the bundle every file compared to the bytes the manifest names.
	plan, err := restore.Build(latest.Manifest, entries, bundle)
	if err != nil {
		return fail(exitRefused, "%v", err)
	}
	where := map[string]string{}
	for _, mf := range latest.Manifest.Files {
		where[mf.Path] = mf.Where
	}
	for _, f := range plan.Files {
		// Without the bundle only a file stored wholly on-chain can be
		// compared; the others wait for their moved lines.
		if (*bundlePath != "" || where[f.Path] == "onchain") && !f.Complete() {
			return fail(exitIncomplete, "restore check: %s does not rebuild to the backed-up bytes", f.Path)
		}
	}
	if *bundlePath == "" {
		fmt.Fprintln(stdout, "  restore check: restore accepts this backup; pass --bundle FILE to check every byte")
	} else {
		if len(plan.Files) != len(latest.Manifest.Files) {
			return fail(exitIncomplete, "restore check: %d file(s) rebuild, the backup has %d", len(plan.Files), len(latest.Manifest.Files))
		}
		fmt.Fprintf(stdout, "  restore check: every file rebuilds to its backed-up bytes (%d file(s))\n", len(plan.Files))
	}
	if clash := placementClash(latest.Manifest); clash != nil {
		fmt.Fprintf(stdout, "  WARNING: restore --write will refuse this backup: %v. A restore dry run still writes every file; copy them into place by hand from there.\n", clash)
	}
	if *asJSON {
		fmt.Fprintln(stdout, string(latest.Plain))
	}
	return nil
}

func reportAttestation(m *manifest.Manifest) {
	if m.Attestation == nil {
		return
	}
	a := m.Attestation
	pub, err := sign.DecodeNodePublic(a.VPK)
	if err != nil {
		fmt.Fprintln(stdout, "  attestation:   present but the key is malformed")
		return
	}
	if pub[0] != 0xED {
		fmt.Fprintln(stdout, "  attestation:   present, unverifiable in v1 (secp256k1 validator key)")
		return
	}
	sig, _ := hex.DecodeString(a.Sig)
	msg := manifest.AttestString(m.BackupID, m.OnChain.PlainSHA256, m.Bundle.PlainSHA256)
	if sign.VerifyEd25519(pub, []byte(msg), sig) {
		fmt.Fprintf(stdout, "  attestation:   valid ed25519 signature by %s\n", a.VPK)
	} else {
		fmt.Fprintf(stdout, "  attestation:   INVALID signature for %s\n", a.VPK)
	}
}

func cmdRestore(args []string) error {
	fs := newFlags("restore", "rebuild config files; dry run unless --write")
	sf := addSourceFlags(fs)
	bundlePath := fs.String("bundle", "", "bundle file for this backup (optional; without it some content stays missing)")
	write := fs.Bool("write", false, "write files into --target instead of a temp dir. Asks before writing; pass --yes to answer up front")
	yes := fs.Bool("yes", false, "answer the write confirmation with yes, for scripts")
	target := fs.String("target", "", "directory for --write, e.g. /etc/xrpld")
	force := fs.Bool("force", false, "with --write: overwrite existing files")
	allowTomb := fs.Bool("allow-tombstoned", false, "restore the newest non-tombstone backup even if a tombstone is newer")
	asJSON := fs.Bool("json", false, "print the file report as JSON")
	if err := fs.Parse(args); err != nil {
		return parseError(err)
	}

	if *write && *target == "" {
		return fail(exitUsage, "--write needs --target DIR")
	}
	s, err := sf.resolve()
	if err != nil {
		return err
	}
	res, err := discover.Run(s.client, s.keys, s.account, s.hint)
	if err != nil {
		return fail(exitNetwork, "%v", err)
	}
	reportRun(res, s.name)
	cand, err := sf.choose(res, s.account)
	if err != nil {
		return err
	}
	hr("Selected backup")
	reportSelected(cand, *sf.dumpPath != "")
	if cand.Manifest.Tombstone {
		if !*allowTomb {
			return fail(exitIncomplete, "the newest backup is a tombstone: the operator retired these backups. Pass --allow-tombstoned to restore the newest real backup anyway")
		}
		if cand, err = olderThanTombstone(res, cand); err != nil {
			return err
		}
	} else if *sf.backupID != "" {
		warnRetired(res, cand)
	}
	plan, err := buildRestorePlan(s, res, cand, *bundlePath)
	if err != nil {
		return err
	}
	// Same line verify prints. A team attestation is reported, never
	// enforced: the bytes are authenticated by the backup key either way.
	reportAttestation(cand.Manifest)
	reportRestorePlan(plan, *asJSON)
	if !*write {
		return restoreDryRun(plan)
	}
	return restoreWrite(plan, *target, *force, *yes)
}

// warnRetired speaks up when --backup-id names a real backup that a newer
// tombstone retired (F-120). The default restore refuses a tombstoned
// account; naming a backup is the operator's choice, so this warns.
func warnRetired(res *discover.Result, hit *discover.Candidate) {
	for _, c := range res.Candidates { // newest first
		if c.Manifest.Tombstone && manifest.Newer(c.Manifest, hit.Manifest) {
			fmt.Fprintf(stdout, "  WARNING: backup %s (epoch %d seq %d) was retired by tombstone %s (epoch %d seq %d). Restore it only if you mean to bring retired configuration back.\n",
				hit.Manifest.BackupID[:16], hit.Manifest.Epoch, hit.Manifest.Seq, c.Manifest.BackupID[:16], c.Manifest.Epoch, c.Manifest.Seq)
			return
		}
	}
}

// olderThanTombstone takes the newest real backup older than the tombstone
// that was chosen, whether that is the newest one or one named by
// --backup-id. Candidates are sorted newest first.
func olderThanTombstone(res *discover.Result, tomb *discover.Candidate) (*discover.Candidate, error) {
	var cand *discover.Candidate
	past := false
	for _, c := range res.Candidates {
		if c == tomb {
			past = true
			continue
		}
		if past && !c.Manifest.Tombstone {
			cand = c
			break
		}
	}
	if cand == nil {
		return nil, fail(exitIncomplete, "no backup older than tombstone %s was found", tomb.Manifest.BackupID[:16])
	}
	fmt.Fprintf(stdout, "  using backup %s (epoch %d seq %d), the newest one older than tombstone %s\n", cand.Manifest.BackupID[:16], cand.Epoch, cand.Manifest.Seq, tomb.Manifest.BackupID[:16])
	warnStaleEpoch(res, cand)
	return cand, nil
}

// buildRestorePlan fetches the backup's on-chain data, opens the bundle
// when one is named, and builds the files to write.
func buildRestorePlan(s *source, res *discover.Result, cand *discover.Candidate, bundlePath string) (*restore.Plan, error) {
	entries, err := discover.Fetch(s.client, s.keys, res, cand)
	if err != nil {
		return nil, fetchFail(err, "")
	}
	var bundle []container.Entry
	if bundlePath != "" {
		b, err := os.ReadFile(bundlePath) // #nosec G304 -- the operator names the bundle file with --bundle
		if err != nil {
			return nil, err
		}
		bundle, err = discover.OpenBundle(s.keys, cand, b)
		if err != nil {
			return nil, fail(exitAuth, "bundle: %v", err)
		}
	}
	plan, err := restore.Build(cand.Manifest, entries, bundle)
	if err != nil {
		return nil, fail(exitRefused, "%v", err)
	}
	return plan, nil
}

// reportRestorePlan lists each file and whether it is complete, the steps
// to take before starting the server, and the same as JSON with --json.
func reportRestorePlan(plan *restore.Plan, asJSON bool) {
	hr("Files")
	partial := false
	for _, f := range plan.Files {
		// "INCOMPLETE" is the word the exit-code table uses for a missing
		// on-chain chunk, which is a broken backup and exits 5. A restore
		// without the bundle is neither: it is the expected, documented
		// case and it exits 0. Two different meanings under one word made
		// a correct, expected outcome read as a failure.
		state := "complete"
		if !f.Complete() {
			state = "PARTIAL"
			partial = true
		}
		fmt.Fprintf(stdout, "  %-40s %s  (%s, mode %04o)\n", f.Path, state, f.Source, f.Mode)
	}
	if partial {
		fmt.Fprintln(stdout, "  PARTIAL means content is missing from the file, not that the backup is damaged.")
		fmt.Fprintln(stdout, "  The listed lines were kept only in the bundle. There is no other copy: without")
		fmt.Fprintln(stdout, "  that file they have to be written again by hand.")
	}
	if len(plan.Todo) > 0 {
		hr("Before starting the server")
		for i, t := range plan.Todo {
			fmt.Fprintf(stdout, "  %d. %s\n", i+1, t)
		}
	}
	if asJSON {
		type row struct {
			Path, Source string
			Complete     bool
		}
		var rows []row
		for _, f := range plan.Files {
			rows = append(rows, row{f.Path, f.Source, f.Complete()})
		}
		b, _ := json.MarshalIndent(map[string]any{"files": rows, "todo": plan.Todo}, "", " ")
		fmt.Fprintln(stdout, string(b))
	}
}

// restoreDryRun writes the files under a temporary directory for the
// operator to inspect.
func restoreDryRun(plan *restore.Plan) error {
	dir, err := plan.WriteTemp()
	if err != nil {
		return fail(exitWrite, "%v", err)
	}
	hr("Dry run")
	fmt.Fprintf(stdout, "  files written under %s\n", dir)
	if clash := plan.PlacementClash(); clash != nil {
		fmt.Fprintf(stdout, "  WARNING: --write will refuse this backup: %v.\n", clash)
		fmt.Fprintln(stdout, "  Inspect the files. Then copy them into place by hand from that folder.")
	} else {
		fmt.Fprintln(stdout, "  Inspect them. Then re-run with --write --target /etc/xrpld to place them.")
	}
	fmt.Fprintln(stdout, modeLine(runtime.GOOS))
	return nil
}

// restoreWrite places the files into target after asking, unless --yes.
func restoreWrite(plan *restore.Plan, target string, force, yes bool) error {
	if !yes && !confirm(fmt.Sprintf("  Write %d file(s) into %s?", len(plan.Files), target)) {
		return fail(exitUsage, "cancelled; nothing was written. In a script, pass --yes to answer this up front")
	}
	written, err := plan.WriteTarget(target, force)
	if err != nil {
		return fail(exitWrite, "%v", err)
	}
	hr("Written")
	fmt.Fprintln(stdout, "  "+strings.Join(written, "\n  "))
	for _, n := range plan.PlacementNotes() {
		fmt.Fprintln(stdout, "  NOTE: "+n)
	}
	fmt.Fprintln(stdout, ownerNoteFor(runtime.GOOS))
	return nil
}

// ownerNote is printed after files are written. A backup records each
// file's mode, not its owner or group, so the files belong to whoever ran
// restore. xrpld usually runs as its own user and stops at start if it
// cannot read its config; a plain chmod 0640 on a root-owned file does that.
const ownerNote = `  owner:     a backup keeps each file's mode, not its owner or group. These files, and
             any subfolder restore made for them (mode 0750), belong to the user who ran
             restore. Before starting xrpld, give the user it runs as read access (find it
             with: systemctl show -p User <service>). See docs/restore-ceremony.md step 9.`

// ownerNoteWindows replaces ownerNote on Windows, which keeps no Unix
// mode: a restore there is a drill, or a recovery whose files still have
// to travel to the validator host.
const ownerNoteWindows = `  modes:     Windows does not keep Unix file modes. After you copy these files to the
             validator host, set each file's mode there. The list above shows them.
  owner:     owner and group are not in a backup. Before starting xrpld, give the user it
             runs as read access (find it with: systemctl show -p User <service>). See
             docs/restore-ceremony.md step 9.`

func ownerNoteFor(goos string) string {
	if goos == "windows" {
		return ownerNoteWindows
	}
	return ownerNote
}

// modeLine is the dry run's last line: what the written files carry.
func modeLine(goos string) string {
	if goos == "windows" {
		return "  Windows does not keep Unix file modes: set them on the validator host. Owner and group are not restored."
	}
	return "  The files keep their backed-up mode. Owner and group are not restored."
}

// prefix returns the first n bytes of s, or all of s when it is shorter.
// Manifest fields are authenticated but written by whoever holds the epoch
// key, so their length is not trusted.
func prefix(s string, n int) string {
	if len(s) < n {
		return s
	}
	return s[:n]
}

// fetchFail maps an error from discover.Fetch to its exit code: a missing
// chunk is an incomplete backup, a network failure is a network error, and
// anything else failed authentication. prefix starts the message of the
// first and last; a network error is reported as it is.
func fetchFail(err error, prefix string) error {
	var me *chunk.MissingError
	if errors.As(err, &me) {
		return fail(exitIncomplete, "%s%v", prefix, err)
	}
	var ne *discover.NetworkError
	if errors.As(err, &ne) {
		return fail(exitNetwork, "%v", err)
	}
	return fail(exitAuth, "%s%v", prefix, err)
}
