// Package backup turns config files into a plan (dry run) and, on request,
// submits the plan to the ledger. Plan is pure; Submit is the only place
// that signs and sends.
package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/justinnevins/xrplbak/internal/cfg"
	"github.com/justinnevins/xrplbak/internal/chunk"
	"github.com/justinnevins/xrplbak/internal/container"
	"github.com/justinnevins/xrplbak/internal/crypto"
	"github.com/justinnevins/xrplbak/internal/discover"
	"github.com/justinnevins/xrplbak/internal/dump"
	"github.com/justinnevins/xrplbak/internal/manifest"
	"github.com/justinnevins/xrplbak/internal/pubattest"
	"github.com/justinnevins/xrplbak/internal/redact"
	"github.com/justinnevins/xrplbak/internal/restore"
	"github.com/justinnevins/xrplbak/internal/xrpl"
	"github.com/justinnevins/xrplbak/internal/xrpl/codec"
	"github.com/justinnevins/xrplbak/internal/xrpl/sign"
)

// ToolVersion is stamped into manifests. Set from the Makefile via ldflags.
var ToolVersion = "xrplbak/dev"

// Options for one run.
type Options struct {
	ConfigPath     string
	ValidatorsPath string // optional
	Includes       []string
	Key            *crypto.KeyFile
	Now            time.Time
	Tombstone      bool
	// Comments says where the operator's comments go. The zero value keeps
	// them in the off-chain bundle.
	Comments redact.Mode
	// PeersOnChain puts public [ips_fixed] lines on-chain; see redact.Options.
	PeersOnChain bool
	// Seq and Supersedes come from discovery when a client is available.
	Seq        uint32
	Supersedes string
	// VPKSHA256 binds the backup to a validator identity without naming it.
	VPKSHA256 string
	// AttestPublicVPK is the validator public key (nHB...) for a public,
	// cleartext attestation. When set, Build fills Plan.AttestPublicText
	// with the exact string the validator master key must sign offline.
	AttestPublicVPK string
}

// Plan is everything computable without the network.
type Plan struct {
	BackupID   []byte
	Manifest   *manifest.Manifest
	Chunks     [][]byte // ciphertext per on-chain chunk
	ChunkMemos []codec.Memo
	Bundle     []byte // encrypted bundle stream
	Moves      []redact.Move
	Role       string
	OnChainTxt map[string]string // path -> canonical on-chain text, for the report
	AttestText string
	// AttestPublicText is the string the validator master key signs for a
	// public attestation, empty unless AttestPublicVPK was given.
	AttestPublicText string
	// ManifestParts is the number of manifest transactions the run will
	// send, projected with the chunk tx fields at their longest. Submit
	// seals the real manifest and may need one part fewer, never more.
	ManifestParts int
}

// Build reads, redacts, encodes, and encrypts. It never touches the network.
func Build(o Options) (*Plan, error) {
	if o.Key == nil {
		return nil, errors.New("key file is required")
	}
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	if o.Tombstone && len(o.Includes) > 0 {
		return nil, errors.New("a tombstone stores no files; it cannot take --include")
	}
	in, err := readInputs(o)
	if err != nil {
		return nil, err
	}
	pk, err := packInputs(in)
	if err != nil {
		return nil, err
	}
	id := o.Key.Key.BackupID(append(append([]byte{}, pk.onPacked...), pk.bundlePacked...), o.Key.Epoch, o.Seq)
	m := newManifest(o, in, pk, id)
	p := &Plan{BackupID: id, Manifest: m, Moves: in.moves, Role: in.role, OnChainTxt: in.onTxt}
	if !o.Tombstone {
		if err := sealPlan(p, o.Key.Key.BackupKey(id), o.Key.Key.BundleKey(id), pk); err != nil {
			return nil, err
		}
	}
	n, err := projectedManifestParts(m)
	if err != nil {
		return nil, err
	}
	if n > chunk.MaxManifestParts {
		return nil, fmt.Errorf("the manifest needs %d parts; the limit is %d. Discovery would never find this backup. Use fewer --include files or shorter paths", n, chunk.MaxManifestParts)
	}
	p.ManifestParts = n
	p.AttestText = manifest.AttestString(m.BackupID, m.OnChain.PlainSHA256, m.Bundle.PlainSHA256)
	if o.AttestPublicVPK != "" {
		p.AttestPublicText = pubattest.SignString(o.AttestPublicVPK, sign.EncodeAddress(o.Key.AccountID[:]), o.Key.Epoch, o.Seq, m.BackupID)
	}
	return p, nil
}

// inputs is what Build read from disk: the on-chain and bundle container
// entries, one manifest entry per file, and the lines moved to the bundle.
type inputs struct {
	onEntries, bundleEntries []container.Entry
	files                    []manifest.File
	moves                    []redact.Move
	role                     string
	onTxt                    map[string]string // path -> canonical on-chain text
}

// readInputs reads the config, validators file and includes. A tombstone
// reads nothing. Each file may be named once.
func readInputs(o Options) (*inputs, error) {
	in := &inputs{role: "node", onTxt: map[string]string{}}
	if !o.Tombstone {
		if err := in.addSplit(o, o.ConfigPath); err != nil {
			return nil, err
		}
		if o.ValidatorsPath != "" {
			if err := in.addSplit(o, o.ValidatorsPath); err != nil {
				return nil, err
			}
		}
		for _, inc := range o.Includes {
			if err := in.addInclude(inc); err != nil {
				return nil, err
			}
		}
	}
	// One file, one manifest entry. An --include equal to --config once put
	// the whole file in the bundle beside its on-chain split, and restore
	// merged the two into a file with its content doubled.
	seen := map[string]bool{}
	for _, f := range in.files {
		if seen[f.Path] {
			return nil, fmt.Errorf("%s is named more than once (by --config, --validators or --include); name each file once", f.Path)
		}
		seen[f.Path] = true
	}
	return in, nil
}

// addSplit reads one config file and splits it into what goes on-chain and
// what goes to the bundle.
func (in *inputs) addSplit(o Options, path string) error {
	raw, mode, path, err := readFile(path)
	if err != nil {
		return err
	}
	res, err := redact.Split(cfg.Parse(string(raw)), redact.Options{Comments: o.Comments, PeersOnChain: o.PeersOnChain})
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if res.Role == "validator" {
		in.role = "validator"
	}
	for _, mv := range res.Moves {
		mv.File = path
		in.moves = append(in.moves, mv)
	}
	on := res.OnChain.Render()
	in.onTxt[path] = on
	in.onEntries = append(in.onEntries, container.Entry{Path: path, Mode: mode, Data: []byte(on)})
	where := "onchain"
	if len(res.Bundle.Lines) > 0 {
		in.bundleEntries = append(in.bundleEntries, container.Entry{Path: path, Mode: mode, Data: []byte(res.Bundle.Render())})
		where = "onchain+bundle"
	}
	// Hash the operator's own bytes. That is what a correct restore
	// reproduces, and what "complete" has to mean.
	sum := sha256.Sum256(raw)
	in.files = append(in.files, manifest.File{Path: path, Mode: mode, SHA256: hex.EncodeToString(sum[:]), Where: where})
	return nil
}

// addInclude reads one --include file whole into the bundle, after
// refusing key material.
func (in *inputs) addInclude(inc string) error {
	raw, mode, inc, err := readFile(inc)
	if err != nil {
		return err
	}
	if err := refuseSecrets(inc, raw); err != nil {
		return err
	}
	in.bundleEntries = append(in.bundleEntries, container.Entry{Path: inc, Mode: mode, Data: raw})
	sum := sha256.Sum256(raw)
	in.files = append(in.files, manifest.File{Path: inc, Mode: mode, SHA256: hex.EncodeToString(sum[:]), Where: "bundle"})
	return nil
}

// packed is the encoded and packed containers, and the on-chain one cut
// into chunk pieces.
type packed struct {
	onRaw, bundleRaw       []byte
	onPacked, bundlePacked []byte
	pieces                 [][]byte
}

// packInputs encodes and packs both containers and cuts the on-chain one
// into chunks, refusing more than chunk.MaxChunks.
func packInputs(in *inputs) (*packed, error) {
	var pk packed
	var err error
	if pk.onRaw, err = container.Encode(in.onEntries); err != nil {
		return nil, err
	}
	if pk.bundleRaw, err = container.Encode(in.bundleEntries); err != nil {
		return nil, err
	}
	if pk.onPacked, err = container.Pack(pk.onRaw); err != nil {
		return nil, err
	}
	if pk.bundlePacked, err = container.Pack(pk.bundleRaw); err != nil {
		return nil, err
	}
	if pk.pieces, err = chunk.Split(pk.onPacked); err != nil {
		return nil, err
	}
	if len(pk.pieces) > chunk.MaxChunks {
		return nil, fmt.Errorf("on-chain config needs %d chunks; the limit is %d (%d bytes). Shorten the config or the validators file; comments already go to the bundle unless --comments=onchain", len(pk.pieces), chunk.MaxChunks, chunk.MaxChunks*container.BlockLen)
	}
	return &pk, nil
}

// newManifest fills in the manifest for backup id. Chunk hashes and bundle
// ciphertext fields come later, from sealPlan.
func newManifest(o Options, in *inputs, pk *packed, id []byte) *manifest.Manifest {
	m := &manifest.Manifest{Epoch: o.Key.Epoch, Seq: o.Seq, BackupID: hex.EncodeToString(id), Created: o.Now.UTC().Format(time.RFC3339), Tool: ToolVersion}
	m.Node.Role = in.role
	m.Node.VPKSHA256 = o.VPKSHA256
	onSum := sha256.Sum256(pk.onRaw)
	m.OnChain.PlainSHA256 = hex.EncodeToString(onSum[:])
	m.OnChain.PlainLen = len(pk.onRaw)
	bSum := sha256.Sum256(pk.bundleRaw)
	m.Bundle.PlainSHA256 = hex.EncodeToString(bSum[:])
	m.Files = in.files
	for _, mv := range in.moves {
		idx := 0
		for i, f := range in.files {
			if f.Path == mv.File {
				idx = i + 1
				break
			}
		}
		m.Redactions = append(m.Redactions, manifest.Redaction{FileIndex: idx, Stanza: mv.Stanza, Lines: mv.Lines, Comments: mv.Comments, To: "bundle"})
	}
	m.Supersedes = o.Supersedes
	m.Tombstone = o.Tombstone
	return m
}

// sealPlan encrypts each chunk and the bundle into p, and records their
// hashes in the manifest.
func sealPlan(p *Plan, kb, kbundle [crypto.KeyLen]byte, pk *packed) error {
	m, id := p.Manifest, p.BackupID
	total := uint16(len(pk.pieces))
	for i, piece := range pk.pieces {
		ct := crypto.SealChunk(kb, id, uint16(i), total, piece)
		memo, err := chunk.Encode(chunk.TypeChunk, id, uint16(i), total, nil, ct)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(ct)
		m.OnChain.Chunks = append(m.OnChain.Chunks, manifest.Chunk{Index: i, SHA256: hex.EncodeToString(sum[:])})
		p.Chunks = append(p.Chunks, ct)
		p.ChunkMemos = append(p.ChunkMemos, memo)
	}
	p.Bundle = crypto.SealBundle(kbundle, id, pk.bundlePacked)
	cSum := sha256.Sum256(p.Bundle)
	m.Bundle.CipherSHA256 = hex.EncodeToString(cSum[:])
	m.Bundle.Len = len(p.Bundle)
	return nil
}

// readFile reads a regular file and returns its content, permission bits,
// and absolute path. Paths are stored absolute so restore can never see
// a ".." component.
func readFile(path string) ([]byte, uint32, string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, 0, "", err
	}
	path = abs
	st, err := os.Lstat(path)
	if err != nil {
		return nil, 0, "", err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, 0, "", fmt.Errorf("%s is a symlink; point at the real file", path)
	}
	if !st.Mode().IsRegular() {
		return nil, 0, "", fmt.Errorf("%s is not a regular file", path)
	}
	// restore refuses a path with control or invisible characters, so a
	// backup that stores one could never be restored. Say so now, before
	// anything is sent. The name is quoted: it must not reach the terminal
	// raw.
	if err := restore.CheckPath(path); err != nil {
		if runtime.GOOS == "windows" {
			return nil, 0, "", fmt.Errorf("backup does not run on Windows: it reads the config on the validator host and stores POSIX paths, and %q is not one. Run backup on the host. The Windows build restores, verifies and checks attestations", path)
		}
		return nil, 0, "", fmt.Errorf("%q cannot be backed up: its name holds a control or invisible character, or is not a clean absolute path, and restore would refuse it. Rename the file", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, "", err
	}
	return b, uint32(st.Mode().Perm()), path, nil
}

// refuseSecrets applies the C0 scanners to an --include file. Includes go
// to the bundle, but master keys still never enter the tool.
func refuseSecrets(path string, raw []byte) error {
	base := strings.ToLower(filepath.Base(path))
	if base == "validator-keys.json" || base == "wallet.db" || strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") {
		return fmt.Errorf("%s: refused. xrplbak never handles validator master keys, wallet.db, or private key files", path)
	}
	// The scan also reads the file with its NUL bytes dropped: in UTF-16
	// every other byte of plain text is zero, which hid both words.
	low := strings.ToLower(string(raw))
	for _, text := range []string{low, strings.ReplaceAll(low, "\x00", "")} {
		if strings.Contains(text, "secret_key") || strings.Contains(text, "-----begin") {
			return fmt.Errorf("%s: refused. File contains key material (secret_key or PEM)", path)
		}
	}
	// The tool's own secrets (F-117). In the bundle they would recover
	// nothing: it opens only with the key they hold.
	views := [][]byte{raw}
	if bytes.IndexByte(raw, 0) >= 0 {
		views = append(views, bytes.ReplaceAll(raw, []byte{0}, nil))
	}
	for _, b := range views {
		if own := crypto.OwnSecret(b); own != "" {
			return fmt.Errorf("%s: refused. File holds %s. The bundle opens only with your recovery key, so a copy inside it cannot help you recover. Keep the words or shares on paper, away from this host", path, own)
		}
	}
	return nil
}

// projectedManifestParts counts the parts the manifest will need once
// Submit fills in the chunk tx hashes and ledgers, the only fields that
// grow after Build. Placeholders are the longest values those fields take.
func projectedManifestParts(m *manifest.Manifest) (int, error) {
	plain, err := projectedManifest(m)
	if err != nil {
		return 0, err
	}
	return (len(plain) + chunk.ManifestPartLen - 1) / chunk.ManifestPartLen, nil
}

// projectedManifest marshals a copy of m with the chunk tx fields at their
// longest. The caller's manifest is left untouched.
func projectedManifest(m *manifest.Manifest) ([]byte, error) {
	draft := *m
	draft.OnChain.Chunks = append([]manifest.Chunk(nil), m.OnChain.Chunks...)
	for i := range draft.OnChain.Chunks {
		draft.OnChain.Chunks[i].TxHash = strings.Repeat("F", 64)
		draft.OnChain.Chunks[i].Ledger = math.MaxUint32
	}
	return manifest.Marshal(&draft)
}

// ManifestMemos encrypts the finished manifest into memo parts under a
// fresh random nonce prefix. Call it once per sealing run; never re-seal a
// manifest that already landed (Submit reuses recorded parts instead).
func ManifestMemos(key crypto.EpochKey, id []byte, m *manifest.Manifest) ([]codec.Memo, []byte, error) {
	plain, err := manifest.Marshal(m)
	if err != nil {
		return nil, nil, err
	}
	prefix, err := crypto.NewManifestNonce()
	if err != nil {
		return nil, nil, err
	}
	kb := key.BackupKey(id)
	n := (len(plain) + chunk.ManifestPartLen - 1) / chunk.ManifestPartLen
	if n > chunk.MaxManifestParts {
		return nil, nil, fmt.Errorf("the manifest needs %d parts; the limit is %d. Nothing was published", n, chunk.MaxManifestParts)
	}
	var memos []codec.Memo
	for i := 0; i < n; i++ {
		lo, hi := i*chunk.ManifestPartLen, (i+1)*chunk.ManifestPartLen
		if hi > len(plain) {
			hi = len(plain)
		}
		ct := crypto.SealManifest(kb, id, prefix, uint16(i), uint16(n), plain[lo:hi])
		memo, err := chunk.Encode(chunk.TypeManifest, id, uint16(i), uint16(n), prefix, ct)
		if err != nil {
			return nil, nil, err
		}
		memos = append(memos, memo)
	}
	return memos, plain, nil
}

// landed is a manifest part already on the ledger, found in the dump.
type landed struct {
	tx    dump.Tx
	total uint16
}

// FeePoll is how often a fee above the cap is read again.
const FeePoll = 15 * time.Second

// Submitter carries what Submit needs beyond the plan.
type Submitter struct {
	// anchorSent is the anchor the batched path built, kept to compare
	// with the DID entry it reads back.
	anchorSent []byte
	// confirmed is set once every entry in Dump is the ledger's own answer.
	confirmed bool
	// stale and staleDID are what a resumed dump held that this run cannot
	// use, such as another ledger's transactions. They may be the only copy
	// of a complete backup, so the file keeps them until the anchor lands.
	stale    []dump.Tx
	staleDID *dump.DID

	Client xrpl.Client
	Writer *sign.Key
	Key    *crypto.KeyFile
	Log    func(string, ...any)
	Sleep  func(time.Duration)
	MaxFee uint64
	// FeeWait is how long to wait, re-reading the network fee every
	// FeePoll, while it is above MaxFee. Zero refuses at once.
	FeeWait time.Duration
	Dump    *dump.Dump // filled in as transactions validate
	DumpOut string     // path to write the dump after every step
	// Batch wraps the transactions in XLS-56 Batch transactions
	// (tfAllOrNothing). The caller sets it only when the server reports the
	// BatchV1_1 amendment enabled. See submitBatched.
	Batch bool
	// AttestMemo, when set, is a cleartext public attestation memo attached
	// to the DID anchor transaction. It carries no secret and is safe on a
	// public ledger. See internal/pubattest.
	AttestMemo *codec.Memo
	// DelegationMemo, when set, publishes a delegation to an attestation
	// key. It rides the anchor transaction ahead of the attestation it
	// makes valid. See internal/pubattest.
	DelegationMemo *codec.Memo
}

// anchorMemos returns the memos to attach to the anchor transaction: a
// delegation, then the public attestation, when the operator provided them.
func (s *Submitter) anchorMemos() []codec.Memo {
	var out []codec.Memo
	if s.DelegationMemo != nil {
		out = append(out, *s.DelegationMemo)
	}
	if s.AttestMemo != nil {
		out = append(out, *s.AttestMemo)
	}
	return out
}

// onLedger returns the record the ledger being written to holds for hash,
// when that is a validated, successful transaction sent by the writer
// account, and nil when it is not. Not found is a plain no. Any other
// answer is unknown, and unknown is an error: an unreachable ledger is
// never a reason to guess.
func (s *Submitter) onLedger(hash string) (*xrpl.TxRecord, error) {
	rec, err := s.Client.Tx(hash)
	if errors.Is(err, xrpl.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !rec.Validated || rec.Result != "tesSUCCESS" || rec.Account != s.Writer.Address() {
		return nil, nil
	}
	return rec, nil
}

// completeManifest reports whether parts hold a whole manifest: every part
// from 0 to total-1, all naming the same total. It returns part 0. Counting parts is not enough; part 0 of 2 and part 5
// of 6 are two parts and no manifest.
func completeManifest(parts map[uint16]landed) (landed, bool) {
	first, ok := parts[0]
	if !ok || int(first.total) != len(parts) {
		return landed{}, false
	}
	for i := uint16(0); i < first.total; i++ {
		p, ok := parts[i]
		if !ok || p.total != first.total {
			return landed{}, false
		}
	}
	return first, true
}

// Submit sends chunks, then the manifest, then the anchor. Each step waits
// for validation. The dump is rewritten after every validated transaction
// so an interrupted run can be resumed.
func (s *Submitter) Submit(p *Plan) error {
	s.defaults()
	if s.Dump.BackupID == "" {
		s.Dump.BackupID = p.Manifest.BackupID
	}
	recorded, reuse, err := s.resumeState(p)
	if err != nil {
		return err
	}
	s.confirmed = true

	m := p.Manifest
	if s.Batch {
		return s.submitBatched(p, recorded, reuse)
	}
	for i := range p.ChunkMemos {
		if s.reuseChunk(p, recorded, i) {
			continue
		}
		if err := s.sendChunk(p, i); err != nil {
			return err
		}
	}

	var manifestHash string
	var manifestLedger uint32
	// A complete manifest already on the ledger is reused as is. A partial
	// one is abandoned: re-sealing it would reuse its nonce.
	if reuse != nil {
		manifestHash, manifestLedger = reuse.TxHash, reuse.Ledger
		s.Log("manifest already on ledger (tx %s)", manifestHash)
	}
	if manifestHash == "" {
		memos, _, err := ManifestMemos(s.Key.Key, p.BackupID, m)
		if err != nil {
			return err
		}
		for i := range memos {
			hash, ledger, err := s.sendManifestPart(memos, i)
			if err != nil {
				return err
			}
			if i == 0 {
				manifestHash, manifestLedger = hash, ledger
			}
		}
	}

	data, err := s.anchorData(p, m, manifestHash, manifestLedger)
	if err != nil {
		return err
	}
	s.Log("submitting DID anchor")
	_, ledger, err := s.send(&codec.Tx{Type: codec.TxDIDSet, Data: data, Memos: s.anchorMemos()})
	if err != nil {
		return fmt.Errorf("anchor: %w", err)
	}
	return s.recordAnchor(ledger, data)
}

// manifestPartsByNonce holds the manifest parts already on the ledger,
// grouped by nonce.
type manifestPartsByNonce = map[[crypto.ManifestNonceLen]byte]map[uint16]landed

// resumeState rebuilds the dump from the ledger and works out what is left
// to send. The progress file only says which transactions to ask about.
// Each one is read back from the ledger being written to, and both what it
// carries and what the dump keeps are the ledger's answer, never the
// file's. A file carried to another network, written before a reset, or
// damaged would otherwise skip chunks that ledger never saw, or end up as
// an offline restore source that does not restore.
//
// It returns the recorded transactions by chunk ciphertext hash, and the
// manifest already on the ledger when the run can reuse it, or nil.
func (s *Submitter) resumeState(p *Plan) (map[string]dump.Tx, *discover.Candidate, error) {
	recorded := map[string]dump.Tx{}
	manifestParts := manifestPartsByNonce{}
	var kept, stale []dump.Tx
	for _, t := range s.Dump.Txs {
		held, err := s.onLedger(t.Hash)
		if err != nil {
			return nil, nil, fmt.Errorf("resume: cannot confirm recorded tx %s on the ledger: %w", t.Hash, err)
		}
		if held == nil {
			s.Log("recorded tx %s is not on this ledger; resending", t.Hash)
			stale = append(stale, t)
			continue
		}
		t = heldTx(t.Hash, held)
		if !credit(p, t, held.Memos, recorded, manifestParts) && !strings.HasPrefix(held.TxType, "DID") {
			s.Log("recorded tx %s does not carry this backup's data on the ledger; resending", t.Hash)
			continue
		}
		kept = append(kept, t)
	}
	s.Dump.Txs, s.stale = kept, stale
	// Every run ends by sending the anchor, which sets this again.
	s.Dump.DID, s.staleDID = nil, s.Dump.DID

	reuse, err := s.reusableManifest(p, recorded, manifestParts)
	if err != nil {
		return nil, nil, err
	}
	if reuse == nil {
		s.dropManifestParts(p)
	}
	return recorded, reuse, nil
}

// heldTx is the dump entry for a transaction as the ledger holds it.
func heldTx(hash string, held *xrpl.TxRecord) dump.Tx {
	return dump.Tx{Hash: hash, LedgerIndex: held.LedgerIndex, Result: held.Result, TxJSON: held.Raw}
}

// reusableManifest returns the complete manifest already on the ledger, or
// nil when there is none to reuse. A manifest names its chunks by
// transaction, so it is reusable only with those very transactions: any the
// dump lacks are fetched from the ledger and added, and when the ledger
// does not hold one, a new manifest is needed. The batched path refuses
// instead of fetching.
func (s *Submitter) reusableManifest(p *Plan, recorded map[string]dump.Tx, manifestParts manifestPartsByNonce) (*discover.Candidate, error) {
	if !landedManifest(manifestParts) {
		return nil, nil
	}
	// Read the dump the way an offline restore will, so that both settle on
	// the same manifest when the ledger holds more than one.
	res, err := discover.Run(&dump.Client{D: s.Dump}, discover.FileKeys{E: s.Key.Epoch, Key: s.Key.Key}, s.Writer.Address(), s.Key.Epoch)
	if err != nil {
		return nil, fmt.Errorf("resume: read the recorded manifest: %w", err)
	}
	var landed *discover.Candidate
	for _, c := range res.Candidates {
		if c.BackupID == [16]byte(p.BackupID) {
			landed = c
		}
	}
	if landed == nil || len(landed.Manifest.OnChain.Chunks) != len(p.ChunkMemos) {
		return nil, nil
	}
	inDump := map[string]bool{}
	for _, t := range s.Dump.Txs {
		inDump[strings.ToUpper(t.Hash)] = true
	}
	var found []dump.Tx
	for i, c := range landed.Manifest.OnChain.Chunks {
		known := inDump[strings.ToUpper(c.TxHash)]
		if !known && s.Batch {
			return nil, errors.New("the dump records a complete manifest but not every chunk it names; refusing to guess. Start a new backup")
		}
		held, err := s.onLedger(c.TxHash)
		if err != nil {
			return nil, fmt.Errorf("resume: cannot confirm chunk %d (tx %s) on the ledger: %w", i+1, c.TxHash, err)
		}
		carried := map[string]dump.Tx{}
		if held != nil {
			credit(p, heldTx(c.TxHash, held), held.Memos, carried, manifestPartsByNonce{})
		}
		sum := p.Manifest.OnChain.Chunks[i].SHA256
		t, ok := carried[sum]
		if !ok {
			s.Log("the manifest on the ledger names tx %s for chunk %d, which is not there; sending a new manifest", c.TxHash, i+1)
			return nil, nil
		}
		recorded[sum] = t
		if !known {
			found = append(found, t)
		}
	}
	s.Dump.Txs = append(found, s.Dump.Txs...)
	return landed, nil
}

// dropManifestParts takes this backup's manifest parts out of the dump when
// the run seals a new manifest. An offline restore would otherwise find the
// abandoned one first.
func (s *Submitter) dropManifestParts(p *Plan) {
	var kept []dump.Tx
	for _, t := range s.Dump.Txs {
		if len(partsIn(p, t)) == 0 {
			kept = append(kept, t)
		} else {
			s.stale = append(s.stale, t)
		}
	}
	s.Dump.Txs = kept
}

// partsIn returns p's manifest parts that the dump entry t carries.
func partsIn(p *Plan, t dump.Tx) manifestPartsByNonce {
	parts := manifestPartsByNonce{}
	if rec, err := xrpl.ParseTxJSON(t.TxJSON, nil); err == nil {
		credit(p, t, rec.Memos, map[string]dump.Tx{}, parts)
	}
	return parts
}

// ManifestLanded reports whether the ledger holds p's whole manifest, sent
// or confirmed by this run. From then on discovery finds the backup, anchor or
// not, and the next plan is a new backup rather than a resume.
func (s *Submitter) ManifestLanded(p *Plan) bool {
	if !s.confirmed {
		return false
	}
	all := manifestPartsByNonce{}
	for _, t := range s.Dump.Txs {
		for nonce, parts := range partsIn(p, t) {
			if all[nonce] == nil {
				all[nonce] = map[uint16]landed{}
			}
			for i, l := range parts {
				all[nonce][i] = l
			}
		}
	}
	return landedManifest(all)
}

// credit records what the ledger's memos for t carry for p: chunks by
// ciphertext hash, manifest parts by nonce and index. It reports whether
// any memo belongs to p.
func credit(p *Plan, t dump.Tx, memos []codec.Memo, recorded map[string]dump.Tx, manifestParts manifestPartsByNonce) bool {
	credited := false
	for _, m := range memos {
		pl, ok := chunk.Decode(m)
		if !ok || pl.BackupID != [16]byte(p.BackupID) {
			continue
		}
		credited = true
		if pl.Type == chunk.TypeChunk {
			sum := sha256.Sum256(pl.Ciphertext)
			recorded[hex.EncodeToString(sum[:])] = t
		} else {
			if manifestParts[pl.Nonce] == nil {
				manifestParts[pl.Nonce] = map[uint16]landed{}
			}
			manifestParts[pl.Nonce][pl.Index] = landed{tx: t, total: pl.Total}
		}
	}
	return credited
}

// reuseChunk reports whether chunk i is already on the ledger. When it is,
// the manifest keeps its recorded hash and ledger.
func (s *Submitter) reuseChunk(p *Plan, recorded map[string]dump.Tx, i int) bool {
	m := p.Manifest
	t, ok := recorded[m.OnChain.Chunks[i].SHA256]
	if !ok {
		return false
	}
	m.OnChain.Chunks[i].TxHash, m.OnChain.Chunks[i].Ledger = t.Hash, t.LedgerIndex
	s.Log("chunk %d of %d already on ledger (tx %s)", i+1, len(p.ChunkMemos), t.Hash)
	return true
}

// sendChunk sends chunk i as its own transaction and records where it
// landed in the manifest.
func (s *Submitter) sendChunk(p *Plan, i int) error {
	s.Log("submitting chunk %d of %d", i+1, len(p.ChunkMemos))
	hash, ledger, err := s.send(&codec.Tx{Type: codec.TxAccountSet, Memos: []codec.Memo{p.ChunkMemos[i]}})
	if err != nil {
		return fmt.Errorf("chunk %d: %w", i, err)
	}
	p.Manifest.OnChain.Chunks[i].TxHash, p.Manifest.OnChain.Chunks[i].Ledger = hash, ledger
	return nil
}

// landedManifest reports whether a complete manifest is on the ledger.
func landedManifest(manifestParts manifestPartsByNonce) bool {
	for _, parts := range manifestParts {
		if _, ok := completeManifest(parts); ok {
			return true
		}
	}
	return false
}

// sendManifestPart sends manifest part i as its own transaction.
func (s *Submitter) sendManifestPart(memos []codec.Memo, i int) (string, uint32, error) {
	s.Log("submitting manifest part %d of %d", i+1, len(memos))
	hash, ledger, err := s.send(&codec.Tx{Type: codec.TxAccountSet, Memos: []codec.Memo{memos[i]}})
	if err != nil {
		return "", 0, fmt.Errorf("manifest part %d: %w", i, err)
	}
	return hash, ledger, nil
}

func (s *Submitter) defaults() {
	if s.MaxFee == 0 {
		s.MaxFee = 5000
	}
	if s.Sleep == nil {
		s.Sleep = time.Sleep
	}
	if s.Log == nil {
		s.Log = func(string, ...any) {}
	}
	if s.Dump == nil {
		s.Dump = &dump.Dump{Account: s.Writer.Address()}
	}
}

// DeleteAnchor sends DIDDelete. Used with --tombstone --delete-anchor.
func (s *Submitter) DeleteAnchor() error {
	if _, _, err := s.send(&codec.Tx{Type: codec.TxDIDDelete}); err != nil {
		return err
	}
	// The dump is the offline restore source. It must not keep an anchor
	// the ledger no longer has.
	s.Dump.DID = nil
	return s.saveDump()
}

// recordAnchor saves the finished dump: this run's transactions and the
// anchor, and nothing a resumed file held besides.
func (s *Submitter) recordAnchor(ledger uint32, data []byte) error {
	s.Dump.DID = &dump.DID{LedgerIndex: ledger, Data: strings.ToUpper(hex.EncodeToString(data))}
	s.stale, s.staleDID = nil, nil
	return s.saveDump()
}

// saveDump writes the dump file. Until the anchor lands it also carries the
// stale entries. An entry whose hash this run has recorded itself is left
// out: a dump with one hash twice is refused when it is read.
func (s *Submitter) saveDump() error {
	if s.DumpOut == "" {
		return nil
	}
	d := *s.Dump
	if d.DID == nil {
		d.DID = s.staleDID
	}
	have := map[string]bool{}
	for _, t := range d.Txs {
		have[strings.ToUpper(t.Hash)] = true
	}
	d.Txs = append([]dump.Tx(nil), d.Txs...)
	for _, t := range s.stale {
		if !have[strings.ToUpper(t.Hash)] {
			d.Txs = append(d.Txs, t)
		}
	}
	return d.Save(s.DumpOut)
}

// feeRate reads the network fee per transaction: the open-ledger fee, never
// below the base fee. While it is above MaxFee it waits, reading it again
// every FeePoll, for at most FeeWait. Nothing is signed or sent while it
// waits, so giving up leaves nothing half done on the ledger.
func (s *Submitter) feeRate() (*xrpl.ServerState, uint64, error) {
	var waited time.Duration
	for {
		st, err := s.Client.ServerInfo()
		if err != nil {
			return nil, 0, err
		}
		rate := st.OpenLedgerFee
		if rate < st.BaseFeeDrops {
			rate = st.BaseFeeDrops
		}
		if rate <= s.MaxFee {
			return st, rate, nil
		}
		if waited+FeePoll > s.FeeWait {
			if waited > 0 {
				return nil, 0, fmt.Errorf("network fee is %d drops, above the %d drop cap, after waiting %s. Retry later or raise --max-fee", rate, s.MaxFee, waited)
			}
			return nil, 0, fmt.Errorf("network fee is %d drops, above the %d drop cap. Retry later or raise --max-fee", rate, s.MaxFee)
		}
		if waited == 0 {
			s.Log("network fee is %d drops, above the %d drop cap; waiting up to %s for it to fall", rate, s.MaxFee, s.FeeWait)
		}
		s.Sleep(FeePoll)
		waited += FeePoll
	}
}

// send signs, submits, waits for validation, and records the result.
func (s *Submitter) send(tx *codec.Tx) (hash string, ledger uint32, err error) {
	s.defaults()
	out := &sent{what: "tx"}
	for attempt := 0; attempt < 3; attempt++ {
		st, fee, err := s.feeRate()
		if err != nil {
			return "", 0, err
		}
		acct, err := s.Client.AccountInfo(s.Writer.Address())
		if errors.Is(err, xrpl.ErrNotFound) {
			return "", 0, fmt.Errorf("account %s does not exist on this network yet. Fund it with at least 1.5 XRP and retry", s.Writer.Address())
		} else if err != nil {
			return "", 0, err
		}
		if rec, err := s.before(out, acct.Sequence); rec != nil || err != nil {
			return s.landed(rec, err)
		}
		if len(out.hashes) > 0 && acct.Sequence < out.seq {
			s.Sleep(4 * time.Second) // this server lags
			continue
		}
		if acct.BalanceDrops < 1_200_000+fee {
			return "", 0, fmt.Errorf("account %s holds %d drops; it needs the 1.2 XRP reserve plus fees", s.Writer.Address(), acct.BalanceDrops)
		}
		tx.Sequence = acct.Sequence
		tx.LastLedgerSequence = st.ValidatedLedger + 20
		tx.FeeDrops = fee
		tx.SigningPubKey = s.Writer.PublicKey()
		tx.Account = s.Writer.AccountID()
		payload, err := codec.SigningPayload(tx)
		if err != nil {
			return "", 0, err
		}
		tx.TxnSignature = s.Writer.Sign(payload)
		blob, err := codec.Serialize(tx, true)
		if err != nil {
			return "", 0, err
		}
		hash = codec.Hash(blob)
		code, err := s.Client.Submit(blob)
		if err != nil {
			return "", 0, err
		}
		switch {
		case code == "tesSUCCESS" || code == "terQUEUED":
		case code == "tefALREADY" && slices.Contains(out.hashes, hash): // the same copy again
		case code == "tefPAST_SEQ" || code == "terPRE_SEQ":
			if code == "terPRE_SEQ" { // the server may hold it and apply it later
				out.add(hash, tx.Sequence, tx.LastLedgerSequence)
			}
			s.Sleep(4 * time.Second)
			continue
		default:
			return "", 0, fmt.Errorf("submit returned %s for tx %s", code, hash)
		}
		out.add(hash, tx.Sequence, tx.LastLedgerSequence)
		if rec, err := s.await(out, false); rec != nil || err != nil {
			return s.landed(rec, err)
		}
		// Not on the ledger: try again with a fresh LastLedgerSequence.
	}
	if rec, err := s.lastLook(out); rec != nil || err != nil {
		return s.landed(rec, err)
	}
	return "", 0, fmt.Errorf("transaction did not validate after 3 attempts")
}

// landed records a validated transaction in the dump, or passes err on.
func (s *Submitter) landed(rec *xrpl.TxRecord, err error) (string, uint32, error) {
	if err != nil {
		return "", 0, err
	}
	if rec.Result != "tesSUCCESS" {
		return "", 0, fmt.Errorf("tx %s validated with result %s", rec.Hash, rec.Result)
	}
	s.Dump.Txs = append(s.Dump.Txs, dump.Tx{Hash: rec.Hash, LedgerIndex: rec.LedgerIndex, Result: rec.Result, TxJSON: rec.Raw})
	if err := s.saveDump(); err != nil {
		return "", 0, err
	}
	return rec.Hash, rec.LedgerIndex, nil
}

// ErrLastSeq: the next seq would wrap to 0 and sort below every older
// backup. A new epoch starts again at seq 1.
var ErrLastSeq = errors.New("the newest backup is at the last seq (4294967295) of this epoch. Run init --rotate, then back up again: the new epoch starts at seq 1")

// NextSeq asks discovery for the latest backup so the new one supersedes it.
func NextSeq(c xrpl.Client, key *crypto.KeyFile, account string) (seq uint32, supersedes string, warnings []string, err error) {
	res, err := discover.Run(c, discover.FileKeys{E: key.Epoch, Key: key.Key}, account, key.Epoch)
	if err != nil {
		return 0, "", nil, err
	}
	return NextSeqFrom(res, key)
}

// NextSeqFrom is NextSeq on a discovery result the caller already has.
func NextSeqFrom(res *discover.Result, key *crypto.KeyFile) (seq uint32, supersedes string, warnings []string, err error) {
	warns := res.Warnings
	if res.AnchorMissing != "" {
		// The anchor authenticated with this key, so its (epoch, seq) is
		// this writer's own record of the newest backup. A server that
		// prunes history, or lags, still returns the anchor but not the
		// manifest it names. Continue above the anchor: a plan at or below
		// it would rank under the backup it is meant to supersede.
		a := res.Anchor
		if a.Seq == math.MaxUint32 {
			return 0, "", warns, ErrLastSeq
		}
		id := hex.EncodeToString(a.BackupID[:])
		return a.Seq + 1, id, append(warns, fmt.Sprintf("the DID anchor names backup %s (epoch %d seq %d), but the history this server returned does not show it (the server prunes history or is behind). This backup continues above it at seq %d. To verify or restore later, read from a server with full history, or use the dump file each backup writes", id[:16], a.Epoch, a.Seq, a.Seq+1)), nil
	}
	if res.Latest == nil && res.Anchor != nil && res.Anchor.Epoch > key.Epoch {
		// The anchor's epoch is readable without the key. Anyone holding
		// the writer seed can write it, so this warns and does not refuse.
		warns = append(warns, fmt.Sprintf("the DID anchor names epoch %d, newer than this key file (epoch %d). A newer key file may exist: back up with it. This plan writes epoch %d, which restore ranks below every epoch %d backup", res.Anchor.Epoch, key.Epoch, key.Epoch, res.Anchor.Epoch))
	} else if key.Epoch > 0 && res.Latest == nil {
		// After a rotation the key file cannot read older epochs. That is
		// the design, not an attack, so say so instead of alarming.
		warns = []string{fmt.Sprintf("key file is epoch %d; backups from earlier epochs are not readable with it (expected after a rotation). This backup starts the new epoch at seq 1", key.Epoch)}
	}
	if res.Conflict != "" {
		// Do not add a third backup at the disputed seq. Start above it.
		if res.Candidates[0].Manifest.Seq == math.MaxUint32 {
			return 0, "", warns, ErrLastSeq
		}
		return res.Candidates[0].Manifest.Seq + 1, "", append(warns, res.Conflict), nil
	}
	if res.Latest == nil {
		return 1, "", warns, nil
	}
	if res.Latest.Manifest.Seq == math.MaxUint32 {
		return 0, "", warns, ErrLastSeq
	}
	return res.Latest.Manifest.Seq + 1, res.Latest.Manifest.BackupID, warns, nil
}

// StaleTombstone says why a tombstone written with key may retire nothing,
// or returns "". A tombstone ranks by (epoch, seq) like any backup, so one
// from an older epoch sits below every backup of a newer one, and it
// replaces the DID anchor that names them. Each signal here is readable
// without the newer key, so a writer-seed holder can forge it too: callers
// refuse with an override, never outright.
func StaleTombstone(res *discover.Result, key *crypto.KeyFile) string {
	if a := res.Anchor; a != nil && !res.AnchorOK {
		if a.Epoch > key.Epoch {
			return fmt.Sprintf("the DID anchor names epoch %d, newer than this key file (epoch %d). A tombstone from epoch %d ranks below every epoch %d backup, so it would retire none of them, and it would replace that anchor", a.Epoch, key.Epoch, key.Epoch, a.Epoch)
		}
		if a.Epoch == key.Epoch {
			return fmt.Sprintf("the DID anchor claims this key file's epoch (%d) but does not verify with it; someone holding the writer seed may have written it, and the tombstone would replace it", key.Epoch)
		}
	}
	if res.RejectedAfter > 0 {
		return fmt.Sprintf("%d manifest(s) landed after the newest backup this key file opens and do not open with it. One may be a backup from a newer epoch, which a tombstone from epoch %d would not retire", res.RejectedAfter, key.Epoch)
	}
	return ""
}
