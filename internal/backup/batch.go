package backup

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/justinnevins/xrplbak/internal/anchor"
	"github.com/justinnevins/xrplbak/internal/discover"
	"github.com/justinnevins/xrplbak/internal/dump"
	"github.com/justinnevins/xrplbak/internal/manifest"
	"github.com/justinnevins/xrplbak/internal/xrpl"
	"github.com/justinnevins/xrplbak/internal/xrpl/codec"
)

// Batched submission (XLS-56, amendment BatchV1_1).
//
// The sequential path sends every chunk, every manifest part, and the
// anchor as its own transaction and waits for each. Between the last
// manifest part and the anchor there is a window in which the ledger holds
// a complete manifest and no anchor, and between two manifest parts a
// window in which it holds half a manifest. A crash or a dropped connection
// in either window leaves work for the resume logic.
//
// A Batch with tfAllOrNothing closes both windows: its inner transactions
// apply in one ledger or not at all. rippled allows 2 to 8 inner
// transactions (kMaxBatchTxCount), and the tool needs c + k + 1 of them: c
// chunks (at most chunk.MaxChunks, 8), k manifest parts, one anchor. When
// they fit, the whole backup is one transaction. When they do not, the
// chunks go first, then the manifest parts and the anchor, in batches cut
// so that the anchor always shares its batch with the last manifest part
// and no batch is ever a single transaction.
//
// An inner transaction has no signature of its own, so its hash is known
// before the batch is sent. The manifest can therefore name a chunk that
// lands in the same batch, and the anchor can name a manifest part that
// does. Ledger numbers are not known until validation, so a batched
// manifest records ledger 0 for a chunk in its own batch and a batched
// anchor records manifest ledger 0. Nothing reads those numbers except
// the operator's report.

// batchItem is one inner transaction the backup needs, in order.
type batchItem struct {
	kind  string // "chunk", "manifest", "anchor"
	index int    // chunk or part index
	tx    *codec.Tx
}

// submitBatched is Submit's batched path. recorded and reuse come from
// resumeState, so a resumed run does not resend what already landed.
func (s *Submitter) submitBatched(p *Plan, recorded map[string]dump.Tx, reuse *discover.Candidate) error {
	// Chunks already on the ledger keep their recorded hash and ledger.
	var pending []int
	for i := range p.ChunkMemos {
		if !s.reuseChunk(p, recorded, i) {
			pending = append(pending, i)
		}
	}

	// A complete manifest already on the ledger is reused as is; only the
	// anchor is left, and a batch cannot carry one transaction.
	if reuse != nil {
		s.Log("manifest already on ledger (tx %s)", reuse.TxHash)
		return s.sendAnchor(p, reuse.TxHash, reuse.Ledger)
	}

	k, err := s.draftParts(p, pending)
	if err != nil {
		return err
	}
	if len(pending)+k+1 <= codec.MaxBatchInner {
		return s.submitOneBatch(p, pending, k)
	}
	if err := s.sendPendingChunks(p, pending); err != nil {
		return err
	}
	return s.sendManifestAndAnchor(p)
}

// draftParts counts the manifest parts. Chunk hashes are fixed-length hex
// and a batched chunk records ledger 0, so a draft sealed with placeholder
// hashes has the real part count for the single-batch case.
func (s *Submitter) draftParts(p *Plan, pending []int) (int, error) {
	m := p.Manifest
	draft := *m
	draft.OnChain.Chunks = append([]manifest.Chunk(nil), m.OnChain.Chunks...)
	for _, i := range pending {
		draft.OnChain.Chunks[i].TxHash, draft.OnChain.Chunks[i].Ledger = strings.Repeat("0", 64), 0
	}
	draftMemos, _, err := ManifestMemos(s.Key.Key, p.BackupID, &draft)
	if err != nil {
		return 0, err
	}
	return len(draftMemos), nil
}

// chunkItems builds the inner transactions for the pending chunks.
func chunkItems(p *Plan, pending []int) []batchItem {
	var items []batchItem
	for _, i := range pending {
		items = append(items, batchItem{kind: "chunk", index: i, tx: &codec.Tx{Type: codec.TxAccountSet, Memos: []codec.Memo{p.ChunkMemos[i]}}})
	}
	return items
}

// submitOneBatch sends the pending chunks, every manifest part and the
// anchor as one transaction.
func (s *Submitter) submitOneBatch(p *Plan, pending []int, k int) error {
	m := p.Manifest
	s.Log("submitting %d chunk(s), %d manifest part(s) and the DID anchor as one batch", len(pending), k)
	recs, ledger, err := s.sendBatch(func(seq uint32) ([]batchItem, error) {
		items := chunkItems(p, pending)
		s.assignInner(items, seq)
		for _, it := range items {
			h, err := codec.InnerHash(it.tx)
			if err != nil {
				return nil, err
			}
			m.OnChain.Chunks[it.index].TxHash, m.OnChain.Chunks[it.index].Ledger = h, 0
		}
		tail, err := s.tailItems(p, m, seq+uint32(len(items)))
		if err != nil {
			return nil, err
		}
		return append(items, tail...), nil
	})
	if err != nil {
		return err
	}
	return s.finishBatched(p, recs, ledger)
}

// sendPendingChunks sends the pending chunks ahead of the manifest. c is at
// most 8, so they are one batch, or one plain transaction when a single
// chunk is left.
func (s *Submitter) sendPendingChunks(p *Plan, pending []int) error {
	switch {
	case len(pending) == 1:
		return s.sendChunk(p, pending[0])
	case len(pending) > 1:
		m := p.Manifest
		s.Log("submitting %d chunk(s) as one batch", len(pending))
		recs, ledger, err := s.sendBatch(func(seq uint32) ([]batchItem, error) {
			items := chunkItems(p, pending)
			s.assignInner(items, seq)
			return items, nil
		})
		if err != nil {
			return fmt.Errorf("chunks: %w", err)
		}
		for j, i := range pending {
			m.OnChain.Chunks[i].TxHash, m.OnChain.Chunks[i].Ledger = recs[j].Hash, ledger
		}
	}
	return nil
}

// sendManifestAndAnchor sends the manifest and the anchor. The anchor
// shares the last batch with the last manifest part(s); earlier parts go in
// earlier batches.
func (s *Submitter) sendManifestAndAnchor(p *Plan) error {
	m := p.Manifest
	memos, _, err := ManifestMemos(s.Key.Key, p.BackupID, m)
	if err != nil {
		return err
	}
	groups := splitBatches(len(memos) + 1)
	var manifestHash string
	var manifestLedger uint32
	next := 0
	for g, size := range groups {
		last := g == len(groups)-1
		first, count := next, size
		next += size
		var recs []xrpl.TxRecord
		var ledger uint32
		if count == 1 {
			// Only possible for a lone leading part; never the anchor.
			hash, lgr, err := s.sendManifestPart(memos, first)
			if err != nil {
				return err
			}
			recs, ledger = []xrpl.TxRecord{{Hash: hash, LedgerIndex: lgr}}, lgr
		} else {
			recs, ledger, err = s.sendManifestGroup(p, memos, first, count, last, manifestHash, manifestLedger)
			if err != nil {
				return fmt.Errorf("manifest: %w", err)
			}
		}
		if first == 0 {
			manifestHash, manifestLedger = recs[0].Hash, ledger
		}
		if last {
			return s.finishBatched(p, recs, ledger)
		}
	}
	return errors.New("batched submit ended without an anchor") // unreachable
}

// sendManifestGroup sends manifest parts first to first+count-1 as one
// batch, with the anchor when last is set. The anchor names manifest part
// 0: landed earlier at manifestHash, or in this very batch.
func (s *Submitter) sendManifestGroup(p *Plan, memos []codec.Memo, first, count int, last bool, manifestHash string, manifestLedger uint32) ([]xrpl.TxRecord, uint32, error) {
	m := p.Manifest
	if last {
		s.Log("submitting manifest part(s) %d to %d of %d and the DID anchor as one batch", first+1, len(memos), len(memos))
	} else {
		s.Log("submitting manifest part(s) %d to %d of %d as one batch", first+1, first+count, len(memos))
	}
	return s.sendBatch(func(seq uint32) ([]batchItem, error) {
		var items []batchItem
		for i := first; i < first+count && i < len(memos); i++ {
			items = append(items, batchItem{kind: "manifest", index: i, tx: &codec.Tx{Type: codec.TxAccountSet, Memos: []codec.Memo{memos[i]}}})
		}
		s.assignInner(items, seq)
		if !last {
			return items, nil
		}
		h, lgr := manifestHash, manifestLedger
		if first == 0 {
			var err error
			h, err = codec.InnerHash(items[0].tx)
			if err != nil {
				return nil, err
			}
			lgr = 0
		}
		a, err := s.anchorItem(p, m, h, lgr)
		if err != nil {
			return nil, err
		}
		a.tx.Sequence = seq + 1 + uint32(len(items))
		return append(items, a), nil
	})
}

// tailItems builds the manifest parts and the anchor for the single-batch
// case, with sequences starting at seq+1.
func (s *Submitter) tailItems(p *Plan, m *manifest.Manifest, seq uint32) ([]batchItem, error) {
	memos, _, err := ManifestMemos(s.Key.Key, p.BackupID, m)
	if err != nil {
		return nil, err
	}
	var items []batchItem
	for i, memo := range memos {
		items = append(items, batchItem{kind: "manifest", index: i, tx: &codec.Tx{Type: codec.TxAccountSet, Memos: []codec.Memo{memo}}})
	}
	s.assignInner(items, seq)
	h, err := codec.InnerHash(items[0].tx)
	if err != nil {
		return nil, err
	}
	a, err := s.anchorItem(p, m, h, 0)
	if err != nil {
		return nil, err
	}
	a.tx.Sequence = seq + 1 + uint32(len(items))
	return append(items, a), nil
}

// anchorData seals the anchor record that names the manifest: part 0 is
// transaction manifestHash, in ledger manifestLedger (0 when it rides in
// the same batch). Every anchor is built here, so none can name a hash
// that is not 32 bytes of hex.
func (s *Submitter) anchorData(p *Plan, m *manifest.Manifest, manifestHash string, manifestLedger uint32) ([]byte, error) {
	rec := &anchor.Record{ManifestLedger: manifestLedger, Epoch: m.Epoch, Seq: m.Seq}
	copy(rec.BackupID[:], p.BackupID)
	hb, err := hex.DecodeString(manifestHash)
	if err != nil || len(hb) != 32 {
		return nil, fmt.Errorf("manifest hash %q is not 32 bytes of hex", manifestHash)
	}
	copy(rec.ManifestTxHash[:], hb)
	return anchor.Encode(s.Key.Key, rec), nil
}

// anchorItem builds the DIDSet inner transaction naming the manifest.
func (s *Submitter) anchorItem(p *Plan, m *manifest.Manifest, manifestHash string, manifestLedger uint32) (batchItem, error) {
	data, err := s.anchorData(p, m, manifestHash, manifestLedger)
	if err != nil {
		return batchItem{}, err
	}
	s.anchorSent = data
	tx := &codec.Tx{Type: codec.TxDIDSet, Data: data, Flags: codec.FlagInnerBatchTxn, Account: s.Writer.AccountID(), Memos: s.anchorMemos()}
	return batchItem{kind: "anchor", tx: tx}, nil
}

// assignInner marks items as inner transactions with consecutive sequences
// after the outer one.
func (s *Submitter) assignInner(items []batchItem, outerSeq uint32) {
	for i, it := range items {
		it.tx.Flags |= codec.FlagInnerBatchTxn
		it.tx.Account = s.Writer.AccountID()
		it.tx.Sequence = outerSeq + 1 + uint32(i)
		it.tx.FeeDrops = 0
	}
}

// finishBatched records the anchor from the batch that carried it.
func (s *Submitter) finishBatched(p *Plan, recs []xrpl.TxRecord, ledger uint32) error {
	last := recs[len(recs)-1]
	if last.TxType != "DIDSet" && last.TxType != "" {
		return fmt.Errorf("last inner transaction of the tail batch is %s, not the anchor", last.TxType)
	}
	data, err := s.Client.LedgerEntryDID(s.Writer.Address())
	if err != nil {
		return fmt.Errorf("anchor batch validated but the DID entry cannot be read: %w", err)
	}
	// The dump is the offline restore source, so it takes only the anchor
	// this run sent. A different entry means another writer replaced it,
	// or the answer is wrong; either way the run must not report success.
	if s.anchorSent != nil && !bytes.Equal(data, s.anchorSent) {
		return errors.New("anchor batch validated but the DID entry on the ledger is not the anchor this run sent. Run \"xrplbak verify\" against a server you trust before you rely on this backup")
	}
	return s.recordAnchor(ledger, data)
}

// sendAnchor is the sequential anchor, used when a resumed run finds the
// manifest already complete on the ledger.
func (s *Submitter) sendAnchor(p *Plan, manifestHash string, manifestLedger uint32) error {
	data, err := s.anchorData(p, p.Manifest, manifestHash, manifestLedger)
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

// BaseFees counts the base fees a run with c chunks and k manifest parts
// pays. Sequential: one per transaction, the anchor included. Batched: the
// layout submitBatched uses, where rippled charges (inner + 2) base fees per
// Batch and a lone transaction goes plain. The plan report multiplies this
// by the base fee, so it has to agree with what Submit sends.
func BaseFees(c, k int, batch bool) int {
	if !batch {
		return c + k + 1
	}
	if c+k+1 <= codec.MaxBatchInner {
		return c + k + 3
	}
	fees := 0
	switch {
	case c == 1:
		fees = 1
	case c > 1:
		fees = c + 2
	}
	for _, g := range splitBatches(k + 1) {
		if g == 1 {
			fees++
		} else {
			fees += g + 2
		}
	}
	return fees
}

// splitBatches cuts n inner transactions into batch sizes of at most
// codec.MaxBatchInner, as even as possible, so that no batch after the
// first has a single transaction. n is at least 2 here (one part and the
// anchor). The last group is never smaller than the first.
func splitBatches(n int) []int {
	if n <= 1 {
		return []int{n}
	}
	groups := (n + codec.MaxBatchInner - 1) / codec.MaxBatchInner
	base, extra := n/groups, n%groups
	sizes := make([]int, groups)
	for i := range sizes {
		sizes[i] = base
		if i >= groups-extra {
			sizes[i]++
		}
	}
	return sizes
}

// sendBatch builds, signs, submits and validates one Batch. build is
// called with the outer sequence on every attempt, because an expired
// attempt gets fresh sequences and therefore fresh inner hashes. It
// returns one validated record per inner transaction, in order, and the
// ledger they share.
func (s *Submitter) sendBatch(build func(outerSeq uint32) ([]batchItem, error)) ([]xrpl.TxRecord, uint32, error) {
	s.defaults()
	out := &sent{what: "batch"}
	var items []batchItem
	var hashes []string // of the inner transactions
	for attempt := 0; attempt < 3; attempt++ {
		st, rate, err := s.feeRate()
		if err != nil {
			return nil, 0, err
		}
		acct, err := s.Client.AccountInfo(s.Writer.Address())
		if errors.Is(err, xrpl.ErrNotFound) {
			return nil, 0, fmt.Errorf("account %s does not exist on this network yet. Fund it with at least 1.5 XRP and retry", s.Writer.Address())
		} else if err != nil {
			return nil, 0, err
		}
		if rec, err := s.before(out, acct.Sequence); rec != nil || err != nil {
			return s.landedBatch(out, rec, hashes, err)
		}
		// A copy that was sent may still land, so the next one carries the
		// same inner transactions. They hold no expiry of their own.
		if len(out.hashes) == 0 {
			if items, err = build(acct.Sequence); err != nil {
				return nil, 0, err
			}
		} else if acct.Sequence < out.seq {
			s.Sleep(4 * time.Second) // this server lags
			continue
		}
		if len(items) < 2 || len(items) > codec.MaxBatchInner {
			return nil, 0, fmt.Errorf("a batch carries 2 to %d transactions, not %d", codec.MaxBatchInner, len(items))
		}
		// rippled charges the outer base fee, one more base fee for the
		// batch itself, and each inner transaction's base fee: (n+2) times
		// the rate. --max-fee caps the rate, as it does for a single
		// transaction.
		fee := rate * uint64(len(items)+2)
		if acct.BalanceDrops < 1_200_000+fee {
			return nil, 0, fmt.Errorf("account %s holds %d drops; it needs the 1.2 XRP reserve plus fees", s.Writer.Address(), acct.BalanceDrops)
		}
		outer := &codec.Tx{Type: codec.TxBatch, Flags: codec.FlagAllOrNothing, Sequence: acct.Sequence, LastLedgerSequence: st.ValidatedLedger + 20, FeeDrops: fee, SigningPubKey: s.Writer.PublicKey(), Account: s.Writer.AccountID()}
		hashes = nil
		for _, it := range items {
			if it.tx.Sequence != acct.Sequence+1+uint32(len(hashes)) {
				return nil, 0, fmt.Errorf("inner transaction %d has sequence %d, want %d", len(hashes), it.tx.Sequence, acct.Sequence+1+uint32(len(hashes)))
			}
			h, err := codec.InnerHash(it.tx)
			if err != nil {
				return nil, 0, err
			}
			hashes = append(hashes, h)
			outer.Inner = append(outer.Inner, it.tx)
		}
		payload, err := codec.SigningPayload(outer)
		if err != nil {
			return nil, 0, err
		}
		outer.TxnSignature = s.Writer.Sign(payload)
		blob, err := codec.Serialize(outer, true)
		if err != nil {
			return nil, 0, err
		}
		hash := codec.Hash(blob)
		code, err := s.Client.Submit(blob)
		if err != nil {
			return nil, 0, err
		}
		switch {
		case code == "tesSUCCESS" || code == "terQUEUED":
		case code == "tefALREADY" && slices.Contains(out.hashes, hash): // the same copy again
		case code == "tefPAST_SEQ" || code == "terPRE_SEQ":
			if code == "terPRE_SEQ" { // the server may hold it and apply it later
				out.add(hash, outer.Sequence, outer.LastLedgerSequence)
			}
			s.Sleep(4 * time.Second)
			continue
		default:
			return nil, 0, fmt.Errorf("submit returned %s for batch %s", code, hash)
		}
		out.add(hash, outer.Sequence, outer.LastLedgerSequence)
		if rec, err := s.await(out, false); rec != nil || err != nil {
			return s.landedBatch(out, rec, hashes, err)
		}
		// Not on the ledger: try again with a fresh LastLedgerSequence.
	}
	if rec, err := s.lastLook(out); rec != nil || err != nil {
		return s.landedBatch(out, rec, hashes, err)
	}
	return nil, 0, errors.New("batch did not validate after 3 attempts")
}

// landedBatch checks and records the inner transactions of a validated
// batch, or passes err on.
func (s *Submitter) landedBatch(out *sent, rec *xrpl.TxRecord, hashes []string, err error) ([]xrpl.TxRecord, uint32, error) {
	if err != nil {
		return nil, 0, err
	}
	if rec.Result != "tesSUCCESS" {
		return nil, 0, fmt.Errorf("batch %s validated with result %s", rec.Hash, rec.Result)
	}
	recs, err := s.innerRecords(out, rec.Hash, hashes)
	if err != nil {
		return nil, 0, err
	}
	for _, in := range recs {
		s.Dump.Txs = append(s.Dump.Txs, dump.Tx{Hash: in.Hash, LedgerIndex: in.LedgerIndex, Result: in.Result, TxJSON: in.Raw})
	}
	if err := s.saveDump(); err != nil {
		return nil, 0, err
	}
	return recs, rec.LedgerIndex, nil
}
