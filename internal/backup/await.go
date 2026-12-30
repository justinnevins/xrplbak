package backup

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/justinnevins/xrplbak/internal/xrpl"
	"github.com/justinnevins/xrplbak/internal/xrpl/codec"
)

const (
	// attempts is how many copies of one transaction are signed at most.
	attempts = 3
	// polls is how often one wait asks, every pollEvery.
	polls     = 45
	pollEvery = 2 * time.Second
	// historyEvery is how many polls pass between two readings of the
	// account's history, which is a larger answer than one transaction.
	historyEvery = 5
	// innerMisses is how many "not found" answers in a row it takes before
	// an inner transaction of a validated batch may count as missing: a
	// public address can be several servers, and one of them may lag.
	innerMisses = 5
	// anchorReads is how often the DID entry is read again after the batch
	// that set it.
	anchorReads = 15
	// signLedgers is how many ledgers a signed copy stays valid.
	signLedgers = 20
)

// delivery takes one transaction, or one batch, to the ledger once.
//
// The account's sequence is what keeps a retry from paying twice (F-129):
// every copy carries the same one, so the ledger can take only one of them.
// A new sequence is used only after the ledger showed that another
// transaction used the old one. No other answer proves that a copy is dead:
// a lookup can fail, and a server can lag behind the one that took the copy.
type delivery struct {
	what string // "transaction" or "batch", for messages
	tx   string // "tx" or "batch", for messages
	// build prepares the content for an account sequence and returns how
	// many times the fee rate it pays. It is not called again while a copy
	// may still land.
	build func(seq uint32) (rates uint64, err error)
	// sign returns the signed copy.
	sign func(seq, last uint32, fee uint64) ([]byte, error)

	hashes []string // every copy handed to the server
	seq    uint32   // the sequence they carry
	last   uint32   // the newest copy's LastLedgerSequence
	taken  bool     // the server took a copy, or may be holding one
}

// unknown is the error for a copy that may or may not have landed.
func (t *delivery) unknown(why any) error {
	return fmt.Errorf("%s %s was sent, but its outcome is unknown: %v. It may be on the ledger. When the server answers again, run \"xrplbak verify\". If it shows this backup and its anchor, nothing is left to do. If not, run the same command again", t.tx, t.hashes[len(t.hashes)-1], why)
}

// stop ends the run with err: as it is when nothing was sent, as an unknown
// outcome when a copy is on its way.
func (t *delivery) stop(err error) error {
	if len(t.hashes) == 0 {
		return err
	}
	return t.unknown(err)
}

// deliver signs, submits and waits until a copy validates. It returns that
// copy's record, whatever its result.
func (s *Submitter) deliver(t *delivery) (*xrpl.TxRecord, error) {
	s.defaults()
	var rates uint64
	for attempt := 0; attempt < attempts; attempt++ {
		st, rate, err := s.feeRate()
		if err != nil {
			return nil, t.stop(err)
		}
		acct, err := s.account(max(s.nextSeq, t.seq))
		if err != nil {
			return nil, t.stop(err)
		}
		if len(t.hashes) > 0 && acct.Sequence > t.seq {
			if rec, err := s.settle(t, true); rec != nil || err != nil {
				return rec, err
			}
			t.hashes, t.last, t.taken = nil, 0, false // another program used the sequence
		}
		if len(t.hashes) == 0 {
			t.seq = acct.Sequence
			if rates, err = t.build(t.seq); err != nil {
				return nil, err
			}
		}
		fee := rate * rates
		if acct.BalanceDrops < 1_200_000+fee {
			return nil, t.stop(fmt.Errorf("account %s holds %d drops; it needs the 1.2 XRP reserve plus fees", s.Writer.Address(), acct.BalanceDrops))
		}
		last := st.ValidatedLedger + signLedgers
		blob, err := t.sign(t.seq, last, fee)
		if err != nil {
			return nil, t.stop(err)
		}
		hash, first := codec.Hash(blob), len(t.hashes) == 0
		if !slices.Contains(t.hashes, hash) {
			t.hashes = append(t.hashes, hash)
		}
		t.last = max(t.last, last)
		code, err := s.Client.Submit(blob)
		if err != nil {
			return nil, t.unknown(err)
		}
		switch code {
		case "tesSUCCESS", "terQUEUED", "tefALREADY": // the last: the server has this very copy
			t.taken = true
		case "terPRE_SEQ": // the server may hold it and apply it later
			t.taken = true
			s.Sleep(4 * time.Second)
			continue
		case "tefPAST_SEQ": // used, by another program or by a copy that a gateway repeated
			s.Sleep(4 * time.Second)
			continue
		default:
			err := fmt.Errorf("submit returned %s for %s %s", code, t.tx, hash)
			if first {
				return nil, err
			}
			return nil, t.unknown(err)
		}
		if rec, err := s.await(t); rec != nil || err != nil {
			return rec, err
		}
	}
	return s.lastLook(t)
}

// account reads the writer account. An answer below floor, a sequence this
// run has already used or signed with, comes from a server that lags, and
// is asked for again.
func (s *Submitter) account(floor uint32) (*xrpl.AccountState, error) {
	for i := 0; ; i++ {
		acct, err := s.Client.AccountInfo(s.Writer.Address())
		if errors.Is(err, xrpl.ErrNotFound) {
			return nil, fmt.Errorf("account %s does not exist on this network yet. Fund it with at least 1.5 XRP and retry", s.Writer.Address())
		} else if err != nil {
			return nil, err
		}
		if acct.Sequence >= floor {
			return acct, nil
		}
		if i == polls {
			return nil, fmt.Errorf("the server lags: it shows account sequence %d, and this run is at %d", acct.Sequence, floor)
		}
		s.Sleep(pollEvery)
	}
}

// await polls until a copy validates. It returns nil and no error when the
// server does not find one after the last ledger that could hold it, or
// after the last poll. That is enough to send another copy, not to say that
// none landed. When the last lookup failed, the outcome is unknown.
func (s *Submitter) await(t *delivery) (*xrpl.TxRecord, error) {
	var err error
	for i := 0; i < polls; i++ {
		s.Sleep(pollEvery)
		var rec *xrpl.TxRecord
		if rec, err = s.lookUp(t); rec != nil {
			return rec, nil
		}
		cur, infoErr := s.Client.ServerInfo()
		if err == nil && infoErr == nil && cur.ValidatedLedger > t.last {
			return nil, nil
		}
	}
	if err != nil {
		return nil, t.unknown(err)
	}
	return nil, nil
}

// lastLook decides what to say after the last attempt.
func (s *Submitter) lastLook(t *delivery) (*xrpl.TxRecord, error) {
	acct, err := s.account(t.seq)
	if err != nil {
		return nil, t.unknown(err)
	}
	if rec, err := s.settle(t, acct.Sequence > t.seq); rec != nil || err != nil {
		return rec, err
	}
	return nil, fmt.Errorf("%s did not validate after %d attempts", t.what, attempts)
}

// settle finds out from the ledger what became of the copies. It returns
// the one that validated, or nil and no error when none can any more: the
// account's history shows another transaction with their sequence, or shows
// none and reaches past their last ledger. used says that the account's
// sequence has moved past theirs; then a history without a transaction for
// it is not the whole history. Copies that were all turned away, with no
// trace of them in the last history read, count as gone even when no ledger
// closes. Anything else is an unknown outcome.
func (s *Submitter) settle(t *delivery, used bool) (*xrpl.TxRecord, error) {
	why := errors.New("the server does not show which transaction used the account's sequence")
	if !used {
		why = errors.New("it may still validate")
	}
	read := false // the last history was read
	for i := 0; i < polls; i++ {
		s.Sleep(pollEvery)
		rec, err := s.lookUp(t)
		if rec != nil {
			return rec, nil
		}
		if err != nil {
			why = err
		}
		if i%historyEvery != 0 {
			continue
		}
		txs, rng, err := s.Client.AccountTx(s.Writer.Address())
		if read = err == nil; !read {
			why = err
			continue
		}
		for _, tx := range txs {
			if tx.Account != s.Writer.Address() || tx.Sequence != t.seq {
				continue
			}
			if h := t.copyOf(tx.Hash); h != "" {
				tx.Hash = h
				return &tx, nil
			}
			return nil, nil
		}
		if !used && rng.Max > int64(t.last) {
			return nil, nil
		}
	}
	if !used && !t.taken && read {
		return nil, nil
	}
	return nil, t.unknown(why)
}

// copyOf returns the copy with this hash, or "".
func (t *delivery) copyOf(hash string) string {
	for _, h := range t.hashes {
		if strings.EqualFold(h, hash) {
			return h
		}
	}
	return ""
}

// lookUp asks once about every copy and returns the validated one. An error
// means that no copy was found and at least one answer is missing.
func (s *Submitter) lookUp(t *delivery) (*xrpl.TxRecord, error) {
	var missing error
	for _, h := range t.hashes {
		rec, err := s.Client.Tx(h)
		switch {
		case err == nil && rec.Validated:
			r := *rec
			r.Hash = h
			return &r, nil
		case err != nil && !errors.Is(err, xrpl.ErrNotFound):
			missing = err
		}
	}
	return nil, missing
}

// innerRecords returns the inner transactions of a batch whose outer
// transaction validated with success. That does not mean the inner ones
// applied. Under tfAllOrNothing they all did or none did, and the ledger is
// the only witness: a failed lookup is not an answer (F-130).
func (s *Submitter) innerRecords(t *delivery, outer string, hashes []string) ([]xrpl.TxRecord, error) {
	var recs []xrpl.TxRecord
	for j, h := range hashes {
		notApplied := fmt.Errorf("batch %s validated but inner transaction %d of %d (%s) did not apply; under all-or-nothing nothing from this batch is on the ledger. Retry the backup", outer, j+1, len(hashes), h)
		misses := 0
		var why error
		for i := 0; ; i++ {
			if i == polls {
				return nil, t.unknown(fmt.Sprintf("it validated, but the server does not answer about inner transaction %d of %d (%v)", j+1, len(hashes), why))
			}
			if i > 0 {
				s.Sleep(pollEvery)
			}
			rec, err := s.Client.Tx(h)
			if err == nil && rec.Validated {
				if rec.Result != "tesSUCCESS" {
					return nil, notApplied
				}
				recs = append(recs, *rec)
				break
			}
			if err != nil && !errors.Is(err, xrpl.ErrNotFound) {
				why, misses = err, 0
				continue
			}
			why = errors.New("not found")
			if misses++; misses < innerMisses {
				continue
			}
			// An inner transaction that applied used a sequence of its own.
			acct, err := s.Client.AccountInfo(s.Writer.Address())
			switch {
			case err != nil:
				why, misses = err, 0
			case acct.Sequence == t.seq+1:
				return nil, notApplied
			default: // it applied, or this server lags: ask on
				misses = 0
			}
		}
	}
	return recs, nil
}
