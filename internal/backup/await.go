package backup

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/justinnevins/xrplbak/internal/xrpl"
)

// polls is how often one attempt asks about a transaction, every pollEvery.
// innerMisses is how many "not found" answers in a row it takes before an
// inner transaction of a validated batch counts as missing: a public
// address can be several servers, and one of them may lag.
const (
	polls       = 45
	pollEvery   = 2 * time.Second
	innerMisses = 5
)

// sent is what one send has handed to the server so far. Every copy carries
// the same account sequence, so the ledger can take only one of them: that,
// and not any answer about expiry, is what keeps a retry from paying twice
// (F-129).
type sent struct {
	what   string // "tx" or "batch", for messages
	hashes []string
	seq    uint32
	last   uint32 // the newest copy's LastLedgerSequence
}

func (t *sent) add(hash string, seq, last uint32) {
	if !slices.Contains(t.hashes, hash) {
		t.hashes = append(t.hashes, hash)
	}
	t.seq, t.last = seq, last
}

// unknown is the error for a transaction that may or may not have landed.
func (t *sent) unknown(why string) error {
	return fmt.Errorf("%s %s was sent, but its outcome is unknown: %s. It may be on the ledger. When the server answers again, run \"xrplbak verify\": if it shows this backup, nothing is left to do. If not, run the same command again", t.what, t.hashes[len(t.hashes)-1], why)
}

// before decides whether an attempt may send, given the account's sequence.
// When an earlier copy was sent and the sequence moved past it, that copy or
// somebody else's transaction used it. Then nothing more is sent: the
// earlier copy is found, and returned, or its outcome is unknown.
func (s *Submitter) before(t *sent, seq uint32) (*xrpl.TxRecord, error) {
	if len(t.hashes) == 0 || seq <= t.seq {
		return nil, nil
	}
	rec, err := s.await(t, true)
	if rec == nil && err == nil {
		err = t.unknown("the account's sequence moved past it, but the server does not find it")
	}
	return rec, err
}

// lastLook runs after the last attempt. An attempt that was turned away with
// tefPAST_SEQ may have met an earlier copy that landed after all.
func (s *Submitter) lastLook(t *sent) (*xrpl.TxRecord, error) {
	if len(t.hashes) == 0 {
		return nil, nil
	}
	acct, err := s.Client.AccountInfo(s.Writer.Address())
	if err != nil {
		return nil, t.unknown(err.Error())
	}
	return s.before(t, acct.Sequence)
}

// await polls until a sent copy validates. It returns nil and no error when
// the server says that none is on the ledger, after the last ledger that
// could hold one or after the last poll. A lookup that fails says nothing:
// when the last one failed, the outcome is unknown, and that is an error.
// With landed set, the account's sequence says that a copy landed, so "not
// found" past the last ledger means a server that lags, and it polls on.
func (s *Submitter) await(t *sent, landed bool) (*xrpl.TxRecord, error) {
	var err error
	for i := 0; i < polls; i++ {
		s.Sleep(pollEvery)
		var rec *xrpl.TxRecord
		if rec, err = s.lookUp(t); rec != nil {
			return rec, nil
		}
		cur, infoErr := s.Client.ServerInfo()
		if !landed && err == nil && infoErr == nil && cur.ValidatedLedger > t.last {
			return nil, nil
		}
	}
	if err != nil {
		return nil, t.unknown(err.Error())
	}
	return nil, nil
}

// lookUp asks once about every copy and returns the validated one. An error
// means that no copy was found and at least one answer is missing.
func (s *Submitter) lookUp(t *sent) (*xrpl.TxRecord, error) {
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
func (s *Submitter) innerRecords(t *sent, outer string, hashes []string) ([]xrpl.TxRecord, error) {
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
