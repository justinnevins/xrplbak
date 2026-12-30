package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justinnevins/xrplbak/internal/testsupport/fake"
	"github.com/justinnevins/xrplbak/internal/testsupport/posix"
	"github.com/justinnevins/xrplbak/internal/xrpl"
	"github.com/justinnevins/xrplbak/internal/xrpl/codec"
)

// flaky is a server in front of the fake ledger. Every server_info closes a
// ledger, as time does. The hooks change its answers.
type flaky struct {
	*fake.Ledger
	lookups  int
	tx       func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error)
	accounts int
	account  func(n int, a *xrpl.AccountState) *xrpl.AccountState
	submits  int
	submit   func(n int, code string) string
	lost     func(n int) error // the answer to submit n is lost
	history  func(txs []xrpl.TxRecord) []xrpl.TxRecord
	dids     int
	did      func(n int, data []byte, err error) ([]byte, error)
	still    bool // server_info shows no ledger closing
}

func (f *flaky) Tx(h string) (*xrpl.TxRecord, error) {
	f.lookups++
	rec, err := f.Ledger.Tx(h)
	if f.tx != nil {
		return f.tx(f.lookups, rec, err)
	}
	return rec, err
}

func (f *flaky) ServerInfo() (*xrpl.ServerState, error) {
	if !f.still {
		f.Seq++
	}
	st, err := f.Ledger.ServerInfo()
	if f.still && err == nil {
		st.ValidatedLedger = 1000
	}
	return st, err
}

func (f *flaky) AccountInfo(a string) (*xrpl.AccountState, error) {
	f.accounts++
	st, err := f.Ledger.AccountInfo(a)
	if err == nil && f.account != nil {
		return f.account(f.accounts, st), nil
	}
	return st, err
}

func (f *flaky) Submit(b []byte) (string, error) {
	f.submits++
	code, err := f.Ledger.Submit(b)
	if err == nil && f.submit != nil {
		code = f.submit(f.submits, code)
	}
	if err == nil && f.lost != nil {
		if e := f.lost(f.submits); e != nil {
			return "", e
		}
	}
	return code, err
}

func (f *flaky) AccountTx(a string) ([]xrpl.TxRecord, xrpl.Range, error) {
	txs, rng, err := f.Ledger.AccountTx(a)
	if err == nil && f.history != nil {
		txs = f.history(txs)
	}
	return txs, rng, err
}

func (f *flaky) LedgerEntryDID(a string) ([]byte, error) {
	f.dids++
	data, err := f.Ledger.LedgerEntryDID(a)
	if f.did != nil {
		return f.did(f.dids, data, err)
	}
	return data, err
}

// otherWriter lets another program use the account's next sequence.
func (f *flaky) otherWriter() {
	for addr, a := range f.Accounts {
		f.Seq++
		f.Txs = append(f.Txs, xrpl.TxRecord{Hash: strings.Repeat("0A", 32), LedgerIndex: f.Seq, Validated: true, Result: "tesSUCCESS", Account: addr, TxType: "Payment", Sequence: a.Sequence, Raw: []byte(`{"Fee":0,"other":1}`)})
		a.Sequence++
	}
}

var errDown = errors.New("answered HTTP 503")

// bothWays runs a one-transaction submit and a whole batched backup against
// the same faulty server.
func bothWays(t *testing.T, check func(t *testing.T, f *flaky, run func() error)) {
	t.Helper()
	posix.Need(t)
	t.Run("one transaction", func(t *testing.T) {
		e := newEnv(t)
		f := &flaky{Ledger: e.ledger}
		s := &Submitter{Client: f, Writer: e.writer, Key: e.key, Sleep: func(time.Duration) {}}
		check(t, f, func() error {
			hash, _, err := s.send(&codec.Tx{Type: codec.TxAccountSet, Memos: []codec.Memo{{Data: []byte("x")}}})
			if last := e.ledger.Txs; err == nil && (len(s.Dump.Txs) != 1 || s.Dump.Txs[0].Hash != hash || last[len(last)-1].Hash != hash) {
				t.Errorf("send returned %s, the dump holds %d entries, the ledger %s", hash, len(s.Dump.Txs), last[len(last)-1].Hash)
			}
			return err
		})
	})
	t.Run("batch", func(t *testing.T) {
		e := newEnv(t)
		e.ledger.Batch = true
		f := &flaky{Ledger: e.ledger}
		p, err := Build(e.opts(t, 1))
		if err != nil {
			t.Fatal(err)
		}
		s := &Submitter{Client: f, Writer: e.writer, Key: e.key, Batch: true, Sleep: func(time.Duration) {}}
		check(t, f, func() error { return s.Submit(p) })
	})
}

// paid is how many transactions took a fee.
func paid(f *flaky) int {
	n := 0
	for _, t := range f.Txs {
		if !strings.Contains(string(t.Raw), `"Fee":0,`) {
			n++
		}
	}
	return n
}

// F-129: when tx lookups fail, the passing of LastLedgerSequence does not
// prove that a transaction expired. It was sent again and paid again.
func TestF129FailedLookupsNeverSendTwice(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.tx = func(int, *xrpl.TxRecord, error) (*xrpl.TxRecord, error) { return nil, errDown }
		err := run()
		if f.submits != 1 || paid(f) != 1 {
			t.Errorf("sent %d times, paid %d times, want once", f.submits, paid(f))
		}
		if err == nil {
			t.Fatal("no error although nothing was confirmed")
		}
		for _, want := range []string{"outcome is unknown", "503", "may be on the ledger", "xrplbak verify", "anchor"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error does not say %q: %v", want, err)
			}
		}
		if strings.Contains(err.Error(), "did not validate") {
			t.Errorf("the error claims to know: %v", err)
		}
	})
}

// Neither lookups nor the account say anything new: one copy is enough.
func TestF129FailedLookupsAndALaggingAccount(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.tx = func(int, *xrpl.TxRecord, error) (*xrpl.TxRecord, error) { return nil, errDown }
		f.account = func(_ int, a *xrpl.AccountState) *xrpl.AccountState { a.Sequence = 1; return a }
		if err := run(); err == nil || !strings.Contains(err.Error(), "outcome is unknown") || f.submits != 1 {
			t.Errorf("err %v, sent %d", err, f.submits)
		}
	})
}

// Lookups that come back after the last ledger still find the transaction.
func TestF129LookupsThatRecover(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.tx = func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error) {
			if n <= 30 { // past LastLedgerSequence
				return nil, errDown
			}
			return rec, err
		}
		if err := run(); err != nil || f.submits != 1 || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// A public address can be several servers. One that lags says "not found"
// about a transaction another has validated. The account's sequence tells:
// it moved on, so the transaction, or another one, has used it.
func TestF129LaggingServerDoesNotCauseASecondPayment(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.tx = func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error) {
			if n <= 25 {
				return nil, xrpl.ErrNotFound
			}
			return rec, err
		}
		if err := run(); err != nil || f.submits != 1 || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// The account answer can lag too. The second copy then carries the same
// sequence, so the ledger takes only one of them, and the first is found.
func TestF129LaggingAccountToo(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.tx = func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error) {
			if n <= 25 {
				return nil, xrpl.ErrNotFound
			}
			return rec, err
		}
		f.account = func(n int, a *xrpl.AccountState) *xrpl.AccountState {
			if n <= 2 {
				a.Sequence = 1
			}
			return a
		}
		if err := run(); err != nil || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// The same, until all three attempts are used: the last look finds it.
func TestF129LaggingAccountToTheEnd(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.tx = func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error) {
			if n <= 25 {
				return nil, xrpl.ErrNotFound
			}
			return rec, err
		}
		f.account = func(n int, a *xrpl.AccountState) *xrpl.AccountState {
			if n <= 3 {
				a.Sequence = 1
			}
			return a
		}
		if err := run(); err != nil || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// An account answer older than the copy already sent is not used to sign.
func TestF129AccountAnswerFromThePast(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		for _, a := range f.Accounts {
			a.Sequence = 7
		}
		f.Expire = 1
		f.account = func(n int, a *xrpl.AccountState) *xrpl.AccountState {
			if n == 2 {
				a.Sequence = 6
			}
			return a
		}
		if err := run(); err != nil || f.submits != 2 || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// terPRE_SEQ: rippled may hold the transaction and apply it later.
func TestF129HeldTransactionLands(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.submit = func(n int, code string) string {
			if n == 1 {
				return "terPRE_SEQ"
			}
			return code
		}
		if err := run(); err != nil || f.submits != 1 || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// The sequence was used and the server shows nothing that used it: that is
// not a reason to send again.
func TestF129SequenceTakenAndNothingFound(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.tx = func(int, *xrpl.TxRecord, error) (*xrpl.TxRecord, error) { return nil, xrpl.ErrNotFound }
		f.history = func([]xrpl.TxRecord) []xrpl.TxRecord { return nil }
		err := run()
		if err == nil || !strings.Contains(err.Error(), "outcome is unknown") || f.submits != 1 || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// A transaction that really expired is still sent again, and three of them
// end the run with the old message.
func TestF129RealExpiryIsStillRetried(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.Expire = 3
		err := run()
		if err == nil || !strings.Contains(err.Error(), "did not validate after 3 attempts") || f.submits != 3 || paid(f) != 0 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// With no ledger closing, the second copy is the same transaction to the
// byte, and rippled answers tefALREADY. That is not a refusal.
func TestF129SameTransactionAgain(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.still = true
		f.tx = func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error) {
			if n <= 50 {
				return nil, xrpl.ErrNotFound
			}
			return rec, err
		}
		f.account = func(n int, a *xrpl.AccountState) *xrpl.AccountState {
			if n <= 2 {
				a.Sequence = 1
			}
			return a
		}
		f.submit = func(n int, code string) string {
			if n == 2 {
				return "tefALREADY"
			}
			return code
		}
		if err := run(); err != nil || f.submits != 2 || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// Found in review: with a real expiry, another program may use the sequence.
// The ledger shows whose transaction it was, so ours is sent again.
func TestF129AnotherWriterTookTheSequence(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.Expire = 1
		f.tx = func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error) {
			if n == 1 {
				f.otherWriter()
			}
			return rec, err
		}
		if err := run(); err != nil || f.submits != 2 || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// Found in review: a gateway that repeats a request makes the server answer
// tefPAST_SEQ or tefALREADY about a transaction that applied.
func TestF129AppliedButAnsweredAsARepeat(t *testing.T) {
	for _, code := range []string{"tefPAST_SEQ", "tefALREADY"} {
		bothWays(t, func(t *testing.T, f *flaky, run func() error) {
			f.submit = func(n int, c string) string {
				if n == 1 {
					return code
				}
				return c
			}
			if err := run(); err != nil || f.submits != 1 || paid(f) != 1 {
				t.Errorf("%s: err %v, sent %d, paid %d", code, err, f.submits, paid(f))
			}
		})
	}
}

// Found in a second review: the same, with account answers that lag through
// all three attempts. "Did not validate" was said about a copy that landed.
func TestF129RepeatAndLagToTheEnd(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.submit = func(int, string) string { return "tefPAST_SEQ" }
		f.account = func(n int, a *xrpl.AccountState) *xrpl.AccountState {
			if n <= 4 {
				a.Sequence = 1
			}
			return a
		}
		if err := run(); err != nil || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// Found in a second review: after a batch that landed, one old answer about
// the DID entry ended the run with "not the anchor this run sent".
func TestF129LaggingAnchorRead(t *testing.T) {
	for name, old := range map[string]func([]byte) ([]byte, error){
		"no entry yet":       func([]byte) ([]byte, error) { return nil, xrpl.ErrNotFound },
		"the entry before":   func([]byte) ([]byte, error) { return []byte("an older anchor"), nil },
		"the server is down": func([]byte) ([]byte, error) { return nil, errDown },
	} {
		_, err := batchWith(t, func(f *flaky) {
			f.did = func(n int, data []byte, err error) ([]byte, error) {
				if n <= 3 {
					return old(data)
				}
				return data, err
			}
		})
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// One that never shows this run's anchor still ends the run.
	f, err := batchWith(t, func(f *flaky) {
		f.did = func(int, []byte, error) ([]byte, error) { return []byte("another anchor"), nil }
	})
	if err == nil || !strings.Contains(err.Error(), "is not the anchor this run sent") || f.dids > 50 {
		t.Errorf("err %v after %d reads", err, f.dids)
	}
}

// Found in review: every way out with a copy on its way says so.
func TestF129EveryExitSaysUnknown(t *testing.T) {
	notFound := func(int, *xrpl.TxRecord, error) (*xrpl.TxRecord, error) { return nil, xrpl.ErrNotFound }
	for name, setup := range map[string]func(*flaky){
		"the answer to submit is lost": func(f *flaky) {
			f.lost = func(int) error { return errDown }
		},
		"the second submit is refused": func(f *flaky) {
			f.tx = notFound
			f.account = func(_ int, a *xrpl.AccountState) *xrpl.AccountState { a.Sequence = 1; return a }
			f.submit = func(n int, c string) string {
				if n == 2 {
					return "telCAN_NOT_QUEUE_FEE"
				}
				return c
			}
		},
		"held three times": func(f *flaky) {
			f.still, f.tx = true, notFound
			f.history = func([]xrpl.TxRecord) []xrpl.TxRecord { return nil }
			f.account = func(_ int, a *xrpl.AccountState) *xrpl.AccountState { a.Sequence = 1; return a }
			f.submit = func(int, string) string { return "terPRE_SEQ" }
		},
		"turned away, sequence used, no trace": func(f *flaky) {
			f.tx = notFound
			f.history = func([]xrpl.TxRecord) []xrpl.TxRecord { return nil }
			f.submit = func(int, string) string { return "tefPAST_SEQ" }
		},
		"no money for the second": func(f *flaky) {
			f.tx = notFound
			f.account = func(n int, a *xrpl.AccountState) *xrpl.AccountState {
				a.Sequence = 1
				if n > 1 {
					a.BalanceDrops = 5
				}
				return a
			}
		},
	} {
		bothWays(t, func(t *testing.T, f *flaky, run func() error) {
			setup(f)
			if err := run(); err == nil || !strings.Contains(err.Error(), "outcome is unknown") || paid(f) != 1 {
				t.Errorf("%s: err %v, sent %d, paid %d", name, err, f.submits, paid(f))
			}
		})
	}
}

// Found in review: tx and account_info both lag to the end, and the history
// of another server shows the transaction. It was called not validated.
func TestF129HistoryHasTheLastWord(t *testing.T) {
	bothWays(t, func(t *testing.T, f *flaky, run func() error) {
		f.account = func(n int, a *xrpl.AccountState) *xrpl.AccountState { a.Sequence = 1; return a }
		outer := ""
		f.tx = func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error) {
			if outer == "" && err == nil {
				outer = rec.Hash
			}
			if rec != nil && rec.Hash == outer {
				return nil, xrpl.ErrNotFound
			}
			return rec, err
		}
		if err := run(); err != nil || paid(f) != 1 {
			t.Errorf("err %v, sent %d, paid %d", err, f.submits, paid(f))
		}
	})
}

// Found in review: after the first transaction of a run, an account answer
// that still shows its sequence is old. It must not be signed with.
func TestF129LagBetweenTwoTransactions(t *testing.T) {
	posix.Need(t)
	for _, batch := range []bool{false, true} {
		e := newEnv(t)
		e.ledger.Batch = batch
		f := &flaky{Ledger: e.ledger}
		// Every new sequence is first answered with the one before it: in a
		// batched run that is the last inner transaction's.
		seen, stale := uint32(1), 0
		f.account = func(_ int, a *xrpl.AccountState) *xrpl.AccountState {
			if a.Sequence > seen && stale < 3 {
				stale++
				a.Sequence--
				return a
			}
			seen, stale = a.Sequence, 0
			return a
		}
		o := e.opts(t, 1)
		for i := 0; i < 30; i++ { // a manifest too large for one batch
			p := filepath.Join(e.dir, fmt.Sprintf("include-with-a-fairly-long-descriptive-name-%04d.conf", i))
			if err := os.WriteFile(p, []byte(fmt.Sprintf("v=%d\n", i)), 0o600); err != nil {
				t.Fatal(err)
			}
			o.Includes = append(o.Includes, p)
		}
		p, err := Build(o)
		if err != nil {
			t.Fatal(err)
		}
		s := &Submitter{Client: f, Writer: e.writer, Key: e.key, Batch: batch, Sleep: func(time.Duration) {}}
		err = s.Submit(p)
		if err != nil || f.submits != paid(f) || f.submits < 2 {
			t.Errorf("batch %v: err %v, sent %d, paid %d", batch, err, f.submits, paid(f))
		}
	}
}

// batchWith runs one batched backup against a server with this lookup.
func batchWith(t *testing.T, setup func(*flaky)) (*flaky, error) {
	t.Helper()
	posix.Need(t)
	e := newEnv(t)
	e.ledger.Batch = true
	p, err := Build(e.opts(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	f := &flaky{Ledger: e.ledger}
	setup(f)
	s := &Submitter{Client: f, Writer: e.writer, Key: e.key, Batch: true, Sleep: func(time.Duration) {}}
	return f, s.Submit(p)
}

// F-130: a failed lookup of an inner transaction was reported as "nothing
// from this batch is on the ledger", which was false.
func TestF130InnerLookupErrors(t *testing.T) {
	down := func(from, to int, with error) func(*flaky) {
		return func(f *flaky) {
			f.tx = func(n int, rec *xrpl.TxRecord, err error) (*xrpl.TxRecord, error) {
				if n >= from && n <= to {
					return nil, with
				}
				return rec, err
			}
		}
	}
	for name, setup := range map[string]func(*flaky){
		"one failure":           down(2, 2, errDown),
		"one server lags":       down(2, 4, xrpl.ErrNotFound),
		"failure in the middle": down(4, 9, errDown),
	} {
		if f, err := batchWith(t, setup); err != nil || f.submits != 1 {
			t.Errorf("%s: err %v, sent %d", name, err, f.submits)
		}
	}
	for name, with := range map[string]error{"server down": errDown, "never found, but applied": xrpl.ErrNotFound} {
		f, err := batchWith(t, down(2, 1<<30, with))
		if err == nil || !strings.Contains(err.Error(), "outcome is unknown") || strings.Contains(err.Error(), "nothing from this batch") || f.submits != 1 {
			t.Errorf("%s: err %v, sent %d", name, err, f.submits)
		}
	}
	// A batch whose inner transactions really did not apply still says so.
	f, err := batchWith(t, func(f *flaky) { f.FailInner = 1 })
	if err == nil || !strings.Contains(err.Error(), "nothing from this batch is on the ledger") || f.submits != 1 {
		t.Errorf("failed batch: err %v, sent %d", err, f.submits)
	}
}
