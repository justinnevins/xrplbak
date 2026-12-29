package dump

import (
	"encoding/json"
	"fmt"
	"testing"
)

// F-123: the xrpl.Client contract is "oldest first", but a dump gave its
// entries in file order. Within one ledger, one account's transactions
// apply in sequence order.
func TestF123AccountTxIsOldestFirst(t *testing.T) {
	const acct = "rA"
	d := &Dump{V: Version, Account: acct}
	for _, e := range []struct{ ledger, seq uint32 }{{30, 9}, {10, 2}, {20, 5}, {20, 4}, {10, 1}, {20, 6}} {
		raw, _ := json.Marshal(map[string]any{"Account": acct, "TransactionType": "AccountSet", "Sequence": e.seq})
		d.Txs = append(d.Txs, Tx{Hash: fmt.Sprintf("%064d", e.seq), LedgerIndex: e.ledger, Result: "tesSUCCESS", TxJSON: raw})
	}
	first := d.Txs[0].Hash
	txs, rng, err := (&Client{D: d}).AccountTx(acct)
	if err != nil {
		t.Fatal(err)
	}
	var got []uint32
	for _, tx := range txs {
		got = append(got, tx.Sequence)
	}
	if want := "[1 2 4 5 6 9]"; fmt.Sprint(got) != want {
		t.Errorf("sequences in order %v, want %s", got, want)
	}
	if rng.Min != 10 || rng.Max != 30 {
		t.Errorf("range %+v, want 10 to 30", rng)
	}
	if d.Txs[0].Hash != first {
		t.Error("reading the dump reordered its entries")
	}
}
