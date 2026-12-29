// Package xrpl defines the small client interface the rest of the tool
// talks to. Two implementations exist: rpc (network) and dump (offline).
// Tests use a fake. Nothing outside internal/xrpl/rpc opens a socket.
package xrpl

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/justinnevins/xrplbak/internal/xrpl/codec"
)

// ErrNotFound means the server does not have that transaction or entry.
var ErrNotFound = errors.New("not found")

// TxRecord is a validated transaction as the tool needs it.
type TxRecord struct {
	Hash        string
	LedgerIndex uint32
	Validated   bool
	Result      string // meta TransactionResult, e.g. tesSUCCESS
	Account     string
	TxType      string
	Sequence    uint32
	Memos       []codec.Memo
	// Raw is the transaction JSON as returned, kept for the dump file.
	Raw json.RawMessage
}

// SortOldestFirst puts account's records in the order the ledger applied
// them: by ledger, then by account sequence. A transaction sent with a
// ticket has Sequence 0 and says nothing about its place, so a ledger that
// holds one of this account keeps the order the records came in. Records of
// other accounts, which account_tx also returns, take no part in this.
func SortOldestFirst(txs []TxRecord, account string) {
	slices.SortStableFunc(txs, func(a, b TxRecord) int { return cmp.Compare(a.LedgerIndex, b.LedgerIndex) })
	for len(txs) > 0 {
		n := 1
		ticket := txs[0].Account == account && txs[0].Sequence == 0
		for n < len(txs) && txs[n].LedgerIndex == txs[0].LedgerIndex {
			ticket = ticket || txs[n].Account == account && txs[n].Sequence == 0
			n++
		}
		if !ticket {
			slices.SortStableFunc(txs[:n], func(a, b TxRecord) int { return cmp.Compare(a.Sequence, b.Sequence) })
		}
		txs = txs[n:]
	}
}

// Range is the ledger span a search actually covered.
type Range struct {
	Min int64
	Max int64
}

// AccountState is what the tool needs before signing.
type AccountState struct {
	Sequence     uint32
	BalanceDrops uint64
}

// ServerState is what the tool needs to pick LastLedgerSequence and fees.
type ServerState struct {
	ValidatedLedger uint32
	CompleteLedgers string
	BaseFeeDrops    uint64
	OpenLedgerFee   uint64
}

// Client is the whole surface xrplbak uses.
type Client interface {
	Submit(blob []byte) (engineResult string, err error)
	Tx(hash string) (*TxRecord, error)
	// AccountTx returns every validated transaction for the account, oldest
	// first, and the range the server actually searched.
	AccountTx(account string) ([]TxRecord, Range, error)
	LedgerEntryDID(account string) (data []byte, err error)
	AccountInfo(account string) (*AccountState, error)
	ServerInfo() (*ServerState, error)
	// AmendmentEnabled reports whether the server has the named amendment
	// enabled. An error means the answer is unknown; callers treat unknown
	// as not enabled.
	AmendmentEnabled(id string) (bool, error)
}

// AmendmentBatchV1_1 is the amendment id of Batch (XLS-56), from the
// feature RPC on mainnet, 2026-09-17.
const AmendmentBatchV1_1 = "9F287AED3CDB50A7BD1ACEC24296A30C9B5230CCD136219317AC790E3B884377"

// ParseTxJSON extracts the fields the tool needs from a transaction JSON
// object in either api_version 1 (fields at top level) or 2 (tx_json).
func ParseTxJSON(raw json.RawMessage, meta json.RawMessage) (*TxRecord, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, err
	}
	// body is its own map when the fields sit under tx_json: decoding
	// into top would let an inner key replace the outer one of that name.
	body := top
	if inner, ok := top["tx_json"]; ok {
		body = map[string]json.RawMessage{}
		if err := json.Unmarshal(inner, &body); err != nil {
			return nil, err
		}
	}
	r := &TxRecord{Raw: raw}
	str := func(m map[string]json.RawMessage, k string) string {
		var s string
		_ = json.Unmarshal(m[k], &s)
		return s
	}
	num := func(m map[string]json.RawMessage, k string) uint32 {
		var n uint32
		_ = json.Unmarshal(m[k], &n)
		return n
	}
	r.Hash = str(top, "hash")
	if r.Hash == "" {
		r.Hash = str(body, "hash")
	}
	r.LedgerIndex = num(top, "ledger_index")
	if r.LedgerIndex == 0 {
		r.LedgerIndex = num(body, "ledger_index")
	}
	var v bool
	_ = json.Unmarshal(top["validated"], &v)
	r.Validated = v
	r.Account = str(body, "Account")
	r.TxType = str(body, "TransactionType")
	r.Sequence = num(body, "Sequence")
	if meta == nil {
		meta = top["meta"]
	}
	if meta != nil {
		var m struct {
			TransactionResult string `json:"TransactionResult"`
		}
		_ = json.Unmarshal(meta, &m)
		r.Result = m.TransactionResult
	}
	if memos, ok := body["Memos"]; ok {
		var list []struct {
			Memo struct {
				MemoType   string `json:"MemoType"`
				MemoData   string `json:"MemoData"`
				MemoFormat string `json:"MemoFormat"`
			} `json:"Memo"`
		}
		// A memo field that is not hex is refused, not shortened to the
		// part that decodes: less data must never pass for all of it.
		if err := json.Unmarshal(memos, &list); err != nil {
			return nil, fmt.Errorf("transaction %s: Memos is not a list of memos", r.Hash)
		}
		for _, e := range list {
			var parts [3][]byte
			for i, s := range []string{e.Memo.MemoType, e.Memo.MemoData, e.Memo.MemoFormat} {
				b, err := hex.DecodeString(s)
				if err != nil {
					return nil, fmt.Errorf("transaction %s: a memo field is not hex", r.Hash)
				}
				parts[i] = b
			}
			r.Memos = append(r.Memos, codec.Memo{Type: parts[0], Data: parts[1], Format: parts[2]})
		}
	}
	return r, nil
}
