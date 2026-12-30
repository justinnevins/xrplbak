package rpc

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Found in review of F-129: the pages of one account_tx reading can come
// from several servers behind one name. The history is searched only as far
// as the page that reaches least, and a missing transaction is judged by
// that range.
func TestF129RangeIsWhatEveryPageCovers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Params []map[string]any }
		json.NewDecoder(r.Body).Decode(&req)
		if req.Params[0]["marker"] == nil {
			io.WriteString(w, `{"result":{"status":"success","ledger_index_min":10,"ledger_index_max":50,"transactions":[],"marker":"next"}}`)
			return
		}
		io.WriteString(w, `{"result":{"status":"success","ledger_index_min":20,"ledger_index_max":40,"transactions":[]}}`)
	}))
	defer srv.Close()
	_, rng, err := New(srv.URL).AccountTx("rA")
	if err != nil || rng.Min != 20 || rng.Max != 40 {
		t.Errorf("range %+v, err %v; want 20 to 40", rng, err)
	}
}
