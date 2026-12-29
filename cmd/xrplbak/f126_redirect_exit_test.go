package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// F-126 from the command line: verify against a server that redirects
// exits 2 and names the status, and the other host receives nothing.
func TestF126VerifyAgainstARedirectingServer(t *testing.T) {
	w := newWorld(t, 126)
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(rw, `{"result":{"status":"success"}}`)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	r := w.run("", "verify", "--rpc", srv.URL, "--key", w.keyFile)
	if r.code != exitNetwork || !strings.Contains(r.out, "307") {
		t.Errorf("exit %d, want %d with the status 307 in the message", r.code, exitNetwork)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the other host received %d request(s)", n)
	}
}
