package rpc

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// F-126: Go's HTTP client follows redirects, and on a 307 or 308 it sends
// the request body again. The operator named one server, so a redirect is an
// error that names that server and the status, and the other host receives
// nothing: no account name, no signed transaction.
func TestF126RedirectIsAnErrorAndSendsNothing(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// An answer every call below would accept in some part.
		io.WriteString(w, `{"result":{"status":"success","ledger_index_min":1,"ledger_index_max":2,"transactions":[],"engine_result":"tesSUCCESS"}}`)
	}))
	defer other.Close()

	calls := []struct {
		name string
		run  func(c *Client) error
	}{
		{"account_tx", func(c *Client) error { _, _, err := c.AccountTx("rVictim"); return err }},
		{"submit", func(c *Client) error { _, err := c.Submit([]byte{1, 2, 3}); return err }},
		{"tx", func(c *Client) error { _, err := c.Tx(strings.Repeat("AB", 32)); return err }},
	}
	for _, code := range []int{301, 302, 303, 307, 308} {
		for _, call := range calls {
			t.Run(fmt.Sprintf("%d %s", code, call.name), func(t *testing.T) {
				hits.Store(0)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					http.Redirect(w, r, other.URL+"/secret-path", code)
				}))
				defer srv.Close()
				err := call.run(New(srv.URL))
				if n := hits.Load(); n != 0 {
					t.Errorf("the host named only in the redirect received %d request(s)", n)
				}
				if err == nil {
					t.Fatal("a redirect was accepted as an answer")
				}
				u, _ := url.Parse(srv.URL)
				for _, want := range []string{call.name, fmt.Sprint(code), u.Host, "redirect"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error does not say %q: %v", want, err)
					}
				}
			})
		}
	}
}

// A redirect back to the same server is refused too: the rule is one URL,
// not one host.
func TestF126SameHostRedirect(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusPermanentRedirect)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if _, _, err := New(srv.URL).AccountTx("rVictim"); err == nil || !strings.Contains(err.Error(), "308") {
		t.Errorf("err = %v, want one that names status 308", err)
	}
	if hits.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

// An --rpc URL can carry a password or an API key in its path. The error
// names the server and leaves those out, and nothing in a hostile Location
// header reaches the terminal raw.
func TestF126ErrorKeepsSecretsAndControlBytesOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example\u202etxt/\u009b31m?key=LOCKEY")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, _, err := New("http://user:PASSWORD@" + u.Host + "/v1/APIKEY").AccountTx("rVictim")
	if err == nil {
		t.Fatal("a redirect was accepted as an answer")
	}
	if !strings.Contains(err.Error(), u.Host) {
		t.Errorf("error does not name the server %s: %v", u.Host, err)
	}
	for _, bad := range []string{"PASSWORD", "APIKEY", "LOCKEY", "\u202e", "\u009b"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("error carries %q: %q", bad, err)
		}
	}
}

// Any other bad status names the server too.
func TestF126StatusErrorNamesTheServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, _, err := New(srv.URL).AccountTx("rVictim")
	if err == nil || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), u.Host) {
		t.Errorf("err = %v, want the status 503 and the server %s", err, u.Host)
	}
}

// rawServer answers every request with the given bytes, for answers that
// net/http/httptest would not send.
func rawServer(t *testing.T, answer string, hold bool) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
					return
				}
				io.WriteString(c, answer)
				if hold {
					<-stop
				}
			}()
		}
	}()
	return l.Addr().String()
}

// Found in review: Go reads the Location header before it asks whether to
// follow it, and quotes a malformed one, and the whole --rpc URL, in its
// own error. The body was also read before the status, so a cut-off or
// endless one hid the redirect. Each of these is still the one clear error.
func TestF126MalformedRedirects(t *testing.T) {
	const long = 1 << 20
	for _, c := range []struct {
		name, head, body string
		hold             bool
		want             string
	}{
		{"bad escape", "Location: https://e.example/%zz?key=LOCKEY\r\nContent-Length: 0\r\n", "", false, "redirect"},
		{"bad port", "Location: https://u:LOCKEY@evil.example:bad/\r\nContent-Length: 0\r\n", "", false, "redirect"},
		{"cut-off body", "Location: https://evil.example/\r\nContent-Length: 100\r\n", "short", false, "evil.example"},
		{"endless body", "Location: https://evil.example/\r\nContent-Length: 100\r\n", "", true, "evil.example"},
		{"huge host", "Location: https://" + strings.Repeat("h", long/2) + "/\r\nContent-Length: 0\r\n", "", false, "redirect"},
		{"no host", "Location: mailto:x\r\nContent-Length: 0\r\n", "", false, "redirect"},
	} {
		t.Run(c.name, func(t *testing.T) {
			addr := rawServer(t, "HTTP/1.1 307 Temporary Redirect\r\n"+c.head+"\r\n"+c.body, c.hold)
			start := time.Now()
			_, _, err := New("http://user:PASSWORD@" + addr + "/v1/APIKEY").AccountTx("rVictim")
			if err == nil {
				t.Fatal("a redirect was accepted as an answer")
			}
			msg := err.Error()
			for _, want := range []string{"307", addr, c.want} {
				if !strings.Contains(msg, want) {
					t.Errorf("error does not say %q: %.300s", want, msg)
				}
			}
			for _, bad := range []string{"PASSWORD", "APIKEY", "LOCKEY", `"mailto://"`} {
				if strings.Contains(msg, bad) {
					t.Errorf("error carries %q: %.300s", bad, msg)
				}
			}
			if len(msg) > 1000 {
				t.Errorf("the server's answer makes a %d byte error", len(msg))
			}
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("took %v: it waited for a body it does not need", d)
			}
		})
	}
}

// A server that does not answer is named by host, without the rest of the
// --rpc URL.
func TestF126TransportErrorKeepsTheURLOut(t *testing.T) {
	addr := rawServer(t, "not http\r\n\r\n", false)
	_, _, err := New("http://user:PASSWORD@" + addr + "/v1/APIKEY").AccountTx("rVictim")
	if err == nil || !strings.Contains(err.Error(), addr) || strings.Contains(err.Error(), "APIKEY") || strings.Contains(err.Error(), "PASSWORD") {
		t.Errorf("err = %v, want one that names only the server %s", err, addr)
	}
}

// The error says where the redirect points, so an operator whose server
// moved to https can name it. A redirect to the same server says so.
func TestF126ErrorNamesTheTarget(t *testing.T) {
	addr := rawServer(t, "HTTP/1.1 308 Permanent Redirect\r\nLocation: https://moved.example:51234/x\r\nContent-Length: 0\r\n\r\n", false)
	if _, _, err := New("http://" + addr).AccountTx("rVictim"); err == nil || !strings.Contains(err.Error(), `"https://moved.example:51234"`) {
		t.Errorf("err = %v, want the target host", err)
	}
	addr = rawServer(t, "HTTP/1.1 308 Permanent Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n", false)
	if _, _, err := New("http://" + addr).AccountTx("rVictim"); err == nil || !strings.Contains(err.Error(), "another address on the same server") {
		t.Errorf("err = %v, want it to say the target is the same server", err)
	}
}
