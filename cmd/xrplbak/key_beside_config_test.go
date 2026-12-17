package main

// UX cold reads on v1.1.11: verify and restore never looked for the key file
// beside the config, though the README says the key file is found there. An
// operator with the key in /etc/xrpld was asked for the 24 recovery words on
// the live host. And a dry run that took its server from xrplbak.settings
// ended by asking for --rpc <mainnet|URL> again.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain empties the usual config places. verify and restore read a key
// file beside an auto-detected config, and a test run on a real validator
// must never open that host's key.
func TestMain(m *testing.M) {
	configCandidates = nil
	os.Exit(m.Run())
}

// autoConfig makes path the config the tool finds on its own, and moves the
// test to an empty working directory.
func autoConfig(t *testing.T, path string) {
	t.Helper()
	old := configCandidates
	configCandidates = []string{path}
	t.Cleanup(func() { configCandidates = old })
	t.Chdir(t.TempDir())
}

func TestVerifyAndRestoreFindTheKeyBesideTheConfig(t *testing.T) {
	w := newWorld(t, 51)
	autoConfig(t, w.cfgPath)
	for _, cmd := range []string{"verify", "restore"} {
		for _, acct := range [][]string{nil, {"--account", w.writer.Address()}} {
			args := append([]string{cmd, "--dump", w.dumpFile("case"), "--bundle", w.bundle}, acct...)
			r := w.run("", args...)
			if r.code != exitOK {
				t.Errorf("%s %v: exit %d, want 0\n%s", cmd, acct, r.code, r.out)
			}
			if !strings.Contains(r.out, "using key file "+w.keyFile) {
				t.Errorf("%s %v: the output does not name the key file it used:\n%s", cmd, acct, r.out)
			}
		}
	}
}

// --account names another backup than this host's, so the key beside this
// host's config is the wrong one. The recovery words are asked for, as before.
func TestKeyBesideTheConfigIsNotUsedForAnotherAccount(t *testing.T) {
	w := newWorld(t, 52)
	other := newWorld(t, 99)
	autoConfig(t, other.cfgPath)
	words := strings.Join(w.root.ToWords(), " ") + "\n"
	for _, cmd := range []string{"verify", "restore"} {
		r := w.run(words, cmd, "--dump", w.dumpFile("case"), "--account", w.writer.Address(), "--bundle", w.bundle)
		if r.code != exitOK {
			t.Errorf("%s: exit %d, want 0 with the words\n%s", cmd, r.code, r.out)
		}
		if strings.Contains(r.out, "using key file") {
			t.Errorf("%s: used the key of another account:\n%s", cmd, r.out)
		}
	}
}

// A key file in the working directory was used before, and still comes first.
func TestKeyInWorkingDirComesBeforeTheOneBesideTheConfig(t *testing.T) {
	w := newWorld(t, 53)
	other := newWorld(t, 98)
	autoConfig(t, other.cfgPath)
	must(t, os.WriteFile("xrplbak.key", w.key.Encode(), 0o600))
	r := w.run("", "verify", "--dump", w.dumpFile("case"), "--bundle", w.bundle)
	if r.code != exitOK || !strings.Contains(r.out, "using key file xrplbak.key") {
		t.Errorf("exit %d, want 0 with the key in the working directory\n%s", r.code, r.out)
	}
}

// As F-111 for the working directory: a key file nobody named that cannot be
// opened stops the run, says where it was found, and names a way out that works.
func TestUnopenableKeyBesideTheConfigNamesTheWayOut(t *testing.T) {
	w := newWorld(t, 54)
	autoConfig(t, w.cfgPath)
	damaged := w.key.Encode()
	damaged[20] ^= 1
	must(t, os.WriteFile(w.keyFile, damaged, 0o600))
	r := w.run("", "restore", "--dump", w.dumpFile("case"), "--account", w.writer.Address(), "--bundle", w.bundle)
	if r.code != exitAuth {
		t.Errorf("exit %d, want %d (auth)", r.code, exitAuth)
	}
	for _, want := range []string{w.keyFile, "next to the config", "--words-file"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("the message does not say %q:\n%s", want, r.out)
		}
	}
	if strings.Contains(r.out, "working directory") {
		t.Errorf("a key file beside the config was described as in the working directory:\n%s", r.out)
	}
	r = w.run("", "restore", "--dump", w.dumpFile("case"), "--account", w.writer.Address(), "--bundle", w.bundle, "--words-file", w.words)
	if r.code != exitOK {
		t.Errorf("restore with --words-file: exit %d, want 0\n%s", r.code, r.out)
	}
}

// The dry run names the next command. With a saved server that command is
// --submit alone; asking for <mainnet|URL> can send a testnet operator to
// mainnet, because a flag beats the settings file.
func TestDryRunNextStepUsesTheSavedServer(t *testing.T) {
	w := newWorld(t, 55)
	ts := ledgerServer(w, false)
	defer ts.Close()
	srv := ts.URL
	sp := filepath.Join(filepath.Dir(w.keyFile), settingsName)
	must(t, saveSettings(sp, settings{RPC: srv, Comments: "bundle", Peers: "bundle"}, w.key.WriterSeed[:]))
	dry := func(extra ...string) string {
		r := w.run("", append([]string{"backup", "--config", w.cfgPath, "--key", w.keyFile, "--out", t.TempDir()}, extra...)...)
		if r.code != exitOK {
			t.Fatalf("dry run %v: exit %d\n%s", extra, r.code, r.out)
		}
		return r.out
	}
	out := dry()
	if strings.Contains(out, "<mainnet|URL>") || !strings.Contains(out, "Re-run with --submit to write") {
		t.Errorf("saved server: the next step asks for --rpc again:\n%s", out)
	}
	if !strings.Contains(out, srv) || !strings.Contains(out, sp) {
		t.Errorf("saved server: the next step does not name the server and where it is saved:\n%s", out)
	}
	if out := dry("--no-settings"); !strings.Contains(out, "--submit --rpc <mainnet|URL>") {
		t.Errorf("no saved server: the next step must ask for --rpc:\n%s", out)
	}
}
