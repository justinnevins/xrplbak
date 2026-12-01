package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justinnevins/xrplbak/internal/testsupport/fake"
)

const secondFileCfg = "[server]\nport_rpc\n\n[port_rpc]\nport = 5005\nip = 127.0.0.1\nprotocol = http\n"
const secondFileKey = "nHUeeJCSY2dM71oxM8Cgjouf5ekTuev2mwDpc374V6dvPGENz1yk"

func writeAll(t *testing.T, p string, b []byte) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(p), 0o700))
	must(t, os.WriteFile(p, b, 0o644))
}

// backupWith rebuilds the world's ledger from the config and the
// validators file the CLI would pick for it, the way backup does.
func (w *world) backupWith(cfgPath string) {
	w.t.Helper()
	val, err := findValidators("", cfgPath)
	if err != nil {
		w.t.Fatalf("findValidators: %v", err)
	}
	w.ledger = fake.New()
	w.ledger.Fund(w.writer.Address(), 5_000_000)
	p := w.build(1, cfgPath, val)
	w.plan = p
	w.submit(p)
	must(w.t, os.WriteFile(w.bundle, p.Bundle, 0o600))
}

// F-112: redact --out wrote both files to one preview name when the config
// and the second file share a basename; the second write replaced the
// first. It must refuse before writing anything.
func TestF112RedactOutSharedBasename(t *testing.T) {
	w := newWorld(t, 1)
	cfgPath := filepath.Join(w.dir, "a", "xrpld.cfg")
	cfgBody := secondFileCfg + "\n[validators_file]\n../b/xrpld.cfg\n"
	writeAll(t, cfgPath, []byte(cfgBody))
	writeAll(t, filepath.Join(w.dir, "b", "xrpld.cfg"), []byte("[validators]\n"+secondFileKey+"\n"))
	ro := filepath.Join(w.dir, "redout")
	r := w.run("", "redact", "--config", cfgPath, "--out", ro)
	if r.code == 0 {
		got, _ := os.ReadFile(filepath.Join(ro, "onchain", "xrpld.cfg"))
		t.Fatalf("redact --out exit 0 with two files named xrpld.cfg; onchain/xrpld.cfg holds %q\n%s", got, r.out)
	}
	if _, err := os.Stat(ro); err == nil {
		t.Errorf("redact refused but still wrote under %s", ro)
	}
	if !strings.Contains(r.out, "xrpld.cfg") {
		t.Errorf("refusal does not name the file: %s", r.out)
	}
}

// F-113: restore --write placed every file at its basename, so a
// [validators_file] in a subfolder of the config folder landed where the
// restored config does not look. It must keep the config-relative layout.
func TestF113RestoreKeepsSubfolder(t *testing.T) {
	w := newWorld(t, 1)
	etc := filepath.Join(w.dir, "etc")
	cfgPath := filepath.Join(etc, "xrpld.cfg")
	valBody := []byte("[validators]\n" + secondFileKey + "\n")
	writeAll(t, cfgPath, []byte(secondFileCfg+"\n[validators_file]\nvl/validators.txt\n"))
	writeAll(t, filepath.Join(etc, "vl", "validators.txt"), valBody)
	w.backupWith(cfgPath)
	tgt := filepath.Join(w.dir, "target")
	r := w.restore("--write", "--target", tgt, "--yes")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.out)
	}
	got, err := os.ReadFile(filepath.Join(tgt, "vl", "validators.txt"))
	if err != nil {
		t.Fatalf("restored config names vl/validators.txt but %s/vl/validators.txt is missing: %v\n%s", tgt, err, r.out)
	}
	if !bytes.Equal(got, valBody) {
		t.Errorf("vl/validators.txt bytes differ: %q", got)
	}
	if _, err := os.Stat(filepath.Join(tgt, "validators.txt")); err == nil {
		t.Errorf("a flat copy was also written at %s/validators.txt", tgt)
	}
	if _, err := os.Stat(filepath.Join(tgt, "xrpld.cfg")); err != nil {
		t.Errorf("config not at the target root: %v", err)
	}
}

// F-113, the other half: a second file outside the config folder has no
// place under the target that the config names, so it is written flat and
// the output says so.
func TestF113RestoreNotesFileOutsideConfigFolder(t *testing.T) {
	w := newWorld(t, 1)
	cfgPath := filepath.Join(w.dir, "etc", "xrpld.cfg")
	writeAll(t, cfgPath, []byte(secondFileCfg+"\n[validators_file]\n../shared/validators.txt\n"))
	src := filepath.Join(w.dir, "shared", "validators.txt")
	writeAll(t, src, []byte("[validators]\n"+secondFileKey+"\n"))
	w.backupWith(cfgPath)
	tgt := filepath.Join(w.dir, "target")
	r := w.restore("--write", "--target", tgt, "--yes")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.out)
	}
	if _, err := os.Stat(filepath.Join(tgt, "validators.txt")); err != nil {
		t.Fatalf("flat copy missing: %v", err)
	}
	if !strings.Contains(r.out, "NOTE") || !strings.Contains(r.out, src) {
		t.Errorf("no NOTE naming %s, which was outside the config folder:\n%s", src, r.out)
	}
}

// The subfolder is new ground for --write: a link there must not carry
// the write outside the target, with or without --force.
func TestF113RestoreRefusesLinkedSubfolder(t *testing.T) {
	w := newWorld(t, 1)
	etc := filepath.Join(w.dir, "etc")
	cfgPath := filepath.Join(etc, "xrpld.cfg")
	writeAll(t, cfgPath, []byte(secondFileCfg+"\n[validators_file]\nvl/validators.txt\n"))
	writeAll(t, filepath.Join(etc, "vl", "validators.txt"), []byte("[validators]\n"+secondFileKey+"\n"))
	w.backupWith(cfgPath)
	tgt := filepath.Join(w.dir, "target")
	elsewhere := filepath.Join(w.dir, "elsewhere")
	must(t, os.MkdirAll(tgt, 0o700))
	must(t, os.MkdirAll(elsewhere, 0o700))
	must(t, os.Symlink(elsewhere, filepath.Join(tgt, "vl")))
	for _, extra := range [][]string{nil, {"--force"}} {
		r := w.restore(append([]string{"--write", "--target", tgt, "--yes"}, extra...)...)
		if r.code == 0 {
			t.Errorf("%v: exit 0 through a linked subfolder\n%s", extra, r.out)
		}
		if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
			t.Errorf("%v: wrote through the link into %s", extra, elsewhere)
		}
		if _, err := os.Stat(filepath.Join(tgt, "xrpld.cfg")); err == nil {
			t.Errorf("%v: refused, but the config was written first", extra)
		}
	}
}

// Shared basenames in different folders under the config folder no longer
// clash; outside it they still refuse before writing (exit 6).
func TestF113SharedBasenameOutsideStillRefuses(t *testing.T) {
	w := newWorld(t, 1)
	cfgPath := filepath.Join(w.dir, "a", "xrpld.cfg")
	writeAll(t, cfgPath, []byte(secondFileCfg+"\n[validators_file]\n../b/xrpld.cfg\n"))
	writeAll(t, filepath.Join(w.dir, "b", "xrpld.cfg"), []byte("[validators]\n"+secondFileKey+"\n"))
	w.backupWith(cfgPath)
	tgt := filepath.Join(w.dir, "target")
	r := w.restore("--write", "--target", tgt, "--yes")
	if r.code != exitWrite {
		t.Fatalf("exit %d, want %d\n%s", r.code, exitWrite, r.out)
	}
	if ents, _ := os.ReadDir(tgt); len(ents) != 0 {
		t.Errorf("refused, but %d file(s) written", len(ents))
	}
}
