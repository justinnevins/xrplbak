package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justinnevins/xrplbak/internal/backup"
	"github.com/justinnevins/xrplbak/internal/testsupport/fake"
)

// backupIncludes replaces the world's ledger with one backup of the config
// at cfgPath plus the given --include files.
func (w *world) backupIncludes(cfgPath string, incs ...string) {
	w.t.Helper()
	w.ledger = fake.New()
	w.ledger.Fund(w.writer.Address(), 5_000_000)
	p, err := backup.Build(backup.Options{ConfigPath: cfgPath, Includes: incs, Key: w.key, Now: time.Unix(1_800_000_001, 0), Seq: 1})
	must(w.t, err)
	w.plan = p
	w.submit(p)
	must(w.t, os.WriteFile(w.bundle, p.Bundle, 0o600))
}

// f116World holds a config folder etc and a folder out beside it, so a file
// in out lands in the target by its basename.
func f116World(t *testing.T) (w *world, etc, out string) {
	t.Helper()
	w = newWorld(t, 116)
	etc, out = filepath.Join(w.dir, "etc"), filepath.Join(w.dir, "out")
	writeAll(t, filepath.Join(etc, "xrpld.cfg"), []byte(secondFileCfg))
	return w, etc, out
}

// F-116: when one backed-up file needs a name that another one needs as a
// folder, restore --write noticed only after it had written other files.
// It must refuse first and leave the target as it was.
func TestF116FileVersusFolderRefusesBeforeFirstWrite(t *testing.T) {
	for _, c := range []struct {
		name          string
		inside, plain string // under etc, and under out
	}{
		// restore writes in path order: the folder's file comes first here,
		// because etc sorts before out.
		{"folder first", "vl/x.txt", "vl"},
		{"nested folder", "vl/a/b/x.txt", "vl"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, etc, out := f116World(t)
			a, b := filepath.Join(etc, c.inside), filepath.Join(out, c.plain)
			writeAll(t, a, []byte("inside\n"))
			writeAll(t, b, []byte("outside\n"))
			// "vl.d" sorts between "vl" and "vl/", so the pair is not adjacent.
			extra := filepath.Join(out, "vl.d")
			writeAll(t, extra, []byte("between\n"))
			w.backupIncludes(filepath.Join(etc, "xrpld.cfg"), a, b, extra)
			for _, force := range [][]string{nil, {"--force"}} {
				tgt := filepath.Join(t.TempDir(), "target")
				r := w.restore(append([]string{"--write", "--target", tgt, "--yes"}, force...)...)
				if r.code != exitWrite {
					t.Errorf("%v: exit %d, want %d", force, r.code, exitWrite)
				}
				if ents, _ := os.ReadDir(tgt); len(ents) != 0 {
					t.Errorf("%v: refused, but %d name(s) were left in the target", force, len(ents))
				}
				if !strings.Contains(r.out, a) || !strings.Contains(r.out, b) {
					t.Errorf("%v: the refusal does not name both files", force)
				}
			}
		})
	}
}

// The other write order: the plain file sorts before the folder's file.
func TestF116PlainFileWrittenFirst(t *testing.T) {
	w := newWorld(t, 117)
	etc := filepath.Join(w.dir, "etc")
	cfgPath := filepath.Join(etc, "xrpld.cfg")
	writeAll(t, cfgPath, []byte(secondFileCfg))
	a, b := filepath.Join(etc, "vl", "x.txt"), filepath.Join(w.dir, "aaa", "vl")
	writeAll(t, a, []byte("inside\n"))
	writeAll(t, b, []byte("outside\n"))
	w.backupIncludes(cfgPath, a, b)
	tgt := filepath.Join(w.dir, "target")
	if r := w.restore("--write", "--target", tgt, "--yes"); r.code != exitWrite {
		t.Errorf("exit %d, want %d", r.code, exitWrite)
	}
	if ents, _ := os.ReadDir(tgt); len(ents) != 0 {
		t.Errorf("refused, but %d name(s) were left in the target", len(ents))
	}
}

// Names that only begin alike are not a clash: vl2/x.txt and vl.txt do not
// need the file vl to be a folder.
func TestF116SimilarNamesStillRestore(t *testing.T) {
	w, etc, out := f116World(t)
	files := map[string]string{ // source -> place in the target
		filepath.Join(etc, "vl2", "x.txt"): "vl2/x.txt",
		filepath.Join(etc, "vl.txt"):       "vl.txt",
		filepath.Join(out, "vl"):           "vl",
	}
	var incs []string
	for src := range files {
		writeAll(t, src, []byte(src+"\n"))
		incs = append(incs, src)
	}
	w.backupIncludes(filepath.Join(etc, "xrpld.cfg"), incs...)
	tgt := filepath.Join(w.dir, "target")
	if r := w.restore("--write", "--target", tgt, "--yes"); r.code != exitOK {
		t.Fatalf("exit %d, want %d", r.code, exitOK)
	}
	for src, rel := range files {
		if got, err := os.ReadFile(filepath.Join(tgt, rel)); err != nil || string(got) != src+"\n" {
			t.Errorf("%s: %q, %v", rel, got, err)
		}
	}
}

// The dry run is what the operator reads before --write, and the backup
// plan is the last moment the files can still be renamed. Both must say
// that --write will refuse. Neither refuses itself: the backup holds every
// byte, and the dry run keeps full paths, so it can place both files.
func TestF116DryRunAndPlanWarn(t *testing.T) {
	for _, c := range []struct{ name, inside, plain string }{
		{"file versus folder", "vl/x.txt", "vl"},
		{"same name", "a.txt", "a.txt"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, etc, out := f116World(t)
			cfgPath := filepath.Join(etc, "xrpld.cfg")
			a, b := filepath.Join(etc, c.inside), filepath.Join(out, c.plain)
			writeAll(t, a, []byte("inside\n"))
			writeAll(t, b, []byte("outside\n"))
			w.backupIncludes(cfgPath, a, b)
			t.Setenv("TMPDIR", t.TempDir())

			warned := func(r result) bool {
				for _, l := range strings.Split(r.out, "\n") {
					if strings.Contains(l, "WARNING") && strings.Contains(l, "--write") && strings.Contains(l, a) && strings.Contains(l, b) {
						return true
					}
				}
				return false
			}
			r := w.restore()
			if r.code != exitOK || !warned(r) {
				t.Errorf("restore dry run: exit %d, warned %v", r.code, warned(r))
			}
			if strings.Contains(r.out, "Then re-run with --write") {
				t.Error("the dry run still tells the operator to re-run with --write")
			}
			// verify says whether a restore will work, with or without the
			// bundle, so it must not pass this in silence (found in review).
			for _, bundle := range [][]string{nil, {"--bundle", w.bundle}} {
				r := w.run("", append([]string{"verify", "--dump", w.dumpFile("v"), "--words-file", w.words, "--account", w.writer.Address()}, bundle...)...)
				if r.code != exitOK || !warned(r) {
					t.Errorf("verify %v: exit %d, warned %v", bundle, r.code, warned(r))
				}
			}
			args := []string{"backup", "--config", cfgPath, "--key", w.keyFile, "--out", filepath.Join(w.dir, "o"), "--include", a, "--include", b}
			if r := w.run("", args...); r.code != exitOK || !warned(r) {
				t.Errorf("backup plan: exit %d, warned %v", r.code, warned(r))
			}
			if r := w.run("", args[:len(args)-2]...); r.code != exitOK || strings.Contains(r.out, "WARNING") {
				t.Errorf("backup plan without the clash: exit %d, or a warning it should not print", r.code)
			}
		})
	}
}
