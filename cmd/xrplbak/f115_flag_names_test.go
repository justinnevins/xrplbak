package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// F-115: the over-limit refusal told the operator to use --bundle-stanza,
// a flag xrplbak never had. Every "--name" in a string the program can
// print must be a flag some subcommand registers.
func TestF115EveryFlagInAMessageExists(t *testing.T) {
	registered := map[string]bool{}
	mentioned := map[string][]string{}
	reFlag := regexp.MustCompile(`(?:^|[^-\w])--([a-z][a-z0-9-]*[a-z0-9])`)
	// The first argument after these is a flag name; the *Var forms take
	// the destination first.
	nameArg := map[string]int{
		"String": 0, "Bool": 0, "Int": 0, "Int64": 0, "Uint": 0, "Uint64": 0, "Float64": 0, "Duration": 0, "Func": 0, "BoolFunc": 0,
		"StringVar": 1, "BoolVar": 1, "IntVar": 1, "Int64Var": 1, "UintVar": 1, "Uint64Var": 1, "Float64Var": 1, "DurationVar": 1, "Var": 1, "TextVar": 1,
	}
	walk := func(root string, collectFlags bool) {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testsupport" {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CaseClause:
					// main dispatches "--help" and "--version" in a switch.
					if !collectFlags {
						return true
					}
					for _, e := range x.List {
						if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if s, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(s, "--") {
								registered[strings.TrimPrefix(s, "--")] = true
							}
						}
					}
				case *ast.CallExpr:
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok || !collectFlags {
						return true
					}
					i, ok := nameArg[sel.Sel.Name]
					if !ok || len(x.Args) <= i {
						return true
					}
					if lit, ok := x.Args[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							registered[s] = true
						}
					}
				case *ast.BasicLit:
					if x.Kind != token.STRING {
						return true
					}
					s, err := strconv.Unquote(x.Value)
					if err != nil {
						return true
					}
					for _, m := range reFlag.FindAllStringSubmatch(s, -1) {
						mentioned[m[1]] = append(mentioned[m[1]], p)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	walk(".", true)
	walk(filepath.Join("..", "..", "internal"), false)
	if len(registered) < 20 {
		t.Fatalf("found only %d registered flags; the scan is broken", len(registered))
	}
	var bad []string
	for name, where := range mentioned {
		if !registered[name] {
			bad = append(bad, "--"+name+" in "+strings.Join(where, ", "))
		}
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("message names a flag no subcommand registers: %s", b)
	}
}
