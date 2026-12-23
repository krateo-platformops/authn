package routes_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Every route that has a credential minted tells the generator which request
// it must still answer (kubeconfig.AnswerTo, authn#287): without it the wait
// falls back to answerby.Default, shorter than the public listener allows.
func TestEveryIssuanceAnswersItsRequest(t *testing.T) {
	mints := map[string]bool{"Generate": true, "GenerateStepUp": true, "GenerateDelegated": true}
	fset := token.NewFileSet()
	found := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !mints[sel.Sel.Name] {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "shortid" {
				return true
			}
			found++
			for _, arg := range call.Args {
				if c, ok := arg.(*ast.CallExpr); ok {
					if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "AnswerTo" {
						return true
					}
				}
			}
			t.Errorf("%s: %s is called without kubeconfig.AnswerTo", fset.Position(call.Pos()), sel.Sel.Name)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found < 9 {
		t.Fatalf("found %d issuing calls, want at least 9: the test no longer sees them", found)
	}
}
