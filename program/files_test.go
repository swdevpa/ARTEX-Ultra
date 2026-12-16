package program

import (
	"os"
	"path/filepath"
	"testing"
)

// Every profile shipped or kept in programs/ must parse.
func TestProgrammeFilesParse(t *testing.T) {
	files, _ := filepath.Glob("../programs/*.yaml")
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
