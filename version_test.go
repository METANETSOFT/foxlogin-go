package foxlogin_test

import (
	"os"
	"strings"
	"testing"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

// The release workflow takes the release notes from the CHANGELOG section of Version.
func TestChangelogHasVersion(t *testing.T) {
	b, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\n## ["+foxlogin.Version+"]") {
		t.Fatalf("CHANGELOG.md has no section for %s", foxlogin.Version)
	}
}

func TestFrameworkModulesRequireThisVersion(t *testing.T) {
	for _, m := range []string{"gin/go.mod", "echo/go.mod"} {
		b, err := os.ReadFile(m)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "github.com/METANETSOFT/foxlogin-go v"+foxlogin.Version+"\n") {
			t.Errorf("%s does not require foxlogin-go v%s", m, foxlogin.Version)
		}
	}
}
