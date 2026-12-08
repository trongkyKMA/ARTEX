package secretenv

import (
	"os"
	"testing"
)

func TestScrubRemovesSecretsButKeepsThemReadable(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://u:pw@h/db")
	t.Setenv("BRAVE_API_KEY", "k1")
	t.Setenv("SOME_SERVICE_TOKEN", "t1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8788")
	Scrub()
	for _, n := range []string{"ARTEX_PG_DSN", "BRAVE_API_KEY", "SOME_SERVICE_TOKEN"} {
		if _, ok := os.LookupEnv(n); ok {
			t.Errorf("%s still in the environment", n)
		}
	}
	if Get("ARTEX_PG_DSN") != "postgres://u:pw@h/db" || Get("BRAVE_API_KEY") != "k1" {
		t.Error("snapshot lost a value")
	}
	if os.Getenv("HTTP_PROXY") == "" {
		t.Error("non-secret variable must stay")
	}
}
