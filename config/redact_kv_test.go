package config

import (
	"strings"
	"testing"
)

func TestRedactKeywordDSN(t *testing.T) {
	for _, dsn := range []string{
		"host=db user=artex password=s3cret dbname=artex",
		"host=db password='s3 cret' dbname=artex",
		"postgres://artex:s3cret@db:5432/artex",
	} {
		if got := Redact(dsn); strings.Contains(got, "s3cret") || strings.Contains(got, "s3 cret") {
			t.Errorf("Redact(%q) leaked the password: %q", dsn, got)
		}
	}
}
