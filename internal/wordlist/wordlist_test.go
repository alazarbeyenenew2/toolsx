package wordlist

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	raw := "\ufeff# comment\nadmin\n/backup/\n\nadmin\n.git/HEAD\nhttp://evil.example/x\n//cdn.example\n../../etc/passwd\nwith space\napi/v1\n  login.php  \n"
	r := Parse(raw)
	want := []string{"admin", "backup/", ".git/HEAD", "api/v1", "login.php"}
	if !reflect.DeepEqual(r.Entries, want) {
		t.Fatalf("entries: %q", r.Entries)
	}
	if r.Duplicates != 1 || r.Skipped != 4 {
		t.Fatalf("dup=%d skipped=%d", r.Duplicates, r.Skipped)
	}
}

func TestParseLimits(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxEntries+10; i++ {
		b.WriteString("p")
		b.WriteString(strings.Repeat("x", i%5))
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString("/")
		b.WriteString(itoa(i))
		b.WriteString("\n")
	}
	r := Parse(b.String())
	if len(r.Entries) != MaxEntries || !r.Truncated {
		t.Fatalf("limit: %d truncated=%v", len(r.Entries), r.Truncated)
	}
	if r := Parse(strings.Repeat("a", MaxEntryLen+1)); len(r.Entries) != 0 {
		t.Fatal("over-long entry accepted")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for i > 0 {
		d = append([]byte{byte('0' + i%10)}, d...)
		i /= 10
	}
	return string(d)
}
