package repeater

import "testing"

func TestDefaultName(t *testing.T) {
	cases := map[string]string{
		"GET https://e.test/api/users?id=1 HTTP/1.1\r\n\r\n": "GET /api/users",
		"POST http://e.test HTTP/1.1\n\n":                    "POST http://e.test",
		"garbage":                                            "New request",
	}
	for raw, want := range cases {
		if got := DefaultName(raw); got != want {
			t.Errorf("%q: got %q want %q", raw, got, want)
		}
	}
	long := "GET https://e.test/" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1"
	if n := len([]rune(DefaultName(long))); n > 60 {
		t.Errorf("name not truncated: %d", n)
	}
}
