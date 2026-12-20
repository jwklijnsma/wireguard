package client

import "testing"

func TestParsePort(t *testing.T) {
	valid := map[string]uint16{"0": 0, "53": 53, "51820": 51820, "65535": 65535}
	for in, want := range valid {
		got, err := parsePort(in)
		if err != nil {
			t.Errorf("parsePort(%q): unexpected error %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parsePort(%q) = %d, want %d", in, got, want)
		}
	}
	// Out-of-range and malformed ports must error, not wrap around.
	for _, in := range []string{"", "65536", "70000", "-1", "abc", "51820x"} {
		if _, err := parsePort(in); err == nil {
			t.Errorf("parsePort(%q): expected error, got nil", in)
		}
	}
}