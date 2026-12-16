package frontend

import "testing"

func TestAccountRegionFromUserID(t *testing.T) {
	cases := map[string]string{
		"usr_eu_8f2c91a7":  "EU", // older servers
		"usr_eu1_8f2c91a7": "EU", // newer servers: region then cell number
		"usr_tr12_abc":     "TR",
		"usr_8f2c91a7":     "",
		"usr_eux_abc":      "",
		"usr_e1_abc":       "",
	}
	for id, want := range cases {
		s := &storedSession{User: User{ID: id}}
		if got := accountRegion(s); got != want {
			t.Errorf("accountRegion(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestTokenRegion(t *testing.T) {
	cases := map[string]string{
		"prt_tr_abc":  "tr",
		"prt_tr1_abc": "tr",
		"fit_eu_x_y":  "eu",
		"fit_eu3_x":   "eu",
		"prt_abc":     "",
	}
	for tok, want := range cases {
		got := ""
		if m := tokenRegion.FindStringSubmatch(tok); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("tokenRegion(%q) = %q, want %q", tok, got, want)
		}
	}
}
