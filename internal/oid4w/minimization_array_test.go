package oid4w

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestF17DCQL(t *testing.T) {
	for _, tc := range []struct {
		wire string
		want int
	}{
		{`{"credentials":[{"id":"age","format":"dc+sd-jwt","claims":[{"path":["birth_date"]}]}]}`, 1},
		{`{"credentials":{"age":{"claims":[{"path":["birth_date"]}]}}}`, 1},
		{`{"credentials":[{"id":"age","claims":[{"path":["age_over_18"]}]}]}`, 0},
	} {
		var q map[string]any
		if err := json.Unmarshal([]byte(tc.wire), &q); err != nil {
			t.Fatal(err)
		}
		w := CheckDCQLMinimization(q)
		if len(w) != tc.want || (len(w) > 0 && (!strings.Contains(w[0].ClaimPath, "age") || w[0].Alternative == "")) {
			t.Errorf("%s: %v", tc.wire, w)
		}
	}
}
func TestF18Contract(t *testing.T) {
	var query map[string]any
	if err := json.Unmarshal([]byte(`{"credentials":[{"id":"age","format":"dc+sd-jwt","meta":{},"claims":[{"path":["birth_date"]}]}]}`), &query); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDCQL(query); err != nil {
		t.Fatal(err)
	}
	warnings := CheckDCQLMinimization(query)
	if len(warnings) != 1 {
		t.Fatal("missing diagnostic")
	}
	raw, err := json.Marshal(warnings)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("WIRE", string(raw))
}
