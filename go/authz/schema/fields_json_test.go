package schema_test

import (
	"encoding/json"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/schema"
)

func TestFieldSetJSONRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		fs   schema.FieldSet
		want string
	}{
		{"all", schema.AllFields(), `{"all":true}`},
		{"some", schema.SomeFields("title", "id"), `{"list":["id","title"]}`},
		{"none", schema.NoFields(), `{"list":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.fs)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(b) != tc.want {
				t.Fatalf("Marshal = %s, want %s", b, tc.want)
			}
			var got schema.FieldSet
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !got.Equal(tc.fs) {
				t.Fatalf("round-trip got %+v, want %+v", got, tc.fs)
			}
		})
	}
}

func TestFieldSetJSONRejects(t *testing.T) {
	rejects := []string{
		`["id","title"]`,
		`{}`,
		`{"all":true,"list":["id"]}`,
		`{"all":true,"list":[]}`,
		`{"all":false}`,
		`{"list":null}`,
		`"id"`,
		`{"foo":true}`,
	}
	for _, raw := range rejects {
		var fs schema.FieldSet
		err := json.Unmarshal([]byte(raw), &fs)
		if err == nil {
			t.Fatalf("expected error for %s, got %+v", raw, fs)
		}
	}
}
