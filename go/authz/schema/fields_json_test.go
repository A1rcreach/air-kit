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

func TestFieldSetZeroValueUnset(t *testing.T) {
	var zero schema.FieldSet
	if zero.IsSet() {
		t.Fatal("zero FieldSet must have IsSet() == false")
	}
	if zero.IsAll() {
		t.Fatal("zero FieldSet must have IsAll() == false")
	}
	if !zero.IsEmpty() {
		t.Fatal("zero FieldSet must have IsEmpty() == true")
	}
	if zero.Allows("id") {
		t.Fatal("zero FieldSet must not allow any field")
	}
	if zero.Names() != nil {
		t.Fatalf("zero FieldSet.Names() = %v, want nil", zero.Names())
	}
	if zero.Equal(schema.NoFields()) {
		t.Fatal("unset zero FieldSet must not equal explicit NoFields()")
	}
	if !schema.NoFields().IsSet() {
		t.Fatal("NoFields() must have IsSet() == true")
	}
	// Marshaling unset zero value (e.g. on denied Decision.Fields) must succeed as {"list":[]}.
	b, err := json.Marshal(zero)
	if err != nil {
		t.Fatalf("Marshal zero FieldSet failed: %v", err)
	}
	if string(b) != `{"list":[]}` {
		t.Fatalf("Marshal zero FieldSet = %s, want {\"list\":[]}", b)
	}
	// Names() must return a defensive copy.
	s := schema.SomeFields("a", "b")
	names := s.Names()
	names[0] = "mutated"
	if !s.Allows("a") || s.Allows("mutated") {
		t.Fatal("mutating Names() return slice must not mutate FieldSet")
	}
}
