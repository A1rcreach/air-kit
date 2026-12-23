package spi_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func TestRuleJSONRequiresFields(t *testing.T) {
	var r spi.Rule
	if err := json.Unmarshal([]byte(`{"effect":"allow","actions":["doc.read"]}`), &r); err == nil {
		t.Fatal("missing fields must fail")
	} else if !strings.Contains(err.Error(), "fields is required") {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := json.Unmarshal([]byte(`{"effect":"allow","actions":["doc.read"],"fields":["id"]}`), &r); err == nil {
		t.Fatal("legacy array fields must fail")
	}

	if err := json.Unmarshal([]byte(`{"effect":"allow","actions":["doc.read"],"fields":{"all":true}}`), &r); err != nil {
		t.Fatalf("explicit all fields: %v", err)
	}
	if !r.Fields.IsAll() {
		t.Fatalf("want AllFields, got %+v", r.Fields)
	}

	if err := json.Unmarshal([]byte(`{"effect":"allow","actions":["doc.read"],"fields":{"list":[]}}`), &r); err != nil {
		t.Fatalf("explicit zero fields: %v", err)
	}
	if !r.Fields.IsEmpty() {
		t.Fatalf("want NoFields, got %+v", r.Fields)
	}

	b, err := json.Marshal(spi.Rule{
		Effect:  spi.EffectAllow,
		Actions: []string{"doc.read"},
		Fields:  schema.NoFields(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"fields":{"list":[]}`) {
		t.Fatalf("NoFields must emit empty list object, got %s", b)
	}
}
