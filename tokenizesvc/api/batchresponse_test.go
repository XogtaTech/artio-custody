package api

import (
	"encoding/json"
	"testing"
)

// The bulk response is a wire contract with the ingestion client, which reads
// these names to fill in a run manifest. Renaming a field here silently turns
// the manifest's mint and lookup counts into zeroes — the client cannot tell a
// field that is missing from a count that is genuinely nothing.
func TestBatchResponseWireNames(t *testing.T) {
	raw, err := json.Marshal(batchTokenizeResponse{
		Tokens: []string{"a1b2", "c3d4"},
		Stats:  &batchStats{Rows: 2, UniquePANs: 2, Assigned: 1, Resolved: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	stats, ok := got["stats"].(map[string]any)
	if !ok {
		t.Fatalf("no stats object in %s", raw)
	}
	for _, name := range []string{"rows", "unique_pans", "assigned", "resolved"} {
		if _, ok := stats[name]; !ok {
			t.Errorf("stats.%s missing from %s", name, raw)
		}
	}
	if _, ok := got["tokens"]; !ok {
		t.Errorf("tokens missing from %s", raw)
	}
}

// A response with no accounting must omit the object rather than send zeroes,
// so a client can tell "nobody said" from "nothing was minted".
func TestBatchResponseOmitsAbsentStats(t *testing.T) {
	raw, err := json.Marshal(batchTokenizeResponse{Tokens: []string{"a1b2"}})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if _, present := got["stats"]; present {
		t.Errorf("absent stats were sent as a value: %s", raw)
	}
}

// The interactive route must keep returning tokens and nothing else. Telling a
// caller how many of its PANs were new answers "have you seen this card" for a
// batch of one, which is the oracle the fixed-floor padding on that route
// exists to hide.
func TestInteractiveResponseCarriesNoAccounting(t *testing.T) {
	raw, err := json.Marshal(tokenizeResponse{Tokens: []string{"a1b2"}})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("the interactive response grew beyond tokens: %s", raw)
	}
	if _, present := got["stats"]; present {
		t.Errorf("accounting leaked onto the padded route: %s", raw)
	}
}
