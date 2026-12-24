package main

import "testing"

// The log names what a request was about; answers with passwords stay out.
func TestDBTarget(t *testing.T) {
	if got := dbTarget([]byte(`{"database":"shop","dir":"/x","send":{"addr":"a","token":"secret"}}`)); got != "shop" {
		t.Fatal(got)
	}
	if got := dbTarget([]byte(`{"name":"bob"}`)); got != "bob" {
		t.Fatal(got)
	}
}
