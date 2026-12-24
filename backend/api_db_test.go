package main

import "testing"

// The log names what a request was about; answers with passwords stay out.
func TestDBTarget(t *testing.T) {
	if got := requestTarget([]byte(`{"database":"shop","dir":"/x","send":{"addr":"a","token":"secret"}}`)); got != "shop" {
		t.Fatal(got)
	}
	if got := requestTarget([]byte(`{"name":"bob"}`)); got != "bob" {
		t.Fatal(got)
	}
}
