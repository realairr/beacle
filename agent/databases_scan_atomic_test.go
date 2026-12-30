//go:build linux

package main

import (
	"context"
	"strings"
	"testing"
)

func TestScanDoesNotStayInAtomicBody(t *testing.T) {
	body := "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql BEGIN ATOMIC\n SELECT 1;\n"
	if err := newSQLScan(strings.NewReader(body+"END;\n"), "postgres").run(context.Background()); err != nil {
		t.Fatal("a closed body was refused:", err)
	}
	if newSQLScan(strings.NewReader(body), "postgres").run(context.Background()) == nil {
		t.Fatal("a file ending inside a body passed unchecked")
	}
}
