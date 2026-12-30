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

// Each of these files made psql 16 run a statement the check did not see.
func TestScanReadsAsPsqlDoes(t *testing.T) {
	pad := strings.Repeat(" ", 5000)
	role := "CREATE ROLE evil SUPERUSER;"
	for name, text := range map[string]string{
		"carriage return ends a comment": "-- x\r" + role + "\n",
		"psql command after a comment":   "-- x\r\\! id\n",
		"doubled quote in E''":           "SET application_name = E'''\\'';\n" + role + "\n-- '\n",
		"NUL byte":                       "SET application_name = 'a\x00';\nSET x.y = '; " + role + " --'\n",
		"long line after COPY":           "COPY public.t FROM stdin;" + pad + role + "\n\\.\n",
		"long psql command":              "\\restrict abc" + pad + "\\! id\n",
		"false end of COPY data":         "COPY public.t FROM stdin;\n\\.\r\r\nSET a.b = '\n\\.\n" + role + "\nSET a.b = ';\n",
		"body word in an E'' text":       "CREATE FUNCTION public.g() RETURNS text LANGUAGE sql AS E'select \\' BEGIN ATOMIC \\'';\n" + role + "\nEND;\n",
		"body word glued to another":     "CREATE FUNCTION public.g() RETURNS int LANGUAGE sql AS x$BEGIN ATOMIC;\n" + role + "\nEND;\n",
		"account inside a body":          "CREATE FUNCTION public.g() RETURNS int LANGUAGE sql BEGIN ATOMIC\n SELECT 1;\n" + role + "\nEND;\n",
	} {
		if newSQLScan(strings.NewReader(text), "postgres").run(context.Background()) == nil {
			t.Errorf("%s: passed", name)
		}
	}
	for name, text := range map[string]string{
		"windows line ends": "-- x\r\nSET a.b = 'it''s';\r\nCOPY public.t FROM stdin;\r\n1\r\n\\.\r\n",
		"doubled quotes":    "CREATE TABLE public.\"a\"\"b\" (c text DEFAULT '''', d text DEFAULT E'x''\\'y');\n",
		"continued E''":     "SET a.b = E'x'\r'\\'; still text';\n",
		"COPY data":         "COPY public.t FROM stdin;\nit's -- \\N \\.x\n\\.\n",
		"body":              "CREATE OR REPLACE PROCEDURE public.p(a text DEFAULT ')')\n LANGUAGE sql\n BEGIN ATOMIC\n INSERT INTO public.t VALUES (a);\nEND;\n",
	} {
		if err := newSQLScan(strings.NewReader(text), "postgres").run(context.Background()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
