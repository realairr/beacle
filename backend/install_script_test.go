package main

import (
	"strings"
	"testing"
)

// ?wg= ends up in a script that is piped into a root shell.
func TestInstallScriptQuotesArguments(t *testing.T) {
	for _, script := range []string{installScriptWG("x$(id)'`id`"), installScript("x$(id)'`id`")} {
		if !strings.Contains(script, "'x$(id)'\\''`id`' <<'INNER'") {
			t.Error(strings.SplitN(script, "\n", 4)[2])
		}
	}
}
