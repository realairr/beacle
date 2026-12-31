package plugin

// codeLoadingEnv lists environment variables that make an allowed program
// run code from a path the plugin chooses (audit shared L3). A plugin may
// run node, perl, bash, git and similar programs through beacle.exec, so
// these are refused on top of the LD_/DYLD_ prefixes. Keys are upper case.
var codeLoadingEnv = map[string]bool{
	"NODE_OPTIONS":      true,
	"NODE_PATH":         true,
	"PERL5OPT":          true,
	"PERL5LIB":          true,
	"PERLLIB":           true,
	"PYTHONSTARTUP":     true,
	"PYTHONPATH":        true,
	"PYTHONHOME":        true,
	"RUBYOPT":           true,
	"RUBYLIB":           true,
	"BASH_ENV":          true,
	"ENV":               true,
	"GIT_SSH_COMMAND":   true,
	"GIT_SSH":           true,
	"GIT_EXEC_PATH":     true,
	"GIT_CONFIG_GLOBAL": true,
	"GIT_CONFIG_COUNT":  true,
	"JAVA_TOOL_OPTIONS": true,
	"_JAVA_OPTIONS":     true,
}
