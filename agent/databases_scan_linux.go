//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"beacle/shared"
)

// sqlScan walks through an SQL file the way psql and mysql split it, so a line
// inside a text, a comment or a function body is not taken for a command.
//
// It takes the kinds of statements pg_dump and mysqldump write, and catches
// files made for something else than one database and commands for the client
// program. It is no sandbox, what a trigger or function in the file does is
// not looked at: that is why a file Beacle did not make is loaded without
// administrator rights (databases_loader_linux.go).
type sqlScan struct {
	br *bufio.Reader
	my bool

	stmt     []byte  // the statement so far, without comments
	last     [2]byte // the bytes just before, also when stmt is full
	delim    []byte
	noEscape bool            // MySQL's NO_BACKSLASH_ESCAPES
	saved    map[string]bool // noEscape as a dump put it aside
	modeVar  bool            // the statement names one of those variables
	oddVar   bool            // and spells it as no dump does
	escaped  bool            // the last string was E'', which goes on after a newline
	newline  bool
	depth    int      // PostgreSQL: open parentheses, where ";" ends nothing
	atomic   bool     // inside a BEGIN ATOMIC function body
	begins   int      // how many BEGIN and CASE psql counts as open there
	opens    int      // PostgreSQL: how many parentheses the statement opened
	texts    [][2]int // where in stmt the quoted texts and names are
	cut      bool     // line() dropped the end of the last line
	in       *nulReader
	start    int64 // where in the file stmt began

	// What a load without administrator rights needs.
	aside      []sqlAside
	extensions []sqlExtension

	complete bool // the closing line of a dump was there
	roles    map[string]bool
	dbs      map[string]bool // databases named in front of a table
}

// Longer than any COPY line with its columns; the rest of a statement is only
// walked through.
const sqlKeep = 128 << 10

const (
	myAnyName = "(?:`(?:[^`]|``)+`|\"[^\"]+\"|'[^']*'|[\\w$]+)"
	pgAnyName = `("(?:[^"]|"")+"|[a-z_][a-z0-9_$]*)`
)

var (
	pgRoleStmt = regexp.MustCompile(`(?s)^(?:ALTER .* OWNER TO|GRANT .* TO|REVOKE .* FROM|SET SESSION AUTHORIZATION) ` + pgAnyName + `(?: WITH GRANT OPTION)?$`)
	pgForRole  = regexp.MustCompile(`(?s)^ALTER DEFAULT PRIVILEGES FOR ROLE ` + pgAnyName + ` .* (?:TO|FROM) ` + pgAnyName + `(?: WITH GRANT OPTION)?$`)
	// These two look at the statement without what is in quotes.
	pgCopyIn = regexp.MustCompile(`(?i)^COPY\s+[^()\s]+\s*(?:\([^()]*\)\s*)?FROM\s+STDIN\b`)
	// A doubled quote inside a name ("a""b") is one character, not the end of it
	// (audit 9ffe86a F-06).
	pgQuoted   = regexp.MustCompile(`"(?:[^"]|"")*"|'[^']*'`)
	pgRestrict = regexp.MustCompile(`^\\(?:un)?restrict [A-Za-z0-9]+\s*$`)
	pgServer   = regexp.MustCompile(`(?is)^(?:ALTER\s+SYSTEM\b|COPY\b.*\b(?:FROM|TO)\s+PROGRAM\b)`)
	// Settings that change where a text ends, so psql would read the file
	// differently than this does. pg_dump writes only the harmless ones.
	pgReading = regexp.MustCompile(`(?is)^(?:SET\s+NAMES\b|(?:SET|RESET|SELECT)\b.*(?:standard_conforming_strings|client_encoding)|(?:SET|RESET)\b.*U&["']|RESET\s+ALL\b)`)
	// The one setting a dump changes by calling a function, with its name plainly
	// written: a computed one could be any.
	pgSetConfig = regexp.MustCompile(`(?i)^SELECT\s+pg_catalog\.set_config\s*\(\s*'\w+'\s*,\s*'[^'\\]*'\s*,\s*(?:true|false)\s*\)$`)
	pgFunction  = regexp.MustCompile(`(?i)^CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\b`)
	pgWord      = regexp.MustCompile(`[A-Za-z_\x{80}-\x{10ffff}][\w$\x{80}-\x{10ffff}]*`)
	pgHarmless  = regexp.MustCompile(`(?i)^SET\s+(?:standard_conforming_strings\s*(?:=|TO)\s*'?on'?|client_encoding\s*(?:=|TO)\s*'?(?:UTF-?8|UNICODE|SQL_ASCII|LATIN-?\d+|ISO[-_]?8859[-_]\d+|WIN(?:866|874|125\d)|KOI8[-_]?[RU]?|EUC[-_]\w+)'?)$`)
	pgWholeDB   = regexp.MustCompile(`(?i)^(?:CREATE|DROP|ALTER)\s+DATABASE\b`)

	// What pg_dump writes. Anything else was put there by hand.
	pgDumped = regexp.MustCompile(`(?i)^(?:(?:SET|RESET|CREATE|ALTER|COMMENT|GRANT|REVOKE|DROP|INSERT|BEGIN|COMMIT|START\s+TRANSACTION|SECURITY\s+LABEL|REFRESH\s+MATERIALIZED\s+VIEW)\b|` +
		`SELECT\s+(?:\*\s+FROM\s+)?pg_catalog\.(?:set_config|setval|lo_(?:create|open|close|unlink)|lowrite|pg_restore_\w+)\s*\()`)
	pgAtomic = regexp.MustCompile(`(?is)^CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\b.*\bBEGIN\s+ATOMIC\b`)
	pgNoBody = regexp.MustCompile(`(?i)\bBEGIN\s+ATOMIC\s+END$`)
	pgParens = regexp.MustCompile(`\([^()]*\)`)
	// psql reads a word glued to what is before it as part of that word.
	pgBody = regexp.MustCompile(`(?i)\sBEGIN\s+ATOMIC\b`)
	// Accounts belong to the whole server; a user mapping does not.
	pgAccounts = regexp.MustCompile(`(?i)^(?:(?:CREATE|ALTER|DROP)\s+(?:ROLE|USER|GROUP|TABLESPACE)|COMMENT\s+ON\s+(?:ROLE|TABLESPACE))\b`)
	// pg_dump grants rights ON something, never membership of a role.
	pgGrantStmt   = regexp.MustCompile(`(?i)^(?:GRANT|REVOKE)\b`)
	pgOn          = regexp.MustCompile(`(?i)\bON\b`)
	pgUserMapping = regexp.MustCompile(`(?i)^(?:CREATE|ALTER|DROP)\s+USER\s+MAPPING\b`)

	// What mysqldump, mariadb-dump and phpMyAdmin write. The last two are
	// histograms of mysqldump and sequences of mariadb-dump.
	myDumped = regexp.MustCompile("(?i)^(?:(?:SET|DROP|CREATE|ALTER|INSERT|REPLACE|COMMIT|BEGIN|TRUNCATE|START\\s+TRANSACTION|LOCK\\s+TABLES|UNLOCK\\s+TABLES|RENAME\\s+TABLE)\\b|" +
		"ANALYZE\\s+TABLE\\s+" + myAnyName + "\\s+UPDATE\\s+HISTOGRAM\\s+ON\\s+" + myAnyName + "\\s+WITH\\s+\\d+\\s+BUCKETS$|" +
		"(?:SELECT|DO)\\s+SETVAL\\s*\\(\\s*(?:" + myAnyName + "\\s*\\.\\s*)?" + myAnyName + "(?:\\s*,\\s*-?\\d+){1,3}\\s*\\)$)")
	// Everything in quotes, leftmost first, so a quote inside another kind of
	// quotes does not start a text.
	myQuotes      = regexp.MustCompile("'(?:[^'\\\\]|\\\\.)*'|\"(?:[^\"\\\\]|\\\\.)*\"|`(?:[^`]|``)*`")
	myPlainQuotes = regexp.MustCompile("'[^']*'|\"[^\"]*\"|`(?:[^`]|``)*`") // with NO_BACKSLASH_ESCAPES
	// Changing a setting of the server; reading one is fine.
	mySetsServer = regexp.MustCompile(`(?i)(?:^SET|,)\s*(?:@@)?(?:GLOBAL|PERSIST|PERSIST_ONLY)(?:\s*\.\s*|\s+)\w+(?:\s*\.\s*\w+)*\s*:?=`)
	// A dump holds only values; these would fetch some from elsewhere.
	mySelectWord = regexp.MustCompile(`(?i)\b(?:(?:SELECT|WITH)\b|LOAD_FILE\s*\()`)
	myFromSelect = regexp.MustCompile("(?i)^(?:INSERT|REPLACE)\\b[^'\"(]*(?:\\([^'\")]*\\))?\\s*(?:SELECT|WITH)\\b")
	// Each name, with the database in front of it when it has one.
	myNames = regexp.MustCompile("(" + myAnyName + ")(\\s*\\.\\s*" + myAnyName + ")?")

	myWholeDB   = regexp.MustCompile("(?i)^(?:USE[\\s`]|(?:CREATE|DROP|ALTER)\\s+(?:DATABASE|SCHEMA)\\b)")
	myServer    = regexp.MustCompile(`(?i)^(?:GRANT|REVOKE|INSTALL|UNINSTALL|SHUTDOWN|(?:CREATE|ALTER|DROP|RENAME)\s+(?:OR\s+REPLACE\s+)?(?:USER|ROLE|SERVER)|SET\s+(?:PASSWORD|GLOBAL|PERSIST|DEFAULT\s+ROLE|STATEMENT))\b`)
	myModeSet   = regexp.MustCompile(`^(?:@@)?(?:(?:session|local)(?:\s*\.\s*|\s+))?sql_mode\s*:?=\s*(\?|@(?:old|saved)_sql_mode)$`)
	myLater     = regexp.MustCompile(`(?i)^CREATE\s+(?:OR\s+REPLACE\s+)?(?:DEFINER\s*=\s*\S+\s+)?(?:PROCEDURE|EVENT)\b`)
	myModeSaved = regexp.MustCompile(`^(@(?:old|saved)_sql_mode)\s*:?=\s*@@(?:session\.)?sql_mode$`)
	// What a statement changes, when that is written with its database.
	myTarget = regexp.MustCompile("(?i)^(?:INSERT|REPLACE|UPDATE|DELETE|DROP|CREATE|ALTER|TRUNCATE|RENAME)\\s+" +
		"(?:(?:DEFINER\\s*=\\s*(?:" + myAnyName + "\\s*@\\s*" + myAnyName + "|CURRENT_USER(?:\\(\\))?)|ALGORITHM\\s*=\\s*\\w+|SQL\\s+SECURITY\\s+\\w+|" +
		"LOW_PRIORITY|HIGH_PRIORITY|DELAYED|QUICK|IGNORE|INTO|FROM|OR|REPLACE|IF|NOT|EXISTS|TEMPORARY|AGGREGATE|TABLE|VIEW|TRIGGER|PROCEDURE|FUNCTION|EVENT|SEQUENCE)\\s+)*" +
		"(" + myAnyName + ")\\s*\\.\\s*" + myAnyName)
)

func isSpace(b byte) bool { return b == ' ' || b >= '\t' && b <= '\r' }
func inWord(b byte) bool {
	return b >= 0x80 || b == '_' || b == '$' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func shortSQL(b []byte) string { return string(b[:min(len(b), 60)]) }

func (s *sqlScan) keep(b byte) {
	s.last = [2]byte{s.last[1], b}
	if len(s.stmt) == 0 && !isSpace(b) {
		s.start = s.at() - 1
	}
	if len(s.stmt) < sqlKeep && (len(s.stmt) > 0 || !isSpace(b)) {
		s.stmt = append(s.stmt, b)
	}
}

func (s *sqlScan) next(text string) bool {
	b, _ := s.br.Peek(len(text))
	return strings.EqualFold(string(b), text)
}

// line reads up to the end of the line; what does not fit is dropped, and
// s.cut says so.
func (s *sqlScan) line() ([]byte, error) {
	var out []byte
	s.cut = false
	for {
		b, err := s.br.ReadSlice('\n')
		if len(out) == 0 {
			out = append(out, b[:min(len(b), 4096)]...)
			s.cut = len(b) > 4096
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if err == io.EOF {
				err = nil
			}
			return bytes.TrimRight(out, "\r\n"), err
		}
	}
}

func (s *sqlScan) run(ctx context.Context) error {
	s.delim, s.roles, s.dbs = []byte(";"), map[string]bool{}, map[string]bool{}
	s.saved = map[string]bool{}
	for n := 0; ; n++ {
		if n&0xffff == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		c, err := s.br.ReadByte()
		if err == io.EOF {
			if err := s.end(); err != nil {
				return err
			}
			// psql drops the rest of a line after a NUL byte, so it would
			// not read the file as it was checked here.
			if !s.my && s.in.found {
				return errors.New("this file holds a NUL byte, which pg_dump does not write")
			}
			// Inside a function body nothing is checked, so it has to close.
			if s.atomic {
				return errors.New("the file is cut off: it ends inside a BEGIN ATOMIC body")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !s.my && c == '\v' {
			// Space to PostgreSQL 16 and later, not to the ones before.
			return errors.New("this file holds a vertical tab outside a text, which pg_dump does not write")
		}
		if isSpace(c) {
			s.newline = s.newline || c == '\n' || !s.my && c == '\r'
			s.keep(c)
			continue
		}
		escaped := s.escaped && s.newline
		was, newline := s.escaped, s.newline
		s.escaped, s.newline = false, false
		switch {
		case c == '-' && s.next("-"):
			// For psql a "--" comment is space: E'' goes on past it.
			err = s.dashes()
			s.escaped, s.newline = was, newline
		case s.my && c == '#':
			_, err = s.line()
			s.keep(' ')
		case c == '/' && s.next("*"):
			err = s.comment() // no text goes on past one of these
		case s.my && c == '*' && s.next("/"): // the end of /*!40101 … */
			_, _ = s.br.Discard(1)
			s.keep(' ') // /*!…*//*!…*/ must not join into one word
		case s.my && len(s.stmt) == 0 && (c == 'd' || c == 'D') && s.next("elimiter "):
			var l []byte
			l, err = s.line()
			if f := bytes.Fields(l); len(f) > 1 {
				s.delim = bytes.Clone(f[1])
			}
		case !s.my && c == ';' && s.depth > 0: // the actions of a rule
			s.keep(c)
		case c == s.delim[0] && s.next(string(s.delim[1:])):
			_, _ = s.br.Discard(len(s.delim) - 1)
			err = s.end()
		case c == '\'' || c == '"' || s.my && c == '`':
			esc := c != '`' && !s.noEscape
			if !s.my {
				if c == '\'' && (s.last[1]|0x20) == 'e' && s.last[0] >= '0' && s.last[0] <= '9' {
					// 1e'…' is 1 and E'…' to some versions of psql.
					return errors.New("this file holds a text glued to a number, which pg_dump does not write")
				}
				esc = c == '\'' && (escaped || (s.last[1]|0x20) == 'e' && !inWord(s.last[0]))
				s.escaped = esc
			}
			err = s.quoted(c, esc)
		case !s.my && c == '$' && inWord(s.last[1]):
			// After a name it belongs to that, after a number or another $tag$ it
			// starts a text. pg_dump puts names with "$" in quotes.
			err = errors.New("this file holds a \"$\" glued to a word, which pg_dump does not write")
		case !s.my && c == '$':
			var tag []byte
			if tag, err = s.pgTag(); tag != nil {
				err = s.dollar(tag)
			} else {
				s.keep(c)
			}
		case !s.my && c == '\\':
			_ = s.br.UnreadByte()
			from := s.at()
			var l []byte
			if l, err = s.line(); err == nil && (len(s.stmt) > 0 || s.cut || !pgRestrict.Match(l)) {
				err = errors.New("this file holds a command for the psql program (" + shortSQL(l) + "), not only SQL; make it again with pg_dump, without -C")
			}
			s.aside = append(s.aside, sqlAside{from: from, to: s.at(), command: true})
		case s.my && c == '@' && !s.next("@"):
			s.variable()
			s.keep(c)
		case s.my && (c == 'D' || c == 'd') && s.next("efiner"):
			s.definer()
			s.keep(c)
		default:
			if !s.my && c == '(' {
				s.depth++
				s.opens++
			} else if c == ')' && s.depth > 0 {
				s.depth--
			}
			s.keep(c)
		}
		if err != nil {
			return err
		}
	}
}

// pgTag looks for the rest of a $tag$ after its first "$", as psql reads one:
// of any length, and every byte over 0x7f is a letter.
func (s *sqlScan) pgTag() ([]byte, error) {
	for n := 1; n <= 64<<10; n++ {
		b, _ := s.br.Peek(n)
		if len(b) < n {
			return nil, nil
		}
		switch c := b[n-1]; {
		case c == '$':
			return append([]byte{'$'}, b...), nil
		case !inWord(c) || n == 1 && c >= '0' && c <= '9':
			return nil, nil
		}
	}
	return nil, errors.New("this file holds a name after \"$\" too long to check")
}

func (s *sqlScan) dashes() error {
	b, _ := s.br.Peek(2)
	if s.my && len(b) == 2 && !isSpace(b[1]) {
		s.keep('-') // 5--3
		return nil
	}
	var l []byte
	var err error
	if s.my {
		l, err = s.line()
	} else {
		l, err = s.pgCommentLine()
	}
	s.keep(' ')
	s.complete = s.complete || bytes.HasPrefix(l, []byte("- Dump completed")) || bytes.HasPrefix(l, []byte("- PostgreSQL database dump complete"))
	return err
}

// pgCommentLine reads a "--" comment, which for psql also ends at a carriage
// return: what follows one on the same line is run.
func (s *sqlScan) pgCommentLine() ([]byte, error) {
	var out []byte
	for {
		c, err := s.br.ReadByte()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		if c == '\n' || c == '\r' {
			return out, s.br.UnreadByte()
		}
		if len(out) < 64 {
			out = append(out, c)
		}
	}
}

func (s *sqlScan) comment() error {
	_, _ = s.br.Discard(1)
	if s.my && (s.next("!") || s.next("M!")) {
		b, _ := s.br.Peek(2)
		_, _ = s.br.Discard(bytes.IndexByte(b, '!') + 1)
		version := 0
		for {
			b, _ := s.br.Peek(1)
			if len(b) == 0 || b[0] < '0' || b[0] > '9' {
				break
			}
			_, _ = s.br.Discard(1)
			version = min(version*10+int(b[0]-'0'), 1e7)
		}
		if version < 999999 {
			// MySQL runs what is inside. The space keeps the words on both
			// sides of the comment apart.
			s.keep(' ')
			return nil
		}
	}
	for depth := 1; depth > 0; {
		c, err := s.br.ReadByte()
		if err != nil {
			return sqlCut(err)
		}
		switch {
		case c == '*' && s.next("/"):
			_, _ = s.br.Discard(1)
			depth--
		case !s.my && c == '/' && s.next("*"):
			_, _ = s.br.Discard(1)
			depth++
		}
	}
	s.keep(' ')
	return nil
}

func (s *sqlScan) quoted(q byte, esc bool) error {
	from := len(s.stmt)
	s.keep(q)
	for {
		c, err := s.br.ReadByte()
		if err != nil {
			return sqlCut(err)
		}
		s.keep(c)
		if c == q {
			// A doubled quote is part of the text, and an E'' stays one.
			if b, _ := s.br.Peek(1); len(b) == 1 && b[0] == q {
				_, _ = s.br.Discard(1)
				s.keep(q)
				continue
			}
			s.texts = append(s.texts, [2]int{from, len(s.stmt)})
			return nil
		}
		if c == '\\' && esc {
			if c, err = s.br.ReadByte(); err != nil {
				return sqlCut(err)
			}
			s.keep(c)
		}
	}
}

func (s *sqlScan) dollar(tag []byte) error {
	_, _ = s.br.Discard(len(tag) - 1)
	s.keep('$')
	for {
		if _, err := s.br.ReadSlice('$'); errors.Is(err, bufio.ErrBufferFull) {
			continue
		} else if err != nil {
			return sqlCut(err)
		}
		// $$ can start at the second of these.
		_ = s.br.UnreadByte()
		if s.next(string(tag)) {
			if b, _ := s.br.Peek(len(tag)); bytes.Equal(b, tag) {
				_, _ = s.br.Discard(len(tag))
				s.keep('$')
				return nil
			}
		}
		_, _ = s.br.Discard(1)
	}
}

func sqlCut(err error) error {
	if err == io.EOF {
		return errors.New("the file is cut off: it ends in the middle of a value")
	}
	return err
}

// unquoted is the statement with a "q" for each quoted text, as the scan read
// it, with the escapes of E strings.
func unquoted(q []byte, texts [][2]int) []byte {
	var out []byte
	done := 0
	for _, t := range texts {
		from, to := min(t[0], len(q)), min(t[1], len(q))
		out = append(append(out, q[done:from]...), " q "...)
		done = to
	}
	return append(out, q[done:]...)
}

// end looks at one whole statement.
func (s *sqlScan) end() error {
	q := bytes.TrimSpace(s.stmt)
	opens, long, modeVar := s.opens, len(s.stmt) >= sqlKeep, s.modeVar
	oddVar := s.oddVar
	s.modeVar, s.oddVar = false, false
	texts := s.texts
	s.stmt, s.last, s.depth, s.opens, s.texts = s.stmt[:0], [2]byte{}, 0, 0, s.texts[:0]
	whole, server, bare := pgWholeDB, pgServer, q
	if s.my {
		whole, server = myWholeDB, myServer
	} else if len(q) > 4 && bytes.EqualFold(q[:4], []byte("COPY")) {
		bare = pgQuoted.ReplaceAll(q, []byte(`q`))
	}
	foreign := func() error {
		return errors.New("this file holds something pg_dump and mysqldump do not write (" + shortSQL(q) + "); Beacle restores database dumps, run other SQL by hand")
	}
	switch {
	case len(q) == 0:
	case whole.Match(q):
		return errors.New("this file names its own database (" + shortSQL(q) + "), so it could overwrite another one; make it again without --databases or -C")
	case server.Match(bare):
		return errors.New("this file changes the database server, not only one database (" + shortSQL(q) + ")")
	case s.my:
		// What is in quotes is data. The whole statement is matched: a head
		// cut at 4 KB let a long run of spaces or a long column list hide the
		// SELECT after it. The regexps run in linear time, so this is safe.
		head := q
		insert := len(q) > 6 && (bytes.EqualFold(q[:6], []byte("INSERT")) || bytes.EqualFold(q[:6], []byte("REPLAC")))
		set := len(q) > 3 && bytes.EqualFold(q[:3], []byte("SET"))
		// sqlKeep can cut a text in half; without its end it would not be
		// taken for one, and a word in it would be read as a command.
		if i := slices.IndexFunc(texts, func(t [2]int) bool { return t[1] >= sqlKeep }); long && i >= 0 {
			head = q[:min(texts[i][0], len(q))]
		}
		if insert || set {
			quotes := myQuotes
			if s.noEscape {
				quotes = myPlainQuotes
			}
			head = quotes.ReplaceAllFunc(head, func(v []byte) []byte {
				switch {
				case v[0] != '`':
					return []byte("?")
				case bytes.EqualFold(v, []byte("`sql_mode`")), bytes.EqualFold(v, []byte("`saved_sql_mode`")), bytes.EqualFold(v, []byte("`old_sql_mode`")):
					return v[1 : len(v)-1] // `sql_mode` is sql_mode
				}
				return []byte("n")
			})
		}
		if set && !s.sqlMode(q, head) {
			return errors.New("this file sets sql_mode in a way dumps do not (" + shortSQL(q) + "), so it cannot be checked")
		}
		switch {
		// Only a dump's own SET may touch what sql_mode is restored from.
		// A procedure or event does not run while the file is loaded, and
		// CALL is refused. It is no sandbox: what a trigger calls is not seen.
		case (modeVar && !set || oddVar) && !myLater.Match(myQuotes.ReplaceAll(q, []byte("n"))):
			return foreign()
		// Past sqlKeep a list of tables or settings would go unread.
		case long && (set || bytes.EqualFold(q[:4], []byte("DROP")) || bytes.EqualFold(q[:4], []byte("RENA"))):
			return foreign()
		case !myDumped.Match(q) || insert && myFromSelect.Match(head):
			return foreign()
		// A subquery anywhere in a VALUES list or a SET reads other tables
		// (audit 9ffe86a F-03: VALUES ((SELECT …)) slipped past myFromSelect).
		// Quotes and backtick names are already blanked in head, so a SELECT
		// or WITH left in it is a real keyword.
		case (insert || set) && mySelectWord.Match(head):
			return foreign()
		case set && mySetsServer.Match(head):
			return errors.New("this file changes a setting of the database server (" + shortSQL(q) + "); make it again with mysqldump --set-gtid-purged=OFF")
		}
		if hit := myTarget.FindSubmatch(q); hit != nil {
			s.named(hit[1])
		}
		// These take a list of tables, each with its own database.
		if f := bytes.Fields(q); len(f) > 1 && (bytes.EqualFold(f[0], []byte("DROP")) || bytes.EqualFold(f[0], []byte("RENAME"))) {
			for _, hit := range myNames.FindAllSubmatch(q, -1) {
				if len(hit[2]) > 0 {
					s.named(hit[1])
				}
			}
		}
	case pgReading.Match(q) && !pgHarmless.Match(q) && !(s.atomic && onlyReads(q)):
		return errors.New("this file changes how text is read (" + shortSQL(q) + "), so it cannot be checked; make it again with pg_dump, in UTF-8")
	case !s.my && !s.atomic && bytes.Contains(bytes.ToLower(q[:min(len(q), 200)]), []byte("set_config")) && bytes.EqualFold(q[:min(len(q), 6)], []byte("SELECT")) && !pgSetConfig.Match(q):
		return foreign()
	case s.atomic:
		s.atomic = !bytes.EqualFold(q, []byte("END"))
		if err := s.countBegins(q, texts, long); err != nil {
			return err
		}
		// No function body can hold these.
		if pgAccounts.Match(q) && !pgUserMapping.Match(q) || pgGrantStmt.Match(q) && !pgOn.Match(pgQuoted.ReplaceAll(q, []byte(`q`))) {
			return errors.New("this file changes the database server, not only one database (" + shortSQL(q) + ")")
		}
	case pgCopyIn.Match(bare):
		return s.copyData()
	case !pgDumped.Match(q) || opens > 1 && bytes.EqualFold(q[:min(len(q), 6)], []byte("SELECT")):
		// A dump's SELECT is one call with plain values.
		return foreign()
	case pgAccounts.Match(q) && !pgUserMapping.Match(q) || pgGrantStmt.Match(q) && !pgOn.Match(pgQuoted.ReplaceAll(q, []byte(`q`))):
		return errors.New("this file changes the database server, not only one database (" + shortSQL(q) + ")")
	default:
		s.note(q)
		if pgAtomic.Match(q) {
			bare = unquoted(q, texts)
			// A column or argument can be called "begin atomic" too; the
			// body is outside all parentheses.
			for pgParens.Match(bare) {
				bare = pgParens.ReplaceAll(bare, []byte(" "))
			}
			s.atomic = pgAtomic.Match(bare) && pgBody.Match(bare) && !pgNoBody.Match(bare)
		}
		if pgFunction.Match(q) {
			s.begins = 0
			if err := s.countBegins(q, texts, long); err != nil {
				return err
			}
		}
		for _, re := range []*regexp.Regexp{pgForRole, pgRoleStmt} {
			if hit := re.FindSubmatch(q); hit != nil {
				for _, role := range hit[1:] {
					s.roles[string(role)] = true
				}
				break
			}
		}
	}
	return nil
}

// countBegins follows how psql, from version 14 on, finds the end of a function:
// it counts the bare words BEGIN, CASE and END, also where they are names. The
// file is refused when that is not where this scan sees the end, because psql
// would then read COPY data as commands.
func (s *sqlScan) countBegins(q []byte, texts [][2]int, long bool) error {
	bare := unquoted(q, texts)
	for pgParens.Match(bare) {
		bare = pgParens.ReplaceAll(bare, []byte(" "))
	}
	for _, w := range pgWord.FindAll(bare, -1) {
		switch strings.ToLower(string(w)) {
		case "begin":
			s.begins++
		case "case":
			if s.begins > 0 {
				s.begins++
			}
		case "end":
			s.begins = max(s.begins-1, 0)
		}
	}
	if long || s.atomic != (s.begins > 0) {
		return errors.New("this file holds a function whose end psql would not find (" + shortSQL(q) + ")")
	}
	return nil
}

// onlyReads tells a function body's SELECT that asks for a setting from one
// that changes it. A U&"..." identifier or string can spell set_config with
// unicode escapes, so any U& form counts as a possible change (audit F-13).
func onlyReads(q []byte) bool {
	low := bytes.ToLower(q)
	return len(q) > 6 && bytes.EqualFold(q[:6], []byte("SELECT")) &&
		!bytes.Contains(low, []byte("set_config")) && !bytes.Contains(low, []byte("u&"))
}

// variable looks at the name after "@", wherever the statement is cut. It is
// read as the server reads it: in quotes a backslash goes, and an accented
// letter can stand for the plain one, so such a letter matches any.
func (s *sqlScan) variable() {
	b, _ := s.br.Peek(160)
	var quote byte
	if len(b) > 0 && (b[0] == '`' || b[0] == '\'' || b[0] == '"') {
		quote, b = b[0], b[1:]
	}
	var name []rune
	odd := false
	for len(b) > 0 && len(name) < 20 {
		if quote == 0 && !inWord(b[0]) || quote != 0 && b[0] == quote {
			break
		}
		if b[0] == '\\' && quote != 0 && quote != '`' && len(b) > 1 {
			b, odd = b[1:], true
		}
		r, n := utf8.DecodeRune(b)
		name, b = append(name, unicode.ToLower(r)), b[n:]
	}
	for len(name) > 0 && name[len(name)-1] == ' ' {
		name = name[:len(name)-1]
	}
	for _, want := range []string{"old_sql_mode", "saved_sql_mode"} {
		if len(name) == len(want) && !slices.ContainsFunc([]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13}, func(i int) bool {
			return i < len(name) && name[i] < 0x80 && name[i] != rune(want[i])
		}) {
			s.modeVar = true
			s.oddVar = s.oddVar || odd || slices.ContainsFunc(name, func(r rune) bool { return r >= 0x80 })
		}
	}
}

// sqlMode follows sql_mode, which decides where a text ends. It takes only a
// plain text or what a dump put aside earlier; a computed value could turn
// backslashes off without this seeing it. head is q without what is in quotes.
func (s *sqlScan) sqlMode(q, head []byte) bool {
	for _, part := range strings.Split(strings.ToLower(string(head[3:])), ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "@?") {
			return false // @'name'
		}
		if !strings.Contains(part, "sql_mode") {
			continue
		}
		if m := myModeSaved.FindStringSubmatch(part); m != nil {
			s.saved[m[1]] = s.noEscape
			continue
		}
		m := myModeSet.FindStringSubmatch(part)
		switch {
		case m == nil || m[1] == "?" && bytes.IndexByte(q, '\\') >= 0:
			return false
		case m[1] == "?":
			s.noEscape = bytes.Contains(bytes.ToUpper(q), []byte("NO_BACKSLASH_ESCAPES"))
		default:
			s.noEscape = s.saved[m[1]]
		}
	}
	return true
}

// named notes a database a statement writes in front of a table.
func (s *sqlScan) named(b []byte) {
	name := string(b)
	if name[0] == '`' || name[0] == '"' {
		name = strings.ReplaceAll(name[1:len(name)-1], "``", "`")
	}
	s.dbs[name] = true
}

// copyData skips the rows after COPY … FROM stdin.
func (s *sqlScan) copyData() error {
	if l, err := s.line(); err != nil || s.cut || len(bytes.TrimSpace(l)) > 0 {
		return errors.Join(err, errIf(err == nil, "this file has something after COPY … FROM stdin; on the same line"))
	}
	for start := true; ; {
		b, err := s.br.ReadSlice('\n')
		// Exactly what psql takes for the end; any other line is data.
		if l := string(b); start && (l == "\\.\n" || l == "\\.\r\n" || l == `\.` && err == io.EOF) {
			return nil
		}
		start = !errors.Is(err, bufio.ErrBufferFull)
		if err != nil && start {
			return sqlCut(err)
		}
	}
}

func sortedNames(set map[string]bool, not ...string) []string {
	var out []string
	for n := range set {
		if !slices.Contains(not, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func newSQLScan(r io.Reader, kind string) *sqlScan {
	in := &nulReader{r: r}
	return &sqlScan{br: bufio.NewReaderSize(in, 256<<10), in: in, my: kind == shared.DBMySQL}
}

// nulReader notes a NUL byte anywhere in the file, also in a text, a comment or
// COPY data.
type nulReader struct {
	r     io.Reader
	found bool
	n     int64
}

// at is how far into the file the scan stands.
func (s *sqlScan) at() int64 { return s.in.n - int64(s.br.Buffered()) }

func (n *nulReader) Read(p []byte) (int, error) {
	read, err := n.r.Read(p)
	n.n += int64(read)
	n.found = n.found || bytes.IndexByte(p[:read], 0) >= 0
	return read, err
}
