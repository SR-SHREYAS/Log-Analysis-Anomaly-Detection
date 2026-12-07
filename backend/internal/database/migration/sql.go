package migration

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

type statement struct {
	sql  string
	line int
}

var supportedSQL = regexp.MustCompile(`(?i)^(?:(?:CREATE\s+(?:UNIQUE\s+)?INDEX|CREATE\s+(?:TABLE|SEQUENCE)|ALTER\s+(?:TABLE|INDEX|SEQUENCE)|INSERT\s+INTO|UPDATE|DELETE\s+FROM|MERGE\s+INTO)\b)`)

// parseSQL splits on slash-only lines outside quoted values and comments.
// A whitelist limits statement types. Oracle validates the grammar of each statement.
func parseSQL(input string) ([]statement, error) {
	if !utf8.ValidString(input) || strings.ContainsRune(input, 0) {
		return nil, errors.New("SQL must be UTF-8 text without NUL bytes")
	}
	var statements []statement
	var masked strings.Builder
	var quote byte
	var blockComment bool
	lineNumber, start, statementLine := 0, 0, 0
	offset := 0
	for line := range strings.SplitAfterSeq(input, "\n") {
		lineNumber++
		if quote == 0 && !blockComment && strings.TrimSpace(line) == "/" {
			if statementLine == 0 {
				return nil, fmt.Errorf("line %d: delimiter without a statement", lineNumber)
			}
			if !supportedSQL.MatchString(strings.TrimSpace(masked.String())) {
				return nil, fmt.Errorf("line %d: unsupported SQL statement type", statementLine)
			}
			statements = append(statements, statement{strings.TrimSpace(input[start:offset]), statementLine})
			start, statementLine = offset+len(line), 0
			offset += len(line)
			masked.Reset()
			continue
		}
		for i := 0; i < len(line); i++ {
			c := line[i]
			switch {
			case blockComment:
				if strings.HasPrefix(line[i:], "*/") {
					blockComment = false
					i++
				}
			case quote != 0:
				if c == quote {
					if i+1 < len(line) && line[i+1] == quote {
						i++
					} else {
						quote = 0
					}
				}
			case strings.HasPrefix(line[i:], "--"):
				i = len(line)
			case strings.HasPrefix(line[i:], "/*"):
				masked.WriteByte(' ')
				blockComment = true
				i++
			default:
				if statementLine == 0 && !strings.ContainsRune(" \t\r\n\f", rune(c)) {
					statementLine = lineNumber
				}
				switch c {
				case ';', ':', '&', '@':
					return nil, fmt.Errorf("line %d: unsupported SQL token %q", lineNumber, c)
				case '\'', '"':
					// Oracle alternative quoting (q and nq) has different lexical rules.
					if c == '\'' && i > 0 && (line[i-1] == 'q' || line[i-1] == 'Q') {
						return nil, fmt.Errorf("line %d: Oracle alternative quoting is unsupported", lineNumber)
					}
					quote = c
					masked.WriteByte('!')
				default:
					masked.WriteByte(c)
				}
			}
		}
		masked.WriteByte('\n')
		offset += len(line)
	}
	if quote != 0 || blockComment {
		return nil, fmt.Errorf("line %d: unclosed SQL quote or block comment", lineNumber)
	}
	if statementLine != 0 {
		return nil, fmt.Errorf("line %d: statement requires a closing slash-only line", statementLine)
	}
	if len(statements) == 0 {
		return nil, errors.New("migration contains no SQL statements")
	}
	return statements, nil
}
