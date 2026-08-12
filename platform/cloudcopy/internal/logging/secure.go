// Package logging provides a structured logger that redacts credential
// patterns from every log line before writing to stderr.
package logging

import (
	"fmt"
	"os"
	"regexp"
	"sync"
	"time"
)

// Level represents log severity.
type Level int

const (
	DEBUG Level = iota
	INFO
	WARNING
	ERROR
	NONE
)

func levelFromString(s string) Level {
	switch s {
	case "DEBUG":
		return DEBUG
	case "WARNING", "WARN":
		return WARNING
	case "ERROR":
		return ERROR
	case "NONE":
		return NONE
	default:
		return INFO
	}
}

// redactionRule pairs a compiled pattern with its replacement.
type redactionRule struct {
	pattern     *regexp.Regexp
	replacement string
}

// Redacted is the placeholder substituted for matched credential values.
const Redacted = "[REDACTED]"

// rules applied in order to every log message.
var rules = []redactionRule{
	// SAS token query string: ?sv=... or &sv=...
	{regexp.MustCompile(`([?&]sv=)[^&"'\s]+`), "${1}" + Redacted},
	// Vault token formats: hvs. hvb. s.
	{regexp.MustCompile(`\b(hvs\.|hvb\.|s\.)[A-Za-z0-9_\-]{4,}\b`), "${1}" + Redacted},
	// Bearer token
	{regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9_\-\.]+`), "${1}" + Redacted},
	// JSON client_secret field
	{regexp.MustCompile(`(?i)("client_secret"\s*:\s*")[^"]+"`), `${1}` + Redacted + `"`},
	// JSON secret_id field
	{regexp.MustCompile(`(?i)("secret_id"\s*:\s*")[^"]+"`), `${1}` + Redacted + `"`},
	// JSON sas_token field
	{regexp.MustCompile(`(?i)("sas_token"\s*:\s*")[^"]+"`), `${1}` + Redacted + `"`},
}

// Redact applies all redaction rules to a string. Package-visible for testing.
func Redact(s string) string {
	for _, r := range rules {
		s = r.pattern.ReplaceAllString(s, r.replacement)
	}
	return s
}

// Logger is a levelled, redacting logger that writes to stderr and optionally
// to a file. Safe for concurrent use.
type Logger struct {
	mu      sync.Mutex
	level   Level
	jobID   string
	file    *os.File
}

// New creates a Logger. If logPath is non-empty it also writes to that file.
func New(levelStr, jobID, logPath string) (*Logger, error) {
	l := &Logger{
		level: levelFromString(levelStr),
		jobID: jobID,
	}
	if logPath != "" {
		f, err := os.OpenFile(logPath,
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open log file %s: %w", logPath, err)
		}
		l.file = f
	}
	return l, nil
}

// Close closes the underlying log file if open.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

func (l *Logger) log(lvl Level, format string, args ...any) {
	if lvl < l.level {
		return
	}
	msg := fmt.Sprintf(format, args...)
	msg = Redact(msg)
	ts := time.Now().Format("2006-01-02T15:04:05Z07:00")
	line := fmt.Sprintf("[%s] [%s] [job:%s] %s\n",
		ts, levelName(lvl), l.jobID, msg)
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprint(os.Stderr, line)
	if l.file != nil {
		fmt.Fprint(l.file, line)
	}
}

func (l *Logger) Debug(format string, args ...any)   { l.log(DEBUG, format, args...) }
func (l *Logger) Info(format string, args ...any)    { l.log(INFO, format, args...) }
func (l *Logger) Warn(format string, args ...any)    { l.log(WARNING, format, args...) }
func (l *Logger) Error(format string, args ...any)   { l.log(ERROR, format, args...) }

func levelName(l Level) string {
	switch l {
	case DEBUG:   return "DEBUG"
	case INFO:    return "INFO"
	case WARNING: return "WARNING"
	case ERROR:   return "ERROR"
	default:      return "NONE"
	}
}
