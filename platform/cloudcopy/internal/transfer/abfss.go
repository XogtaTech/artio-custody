package transfer

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	abfssRe = regexp.MustCompile(`(?i)^abfss://([^@]+)@([^/]+)(/.+)?$`)
	abfsRe  = regexp.MustCompile(`(?i)^abfs://([^@]+)@([^/]+)(/.+)?$`)
)

// ConvertABFSS converts ABFSS/ABFS URLs to HTTPS.
// Local paths and existing HTTPS URLs pass through unchanged.
//
// abfss://<container>@<account>.dfs.core.windows.net/<path>
//
//	→ https://<account>.dfs.core.windows.net/<container>/<path>
func ConvertABFSS(source string) (string, error) {
	if source == "" {
		return "", fmt.Errorf("source path must not be empty")
	}

	lower := strings.ToLower(source)

	// Pass-through
	if strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(source, "/") ||
		strings.HasPrefix(source, "./") ||
		strings.HasPrefix(source, "../") {
		return source, nil
	}

	if strings.HasPrefix(lower, "abfss://") {
		return convertMatch(source, abfssRe, false)
	}
	if strings.HasPrefix(lower, "abfs://") {
		return "", fmt.Errorf(
			"abfs:// (non-TLS) source detected — switch to abfss:// "+
				"or use an HTTPS URL directly: %s", source)
	}

	// Unknown scheme — pass through and let azcopy validate
	return source, nil
}

// IsRemote returns true if the source is an HTTPS/HTTP URL
// (checksums cannot be computed pre-transfer for remote sources).
func IsRemote(source string) bool {
	lower := strings.ToLower(source)
	return strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://")
}

func convertMatch(source string, re *regexp.Regexp, nonTLS bool) (string, error) {
	m := re.FindStringSubmatch(source)
	if m == nil {
		return "", fmt.Errorf("malformed ABFSS URL "+
			"(expected abfss://<container>@<host>/<path>): %s", source)
	}
	container := m[1]
	host      := m[2]
	path      := m[3] // may be empty

	if container == "" {
		return "", fmt.Errorf("container name is blank in: %s", source)
	}
	if host == "" {
		return "", fmt.Errorf("host is blank in: %s", source)
	}

	converted := "https://" + host + "/" + container + path
	if nonTLS {
		return "", fmt.Errorf(
			"abfs:// (non-TLS) converted to HTTPS: %s — "+
				"use abfss:// to suppress this error", converted)
	}
	return converted, nil
}
