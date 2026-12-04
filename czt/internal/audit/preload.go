package audit

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// preloadFile: /etc/ld.so.preload injects a library into every dynamic
// process on the host without any environment variable. There is no
// legitimate reason for it to exist on a server; non-empty is an alert.
func preloadFile() Check {
	c := Check{Name: "/etc/ld.so.preload", Ref: "§4.1", Scanned: 1}
	b, err := os.ReadFile("/etc/ld.so.preload")
	if errors.Is(err, fs.ErrNotExist) {
		return c
	}
	if err != nil {
		c.skip(err)
		return c
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := os.Stat(line); err != nil {
			c.add(Medium, line, "listed but missing on disk: %v", err)
		} else {
			c.add(High, line, "injected into every dynamically linked process")
		}
	}
	if len(c.Findings) == 0 {
		c.add(Low, "/etc/ld.so.preload", "exists but empty; should not exist at all")
	}
	return c
}
