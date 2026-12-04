// Package mods is the explicit, reviewed list of slash commands linked into
// the binary. Adding one is a diff here plus a package under mods/<name>;
// nothing is discovered at runtime. Treat every entry as a dependency: it
// runs in the client process next to the private key.
package mods

import (
	_ "czt/mods/audit"
	_ "czt/mods/lab"
	_ "czt/mods/status"
)
