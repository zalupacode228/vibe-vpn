package singbox

import (
	"crypto/rand"
	"encoding/hex"
)

// Credentials for the local control API and probe proxy. They are regenerated on every application start,
// so other local programs cannot read connections or use the proxy with a value taken from the public source code.
var (
	ClashSecret = randomToken()
	ProbeUser   = "vibe"
	ProbePass   = randomToken()
)

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // never fails: crypto/rand aborts the program if the OS has no entropy source
	return hex.EncodeToString(b)
}
