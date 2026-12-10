package storage

import (
	"crypto/sha256"
	"fmt"
	"sync"

	"github.com/google/uuid"
	"golang.org/x/sys/windows/registry"
)

var (
	machineHWIDOnce sync.Once
	machineHWID     string
)

// GetMachineHWID returns a salted SHA-256 hash of the Windows MachineGuid formatted as a UUID,
// preventing direct disclosure of the underlying system registry GUID. Cached per process.
func GetMachineHWID() string {
	machineHWIDOnce.Do(func() {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err == nil {
			defer k.Close()
			guid, _, err := k.GetStringValue("MachineGuid")
			if err == nil && guid != "" {
				hash := sha256.Sum256([]byte("vibe_hwid_salt_" + guid))
				machineHWID = fmt.Sprintf("%x-%x-%x-%x-%x", hash[0:4], hash[4:6], hash[6:8], hash[8:10], hash[10:16])
				return
			}
		}
		machineHWID = uuid.New().String()
	})
	return machineHWID
}
