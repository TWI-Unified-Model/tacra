//go:build !linux

package azuretdx

import (
	"errors"
	"io"
)

// openVTPM refuses: the Evidence comes from the vTPM of a confidential Linux
// guest, which this operating system does not present.
func openVTPM([]string) (io.ReadWriteCloser, error) {
	return nil, errors.New("azuretdx: the Evidence needs the vTPM device of a confidential Linux guest")
}
