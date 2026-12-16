//go:build linux

package azuretdx

import (
	"errors"
	"fmt"
	"io"

	"github.com/google/go-tpm/tpmutil"
)

// openVTPM opens the first of paths that opens.
func openVTPM(paths []string) (io.ReadWriteCloser, error) {
	var failures []error
	for _, path := range paths {
		device, err := tpmutil.OpenTPM(path)
		if err == nil {
			return device, nil
		}
		failures = append(failures, fmt.Errorf("%s: %w", path, err))
	}
	return nil, fmt.Errorf("azuretdx: none of the vTPM devices opens: %w", errors.Join(failures...))
}
