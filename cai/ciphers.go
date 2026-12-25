package cai

import (
	"errors"
	"fmt"

	"github.com/TWI-Unified-Model/tacra/constants"
	"github.com/TWI-Unified-Model/tacra/container"
	"github.com/TWI-Unified-Model/tacra/platform"
)

// The algorithms that the CAI asks of the Platform Plug-in, by the names that
// a Credential Acquisition Mechanism carries in the list of acceptable
// algorithms.
var (
	cskAlgorithms = map[string]platform.SigningAlgorithm{
		constants.CSKAlgorithmECDSAP256: platform.SigningAlgorithmECDSAP256,
		constants.CSKAlgorithmECDSAP384: platform.SigningAlgorithmECDSAP384,
	}
	cekAlgorithms = map[string]platform.EncryptionAlgorithm{
		container.AcceptableMLKEM768P256: platform.EncryptionAlgorithmMLKEM768P256,
		container.AcceptableDHKEMP256:    platform.EncryptionAlgorithmECDHP256,
	}
)

// generateCSK generates the CSK for the first algorithm of the list of
// acceptable algorithms that the Platform Plug-in supports, as TACRA requires
// of the Attester. It passes over a name that the CAI does not know and an
// algorithm that the plug-in does not support. It is an error when the list is
// empty, or when the plug-in does not support any algorithm on the list: the
// exchange does not continue.
func (c *Client) generateCSK(ciphers []string) (*platform.KeyPair, error) {
	if len(ciphers) == 0 {
		return nil, ErrMissingCiphers
	}
	for _, name := range ciphers {
		algorithm, known := cskAlgorithms[name]
		if !known {
			continue
		}
		csk, err := c.plugin.GenerateCSK(algorithm)
		switch {
		case errors.Is(err, platform.ErrUnsupportedSigningAlgorithm):
			continue
		case err != nil:
			return nil, fmt.Errorf("cai: generate CSK: %w", err)
		}
		return csk, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnsupportedCiphers, ciphers)
}

// generateCEK generates the CEK for the first algorithm of the list of
// acceptable algorithms that the Platform Plug-in supports. It follows the
// same rule as generateCSK.
func (c *Client) generateCEK(ciphers []string) (*platform.KeyPair, error) {
	if len(ciphers) == 0 {
		return nil, ErrMissingCiphers
	}
	for _, name := range ciphers {
		algorithm, known := cekAlgorithms[name]
		if !known {
			continue
		}
		cek, err := c.plugin.GenerateCEK(algorithm)
		switch {
		case errors.Is(err, platform.ErrUnsupportedEncryptionAlgorithm):
			continue
		case err != nil:
			return nil, fmt.Errorf("cai: generate CEK: %w", err)
		}
		return cek, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnsupportedCiphers, ciphers)
}
