package casserver

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
)

// BindingInput is the octet string of the TACRA Binding (Binding Credential
// Keys to Evidence): each value preceded by its length as a 32-bit big-endian integer,
// and no identifier of any party.
//
//	binding_input = len32(freshness) || freshness || len32(target) || target || len32(subject) || subject
//	             || len32(ciphers) || ciphers
//
// freshness is the freshness element (the Freshness Handle, the epoch marker
// or the 8-octet timestamp; empty for absent-none), target the Target, and
// subject the DER CSR (Enrollment) or the public Credential Encryption Key
// as the request carries it (Retrieval). ciphers is the list of acceptable
// algorithms: for each algorithm of the list, len32(name) || name, where
// name is the name of the algorithm.
func BindingInput(freshness []byte, target string, subject []byte, ciphers []string) []byte {
	var list []byte
	for _, name := range ciphers {
		list = binary.BigEndian.AppendUint32(list, uint32(len(name))) //nolint:gosec // lengths of octet strings on the wire
		list = append(list, name...)
	}
	var out []byte
	for _, v := range [][]byte{freshness, []byte(target), subject, list} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(v))) //nolint:gosec // lengths of octet strings on the wire
		out = append(out, v...)
	}
	return out
}

// BindingValue is SHA-512 of BindingInput: the 64 octets the Attester writes
// into the user data of its Evidence (REPORT_DATA on AMD SEV-SNP,
// REPORTDATA on Intel TDX), and the nonce the Verifier reports.
func BindingValue(freshness []byte, target string, subject []byte, ciphers []string) []byte {
	sum := sha512.Sum512(BindingInput(freshness, target, subject, ciphers))
	return sum[:]
}

func decodeHex(s string) ([]byte, error) {
	return hex.DecodeString(s)
}
