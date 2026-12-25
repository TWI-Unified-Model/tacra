package platform

import (
	"crypto/sha512"
	"encoding/binary"
)

// BindingLayout names the TACRA Binding in a record: the freshness element, the Target, the subject and the list
// of acceptable algorithms. The binding does not cover an identifier of any party.
const BindingLayout = "freshness-target-subject-ciphers"

// BindingInput is the octet string of the TACRA section "Binding Credential Keys to Evidence": each value preceded
// by its length as a 32-bit big-endian integer, and no Relying Party or Server identifier.
//
//	binding_input = len32(freshness) || freshness || len32(target) || target || len32(subject) || subject
//	             || len32(ciphers) || ciphers
//
// freshness is the freshness element (the Freshness Handle, the epoch marker or the 8-octet timestamp; empty only
// for absent-none), target the Target, and subject the DER CSR (Enrollment) or the DER SubjectPublicKeyInfo of
// CEKpub (Retrieval). ciphers is the list of acceptable algorithms that Initiate-Credential-Acquisition returned:
// for each algorithm of the list, len32(name) || name, where name is the name of the algorithm.
func BindingInput(freshness []byte, target string, subject []byte, ciphers []string) []byte {
	var list []byte
	for _, name := range ciphers {
		list = binary.BigEndian.AppendUint32(list, uint32(len(name))) //nolint:gosec // the length of an octet string on the wire
		list = append(list, name...)
	}
	var out []byte
	for _, v := range [][]byte{freshness, []byte(target), subject, list} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(v))) //nolint:gosec // the length of an octet string on the wire
		out = append(out, v...)
	}
	return out
}

// BindingValue is SHA-512 of BindingInput: the 64 octets a hardware back-end
// writes into its guest-chosen report field (REPORT_DATA on AMD SEV-SNP).
func BindingValue(freshness []byte, target string, subject []byte, ciphers []string) [sha512.Size]byte {
	return sha512.Sum512(BindingInput(freshness, target, subject, ciphers))
}

// TimestampElementSize is the length in octets of the absent-timestamp freshness
// element.
const TimestampElementSize = 8

// TimestampElement is the absent-timestamp freshness element: seconds since
// 1970-01-01T00:00:00Z as an 8-octet big-endian unsigned integer.
func TimestampElement(unixSeconds int64) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(unixSeconds)) //nolint:gosec // seconds since 1970, never negative here
}
