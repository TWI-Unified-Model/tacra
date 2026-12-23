// Package trace records the CAAPI calls that a CAI sidecar makes and reports
// what crossed the wire.
//
// Nothing secret crosses CAAPI. The keys of the Workload never leave the
// sidecar: a request carries the CSR or CEKpub, the Freshness Element and the
// Evidence. A certificate is public, and a released credential travels sealed
// to the CEK. A trace is therefore safe to keep and to show.
//
// The report does more than print. For Evidence that it can read, a PSA
// attestation token, it computes the TACRA binding value from the request
// itself and from the answer to its initiation, SHA-512 over the Freshness
// Element, the Target, the CSR or CEKpub and the list of acceptable
// algorithms, and compares it with the nonce of the token. It verifies the
// signature of the token with the public Attestation Key of the platform.
package trace
