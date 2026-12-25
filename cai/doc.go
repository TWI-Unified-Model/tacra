// Package cai is the TACRA Credential Acquisition Interface (CAI).
//
// The Attester calls AcquireCredential (in-process or over gRPC to a sidecar).
// CAI talks to the platform plug-in (keys and Evidence) and to the CAS through
// CAAPI. Enrollment vs Retrieval is chosen by the CAS and is opaque to the
// Attester. The algorithm of the key is the first of the list of acceptable
// algorithms that the platform plug-in supports.
package cai
