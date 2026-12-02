// Package casserver is the CAS Server Plug-in: the Credential Acquisition
// System Server of draft-novak-rats-tacra (TACRA) as a library that a CAS
// Server hosts. SPIRE Server hosts it behind its CredentialAcquisition Server
// API, where the Client is the Agent, and the EST Server hosts it behind the
// attest resources of EST. The Attester is the Workload. For a request, this
// Server issues the Freshness Handle, sends the Evidence to a RATS Verifier,
// and verifies the Attestation Results and the binding of the Attester-held
// key to the Evidence. In Enrollment, a host with a CA of its own is the
// Identity Provider as well: SPIRE Server mints the X509-SVID from the result
// of Enroll. A host without one configures a Credential Authority, and this
// Server has it issue the certificate. In Retrieval, the Identity Provider is
// the Secret Vault: this Server is the conduit that returns the credential the
// Secret Vault released, sealed to the key of the Workload, or it reads a
// Secret Vault that only holds the credential and seals the credential itself.
// README.md beside this file describes the configuration.
package casserver
