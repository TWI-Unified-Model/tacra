// Package container seals and opens the encrypted credential bundle of
// draft-novak-rats-tacra (Sealing the Released Credential): the hpke-base
// container a Secret Vault seals to the Credential Encryption Key of the Workload
// in HPKE base mode, with the associated data that names the credential
// group, the Target, the freshness element and the Credential Hint, and,
// when the Secret Vault authenticates itself as the origin, its signature over the
// container. Only the holder of the Credential Encryption Key opens it.
//
// The test vectors of the sealing in testdata come from the sealing side as it
// ran on Google Cloud and AWS SEV-SNP guests and on Google Cloud TDX guests.
// The two test vectors of the signature are written by
// TestWriteSignatureVectors.
package container
