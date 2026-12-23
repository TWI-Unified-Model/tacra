// Package azuretdx is the Platform Plug-In of an Intel TDX confidential VM on
// Azure. There the TD is reached through the Hyper-V Host Compatibility Layer
// (HCL) and a vTPM rather than configfs-tsm, so the TDX back-end of the
// platform module does not run. It is a module of its own, so that its
// dependencies stay out of the Workloads that run elsewhere.
//
// The Evidence is the media type application/vnd.hushmesh.azure-tdx-vtpm+proto,
// this protobuf message:
//
//	message AttestationEvidence {
//	  bytes quote = 1;               // TDX quote over the TD report, from IMDS
//	  bytes user_data = 2;           // the 64-octet TACRA binding value
//	  bytes var_data = 3;            // HCL variable data: JSON with the HCLAkPub JWK and the user data in hex
//	  uint32 var_data_operation = 4; // 0 unspecified, 1 none, 2 SHA-256: the report data of the TD report is SHA-256 of var_data
//	  TpmQuoteEvidence tpm_quote = 5;
//	}
//	message TpmQuoteEvidence {
//	  bytes report = 1;              // TPMS_ATTEST
//	  bytes signature = 2;           // the bare RSASSA-SHA256 signature by HCLAkPub
//	  repeated bytes pcr_values = 3; // the SHA-256 values of the PCRs quoted, ascending
//	}
//
// GenerateEvidence makes it in four steps:
//
//  1. The vTPM quotes PCRs 11 and 15 (WithPCRs names others) under the HCL
//     attestation key, with the freshness element as the qualifying data.
//  2. The binding value of TACRA, BindingValue(freshness element, Target,
//     subject, ciphers), is written to the vTPM NV index of the HCL user data.
//  3. The HCL report is read from its own NV index, and the HCL renews it on
//     that read. Its variable data must name that user data, and the report
//     data of the nested TD report must be SHA-256 of the variable data.
//  4. IMDS exchanges the TD report for a TDX quote, which must carry the same
//     report data.
//
// A Verifier checks the quote, then that its report data is SHA-256 of
// var_data, that var_data names user_data and publishes the key of the vTPM
// quote, that the vTPM quote is signed by that key over the freshness element
// and over the PCR values carried, and that user_data is the binding value it
// recomputes. On cloud TDX the MRTD names the firmware of the provider, so
// the PCRs are what tell one Workload image from another.
//
// Enrollment and Retrieval are supported, with the keys, the Freshness Kinds
// and the claims of the other back-ends. The qualifying data of a vTPM quote
// is a TPM2B_DATA, which holds no more than a TPMT_HA: the largest digest the
// vTPM implements, and two octets, 50 octets on the Azure vTPM. A longer
// freshness element fails at the quote, before anything is written to the
// vTPM.
//
// The vTPM quote is bound to the freshness element, not to the binding value.
// With a present-nonce Freshness Handle, which is used once, that binds it to
// the request. With the other Freshness Kinds an element serves several
// requests, so a Verifier cannot tell the vTPM quote of one request from that
// of another made on the same VM, under the same element. Binding the vTPM
// quote to the binding value as well would change the Evidence format.
package azuretdx
