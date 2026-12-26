# The CAS Server Plug-in

`casserver` is the Credential Acquisition System Server of TACRA
(draft-novak-rats-tacra) as a library: what a CAS Server does with a request,
written once. A CAS Server hosts the plug-in and carries the three calls to it.

| Host | How the calls reach the plug-in |
| --- | --- |
| SPIRE Server, in `TWI-Unified-Model/spiffe-spire` | the CredentialAcquisition Server API, which the SPIRE Agent calls for a Workload that it attested |
| EST Server, in `TWI-Unified-Model/globalsign-est` (`internal/cas`) | the resources `attest-initiate`, `attest-enroll` and `attest-retrieve` of draft-novak-lamps-tacra-est |

For a request, the plug-in issues the Freshness Handle, sends the Evidence to a
RATS Verifier, verifies the Attestation Results and the binding of the key of
the Attester to the Evidence, and applies the policy for the Target.

- In Enrollment the result names the CSR to certify. A host with a CA of its
  own mints the certificate, as SPIRE Server mints the X509-SVID. A host
  without one has the configured Credential Authority issue it.
- In Retrieval the plug-in is the conduit to a Secret Vault that appraises and
  seals, or it reads a Secret Vault that only holds the credential, and seals
  the credential itself in the hpke-base container of the `container` module.

## What a host calls

| Call | What it does |
| --- | --- |
| `New` | builds the `Acquirer` from the configuration, and refuses a configuration that it does not support |
| `Initiate` | Initiate-Credential-Acquisition: validates the Target and the Credential Type, keeps the Credential Hint for the second call, and answers with the mode, the Freshness Kind and the Freshness Handle |
| `Enroll` | Enroll-Credential: checks the binding, the Evidence format, the CSR, the Handle and the Attestation Results, and returns the CSR to certify with what was admitted |
| `IssueCertificate` | has the configured Credential Authority certify the key of that CSR; a host with a CA of its own does not call it |
| `Retrieve` | Retrieve-Credential: returns the container that only the CEK of the Workload opens |

A refusal is a gRPC status that names the reason, and the host carries it in
its own protocol. `WorkloadID` and `ClientID` of a request name the Workload and
the CAS Client as the host knows them: the second call of an exchange must
come from the pair that initiated it. SPIRE Server passes the registration
entry of the Workload and the ID of the Agent; the EST Server leaves both
empty.

## Who decides what

The Verifier owns the appraisal of the Evidence. Its reference values and
policy determine what Evidence it treats as valid. The plug-in configures no
part of that policy: it is provisioned at the Verifier.

The plug-in configures two things. First, which Verifiers it trusts and for
what: the URL of the challenge-response API, the certificate of the CA that
signed its TLS certificate, the public key that verifies the signature of its
Attestation Results (provisioned, never fetched), the Evidence it appraises,
and the EAR submodules it speaks for. Attestation Results signed by any other key, or
older than `ear_max_age`, or without the binding value as their nonce, are
refused. Second, its own policy as the Relying Party, for each Target: the
mode, the Credential Types, the Freshness Kind, the CSK algorithms, the
Verifiers whose results are accepted, the launch measurements admitted, and the
platform rule.

A Secret Vault of kind `json` keeps a Relying Party policy of its own, and the
plug-in is the conduit. In the Passport RATS model the plug-in obtains the
Attestation Results from the Verifier and forwards them to the Secret Vault. In
the Background Check RATS model the plug-in forwards the Evidence, and the
Secret Vault asks the Verifier itself. A Secret Vault of kind `hashicorp` only
holds the credential: the plug-in appraises under the policy for the Target,
reads the credential and seals it to the CEK of the Workload.

## Configuration

The configuration is one block, `credential_acquisition`. SPIRE Server reads
it in HCL, in the `experimental` section of its configuration, and the EST
Server reads the same settings in JSON. The example is in HCL: the policy for a
Target with a certificate by Enrollment and a JWT by Retrieval from HashiCorp
Vault, for a platform whose Evidence is a PSA attestation token.

```hcl
credential_acquisition {
    acceptable_evidence = ["application/psa-attestation-token"]

    verifier "veraison" {
        url = "https://verifier.example:8443"
        ca_path = "/run/cas/tls/verifier-ca.crt"
        ear_key_path = "/run/cas/ear/veraison.jwk"
        evidence_media_types = ["application/psa-attestation-token"]
        submods = ["PSA_IOT"]
    }

    target "https://server.example:8443" {
        mode = "enroll"
        credential_types = ["x509"]
        verifiers = ["veraison"]
        # the launch measurements admitted, each as hex
        measurements = ["<launch measurement of the admitted software>"]
        retrieve_credential_types = ["jwt"]
        secret_path = "tacra/server-token"
    }

    secret_vault {
        kind = "hashicorp"
        url = "https://vault.example:8200"
        ca_path = "/run/cas/tls/vault-ca.crt"
        token_path = "/run/cas/vault-token"
    }
}
```

`deploy/demo.sh up` writes both variants for the demonstration in simulation:
`deploy/config/demo/spire-server/server.conf` and
`deploy/config/demo/est-server/estserver.json`.

Every duration is a string with its unit, as Go reads it: `120s`, `2m` and
`1h30m` are all accepted. This document writes every duration in seconds.

| `credential_acquisition` | Description | Default |
| --- | --- | --- |
| `acceptable_evidence` | The Evidence formats the plug-in forwards, by media type | none: required |
| `ear_max_age` | How old Attestation Results may be | `120s` |
| `ear_skew` | How far in the future Attestation Results may be dated | `5s` |
| `client_cert_path`, `client_key_path` | The certificate and key the plug-in presents to the Verifiers and the Secret Vault when they require mutual TLS | none: optional |
| `platform_rule_path` | The JSON file with the platform rule, see below | none: only the debug and migration bits of the guest policy of SEV-SNP are refused |
| `sevsnp_products_path` | The JSON file with the AMD product data for SEV-SNP, see below | the copy this module ships |
| `verifier "<name>"` | A Verifier the plug-in trusts, see below | none: at least one is required, unless every Target is in retrieve mode under the Background Check RATS model |
| `target "<name>"` | The policy for a Target, see below | none: at least one is required |
| `secret_vault` | The Secret Vault, see below | none: required when a Target is in retrieve mode or names `retrieve_credential_types` |
| `credential_authority` | The Credential Authority of a host without a CA of its own, see below | none: optional |

| `verifier` | Description | Default |
| --- | --- | --- |
| `kind` | The kind of Verifier: how the plug-in sends it Evidence and reads its Attestation Results. `veraison` is the only kind for now | `veraison` |
| `url` | The base URL of the Verifier API; for `veraison`, its challenge-response API | none: required |
| `ca_path` | The certificate of the CA that signed the TLS certificate of the Verifier | the root certificates of the host |
| `provider` | The TSM report provider of the Evidence this Verifier appraises. One value: `sev_guest` or `tdx_guest`. A Verifier that appraises both is configured under two names, one for each provider | none: `provider` or `evidence_media_types` is required |
| `evidence_media_types` | A list: the media types of the Evidence this Verifier appraises when the Evidence is not a TSM report, `application/psa-attestation-token` for example | none: `provider` or `evidence_media_types` is required |
| `ear_key_path` | For `veraison`: the public key that verifies the signature of the Attestation Results, an EC P-256 JWK or a PEM public key, provisioned | none: required |
| `submods` | For `veraison`: a list of the EAR submodules that the Verifier speaks for. Allowed values are `SEVSNP`, `TDX` and `PSA_IOT`, one for each platform family | none: required |

The policy for a Target names its Verifiers. Among them, the Evidence picks
one: the Verifier that lists the media type of the Evidence or, for Evidence in
a TSM report, the Verifier for the provider of the report.

| `target` | Description | Default |
| --- | --- | --- |
| `mode` | One value: `enroll` or `retrieve`. With `retrieve_credential_types`, the policy for a Target in enroll mode supports both modes | none: required |
| `credential_types` | A list: the Credential Types supported for this Target. Enrollment supports `x509` and `wic` | `x509` in enroll mode; every Credential Type of TACRA in retrieve mode |
| `freshness_kind` | The Freshness Kind. One value: `present-nonce`, the only kind supported | `present-nonce` |
| `expires_in` | The lifetime of a Freshness Handle. TACRA recommends at least `60s`, and a shorter lifetime is refused | `300s` |
| `verifiers` | A list: the Verifiers whose Attestation Results are accepted for this Target | none: required, except in retrieve mode under the Background Check RATS model |
| `acceptable_csk` | A list, in the decreasing order of preference: the CSK algorithms accepted in Enrollment, `ecdsa-p256-sha256` or `ecdsa-p384-sha384`. The Attester uses the first algorithm on the list that it supports, and the binding covers the list | `ecdsa-p256-sha256` |
| `measurements` | A list: the launch measurements, as hex, of the software that may acquire a credential for this Target. In its place, `allow_any_measurement = true` admits any launch measurement that the Verifier affirms, for the time before the launch measurements of a deployment are known; the platform rule still applies | none: one of the two is required in enroll mode, and in retrieve mode with a Secret Vault that the plug-in reads itself |
| `rats_model` | For retrieve mode with a Secret Vault of kind `json`. One value: `passport` or `background-check` | `background-check` |
| `retrieve_credential_types` | For a Target in enroll mode, a list: the Credential Types that Retrieval releases for the Target from the Secret Vault, `jwt` for example. A request that names one of them is answered in retrieve mode, and every other request in enroll mode. The same Verifiers and launch measurements apply in both modes. Requires a Secret Vault that the plug-in reads itself (kind `hashicorp`) | none: every request is answered in enroll mode |
| `secret_path` | With a Secret Vault that the plug-in reads itself: the path of the credential that Retrieval releases for the Target | none: required for a Target with Retrieval from a Secret Vault that the plug-in reads itself |
| `acceptable_cek` | With a Secret Vault that the plug-in reads itself, a list, in the decreasing order of preference: the suites of the hpke-base container that the plug-in seals under. The Attester uses the first suite on the list that it supports, and the binding covers the list | the two suites of the container: `MLKEM768-P256+HKDF-SHA256+AES-256-GCM` and `DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM` |
| `certificate_name` | With a `credential_authority`: the name that it certifies for a Workload enrolled for the Target, as the common name and the DNS name of the certificate. The CSR does not choose the name | none: required in enroll mode with a `credential_authority` |
| `certificate_validity` | With a `credential_authority`: how long such a certificate is valid | `3600s` |

| `secret_vault` | Description | Default |
| --- | --- | --- |
| `kind` | The kind of Secret Vault. One value: `json`, the TACRA calls forwarded as JSON over HTTPS to a Secret Vault that appraises and seals; or `hashicorp`, a HashiCorp Vault that the plug-in reads itself | `json` |
| `url` | The base URL of the Secret Vault API | none: required |
| `ca_path` | The certificate of the CA that signed the TLS certificate of the Secret Vault | the root certificates of the host |
| `client_cert_path`, `client_key_path` | A certificate and key presented to the Secret Vault in place of the ones above | the ones above |
| `mount` | For `hashicorp`: the mount of the key-value secrets engine, version 2 | `secret` |
| `token_path` | For `hashicorp`: the file with the token that the plug-in presents, read at each call | none: required for `hashicorp` |

The record of a credential in HashiCorp Vault has the fields `type`, a
Credential Type of TACRA; `value`, the credential as text; and, optionally,
`format`.

| `credential_authority` | Description | Default |
| --- | --- | --- |
| `kind` | The kind of Credential Authority. `step-ca` is the only kind for now | `step-ca` |
| `url` | The base URL of the Credential Authority | none: required |
| `ca_path` | The root certificate under which the Credential Authority serves TLS | the root certificates of the host |
| `provisioner` | For `step-ca`: the name of the JWK provisioner under which the plug-in requests certificates | none: required |
| `provisioner_key_path` | For `step-ca`: the file with the private key of that provisioner, an EC P-256 JWK | none: required |

## The platform rule

Affirming Attestation Results say that the Evidence matched the reference
values of the Verifier. They do not say that the platform is one this CAS
Server accepts: that is the platform rule, applied by the plug-in to the fields
the Verifier annotated.

```json
{
  "sevsnp": {
    "require_machine_identity": false,
    "allowed_products": ["Milan", "Genoa", "Turin"],
    "tcb_floors": {
      "Milan": {"bl": 4, "snp": 29, "ucode": 222},
      "Genoa": {"snp": 28, "ucode": 86},
      "Turin": {"snp": 5, "ucode": 81}
    },
    "check_committed_tcb": true,
    "smt": "allow-with-microcode-floor",
    "required_mitigation_bits": {
      "Milan": {"1": "AMD-SB-3020 (CVE-2025-0033)", "4": "AMD-SB-3034 (CVE-2025-54510)"},
      "Genoa": {"1": "AMD-SB-3020 (CVE-2025-0033)"},
      "Turin": {"0": "AMD-SB-3020 (CVE-2025-0033)"}
    },
    "required_platform_info_bits": {
      "Milan": {"5": "AMD-SB-3015 (BadRAM, CVE-2024-21944): ALIAS_CHECK_COMPLETE"}
    },
    "mitigation_waivers": {"Milan": {"4": "admitted without bit 4, AMD-SB-3034"}}
  },
  "tdx": {"td_attributes_refused": "0x2000fff0"},
  "psa": {"implementation_ids": ["<Implementation ID of an admitted platform, as hex>"]}
}
```

For SEV-SNP the rule names the chips admitted (by CHIP_ID, or any chip that is
named), the product lines admitted (from the CPUID family and model of the
report), the floor of each TCB component per product line, applied to
REPORTED_TCB and, when asked, to COMMITTED_TCB, whether SMT is allowed, the
mitigation bits that must be set in both mitigation vectors with the reason
each refusal gives, the PLATFORM_INFO bits required, and the waivers. The guest
policy is the POLICY field of the report, the launch settings of the guest:
its debug and migration bits are refused with or without a rule. For TDX the
rule names the TD ATTRIBUTES bits refused. For PSA the rule names the
Implementation IDs admitted.

The rule has one entry per platform family, keyed by the name of the plug-in
module for that family: `sevsnp`, `tdx`, `psa`. A module is the Server-side
counterpart of the Platform Plug-In of the Attester: it names the EAR
submodule the Verifier annotates for the family, parses and validates the
entry, and applies it to the Attestation Results. With a rule, a family without
an entry is refused. A new family, CCA for example, is a new module; the rest
of the plug-in does not change.

The module for SEV-SNP reads the report with the AMD product data: which
product line a CPUID family and extended model names, and the byte of each
component in TCB_VERSION. That data grows with every product line AMD ships, so
it is a JSON file under version control, not code: the copy this module ships,
[sevsnp_products.json](sevsnp_products.json), or the file
`sevsnp_products_path` names, in the same format.

```json
{
  "products": [
    {
      "name": "Turin",
      "cpuid": [{"family": "0x1A", "extended_model": "0x0"}, {"family": "0x1A", "extended_model": "0x1"}],
      "tcb_layout": {"fmc": 0, "bl": 1, "tee": 2, "snp": 3, "ucode": 7},
      "source": "AMD 57230 Rev. 1.05, Table 4; AMD 56860 Rev. 1.59, Table 4"
    }
  ]
}
```

A product line without a layout is not decoded, so the rule refuses it; an
operator who has the layout adds it to the file. A rule that names a product
line the data does not have is refused when the host starts.

The module for PSA reads the claims of the PSA attestation token as the
Verifier annotates them. The token must report one software component: its
measurement is the launch measurement that the policy for a Target admits.

## Extension points

The plug-in has four extension points, each a list of implementations behind
one interface, named in the configuration or in the rule file. The data that
grows on its own schedule, the AMD product lines, is in a file under version
control, not in the code.

| Point | Named by | Implementations |
| --- | --- | --- |
| Platform family: how the claims of a family are checked against the platform rule | the key of the entry in the rule file | `sevsnp`, `tdx`, `psa` |
| Verifier kind: how Evidence is sent to a Verifier and its Attestation Results are verified and read | `kind` of a `verifier` | `veraison` |
| Secret Vault kind: how the initiate and the retrieve parts of the flow are forwarded, or how the credential is read | `kind` of `secret_vault` | `json`, `hashicorp` |
| Credential Authority kind: how a certificate is requested | `kind` of `credential_authority` | `step-ca` |

The kind is chosen by the operator and confirmed by the plug-in, not guessed
from what arrives: a Verifier of kind `veraison` reads the profile an EAR names
in `eat_profile`, and refuses Attestation Results that name another, with both
names in the refusal.

## Refusals

The plug-in answers a refusal with the gRPC code that names its reason. Each
code is shown with its gRPC number.

| Code | When |
| --- | --- |
| `InvalidArgument` (3) | A malformed request: a call of the enroll mode for a Target in retrieve mode or the reverse, a Credential Type not defined by TACRA, a Freshness Kind or Handle that does not match the initiation, a binding or an Evidence format not accepted, a malformed CSR or one of another algorithm, a CEKpub of a suite not accepted |
| `NotFound` (5) | An unsupported Target, or a Secret Vault that holds no credential for the Target |
| `PermissionDenied` (7) | Remote attestation failed: Attestation Results not affirming, not signed by a Verifier of the policy, or reporting a nonce that does not match the binding value; a launch measurement not admitted; the platform rule refused |
| `ResourceExhausted` (8) | The Secret Vault asked the CAS Server to slow down |
| `Unimplemented` (12) | A Credential Type that is not supported for the Target; the refusal names the supported ones |
| `Internal` (13) | A failure inside the plug-in |
| `Unavailable` (14) | No Verifier, Secret Vault or Credential Authority could be reached, or none is configured for the call; or the Secret Vault answered outside the contract |

A refusal of a Secret Vault of kind `json` is relayed with the gRPC code of its
HTTP status and the reason it gives.

## Logging

A refusal is a gRPC status that names the reason, and is not logged again
where it is returned. The plug-in logs at warning what the status does not
carry: Attestation Results refused, admissions under a waiver of the platform
rule, and a Secret Vault or a Credential Authority that failed. It logs at info
the configuration when the host starts, each certificate that the Credential
Authority issued and each credential released from a Secret Vault that it
reads, with the Verifier, the platform family and the launch measurement.
