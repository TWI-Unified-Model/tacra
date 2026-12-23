package casserver

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/TWI-Unified-Model/tacra/constants"
	"github.com/TWI-Unified-Model/tacra/container"
)

// The Credential Types Enrollment mints.
var enrollableCredentialTypes = []constants.CredentialType{constants.CredentialTypeX509, constants.CredentialTypeWIC}

// The CSK algorithms this Server accepts, and the ones a Target accepts when
// its configuration does not name any.
var (
	supportedCSKAlgorithms = []string{constants.CSKAlgorithmECDSAP256, constants.CSKAlgorithmECDSAP384}
	defaultCSKAlgorithms   = []string{constants.CSKAlgorithmECDSAP256}
)

// Config is the credential_acquisition block in the configuration of the
// host.
type Config struct {
	// Target holds the policy for each Target this Server supports, keyed by the
	// Target name: the octet string the Workload names in its calls.
	Target map[string]*TargetConfig `hcl:"target" json:"target,omitempty"`

	// Verifier, by name, is a RATS Verifier this Server sends Evidence to
	// and whose Attestation Results it accepts. The policy for a Target names the
	// Verifiers it accepts.
	Verifier map[string]*VerifierConfig `hcl:"verifier" json:"verifier,omitempty"`

	// AcceptableEvidence is the list of Evidence formats this Server
	// forwards, each named by its media type, for example
	// application/vnd.veraison.tsm-report+cbor.
	AcceptableEvidence []string `hcl:"acceptable_evidence" json:"acceptable_evidence,omitempty"`

	// EARMaxAge is how old Attestation Results may be: a duration with its unit,
	// as Go reads it, for example 120s or 2m; the default is 120s.
	EARMaxAge string `hcl:"ear_max_age" json:"ear_max_age,omitempty"`

	// EARSkew is how far in the future Attestation Results may be dated: a
	// duration with its unit, for example 5s; the default is 5s.
	EARSkew string `hcl:"ear_skew" json:"ear_skew,omitempty"`

	// ClientCertPath and ClientKeyPath hold the certificate and key this
	// Server presents to the Verifiers and the Secret Vault over mutual TLS.
	ClientCertPath string `hcl:"client_cert_path" json:"client_cert_path,omitempty"`
	ClientKeyPath  string `hcl:"client_key_path" json:"client_key_path,omitempty"`

	// SecretVault is the Secret Vault behind the Targets in retrieve mode.
	SecretVault *SecretVaultConfig `hcl:"secret_vault" json:"secret_vault,omitempty"`
	// CredentialAuthority is the Credential Authority that issues the
	// Enrollment certificates for a host that has no CA of its own. A host with
	// its own CA configures none and mints from the result of Enroll.
	CredentialAuthority *CredentialAuthorityConfig `hcl:"credential_authority" json:"credential_authority,omitempty"`

	// PlatformRulePath is the file holding the platform rule applied to
	// affirming Attestation Results of every Target: the chip, the product
	// line, the TCB floors, the mitigations and the guest policy for SEV-SNP,
	// the TD attributes for TDX. The guest policy is the POLICY field of the
	// SEV-SNP report: the launch settings of the guest, among them whether
	// debugging and migration are allowed (AMD 56860, Table 12). Without a rule,
	// only the debug and migration bits of the guest policy are refused.
	PlatformRulePath string `hcl:"platform_rule_path" json:"platform_rule_path,omitempty"`

	// SEVSNPProductsPath is the file holding the AMD product data with which
	// the platform module for SEV-SNP reads reports: the product lines, the
	// CPUID family and extended model that report each, and the byte of each
	// component in TCB_VERSION. Without it, the Server uses the copy it ships.
	// The file is JSON, in the format of that copy.
	SEVSNPProductsPath string `hcl:"sevsnp_products_path" json:"sevsnp_products_path,omitempty"`
}

// TargetConfig is the policy for one Target.
type TargetConfig struct {
	// Mode is one value: enroll or retrieve. With RetrieveCredentialTypes, the
	// policy for a Target in enroll mode supports both modes.
	Mode constants.CredentialAcquisitionMode `hcl:"mode" json:"mode,omitempty"`

	// CredentialTypes are the Credential Types supported for the Target.
	// Enrollment supports x509 and wic. The default in enroll mode is x509, and
	// in retrieve mode every Credential Type of TACRA.
	CredentialTypes []constants.CredentialType `hcl:"credential_types" json:"credential_types,omitempty"`

	// FreshnessKind is the Freshness Kind of the exchanges for the Target.
	// present-nonce is the only kind supported: this Server issues present-nonce
	// Handles, and refuses a Secret Vault that answers another kind.
	FreshnessKind constants.FreshnessKind `hcl:"freshness_kind" json:"freshness_kind,omitempty"`

	// ExpiresIn is the lifetime of a Freshness Handle: a duration with its unit,
	// for example 300s; the default is 300s. TACRA recommends at least 60s, and
	// a shorter lifetime is refused.
	ExpiresIn string `hcl:"expires_in" json:"expires_in,omitempty"`

	// Verifiers names the Verifiers whose Attestation Results the policy
	// accepts for this Target, among those configured. In retrieve mode, the
	// Verifiers the Server asks when the RATS model is passport.
	Verifiers []string `hcl:"verifiers" json:"verifiers,omitempty"`

	// RATSModel is, for a Target in retrieve mode, one value: passport or
	// background-check (the default). It says who asks the Verifier: this
	// Server or the Secret Vault.
	RATSModel constants.RATSModel `hcl:"rats_model" json:"rats_model,omitempty"`

	// AcceptableCSKAlgorithms lists the CSK algorithms the Credential Authority
	// accepts for Enrollment, by their names in the constants module:
	// CSKAlgorithmECDSAP256 (the default) or CSKAlgorithmECDSAP384. The list is
	// in the decreasing order of preference: the Attester uses the first
	// algorithm that it supports, and the binding covers the list.
	AcceptableCSKAlgorithms []string `hcl:"acceptable_csk" json:"acceptable_csk,omitempty"`

	// Measurements lists, in hex, the launch measurements of the software that
	// may acquire a credential for this Target. A measurement that is not
	// listed is refused unless AllowAnyMeasurement is set.
	Measurements []string `hcl:"measurements" json:"measurements,omitempty"`

	// AllowAnyMeasurement admits any launch measurement that the Verifier
	// affirms; the platform rule still applies. It is meant for the time
	// before the launch measurements of a deployment are known.
	AllowAnyMeasurement bool `hcl:"allow_any_measurement" json:"allow_any_measurement,omitempty"`
	// RetrieveCredentialTypes lists, for a Target in enroll mode, the
	// Credential Types that Retrieval releases for the Target from the Secret
	// Vault. With it, the policy for the Target supports both modes: a request
	// that names one of these Credential Types is answered in retrieve mode, and
	// every other request in enroll mode. The same Verifiers and launch
	// measurements apply in both modes. It requires a Secret Vault that this
	// Server reads itself.
	RetrieveCredentialTypes []constants.CredentialType `hcl:"retrieve_credential_types" json:"retrieve_credential_types,omitempty"`
	// SecretPath is, in a Secret Vault that this Server reads itself, the path
	// of the credential that Retrieval releases for the Target.
	SecretPath string `hcl:"secret_path" json:"secret_path,omitempty"`
	// AcceptableCEKSuites lists the suites of the hpke-base container that this
	// Server seals a retrieved credential under, when it reads the Secret
	// Vault itself. The default is the two suites of the container:
	// MLKEM768-P256 and DHKEM(P-256), each with HKDF-SHA256 and AES-256-GCM.
	// The list is in the decreasing order of preference, as the list of CSK
	// algorithms is.
	AcceptableCEKSuites []string `hcl:"acceptable_cek" json:"acceptable_cek,omitempty"`
	// CertificateName is the name that the configured Credential Authority
	// certifies for a Workload enrolled for the Target: the common name and the
	// DNS name of the certificate. The Credential Authority assigns the name;
	// the CSR does not choose it.
	CertificateName string `hcl:"certificate_name" json:"certificate_name,omitempty"`
	// CertificateValidity is how long such a certificate is valid: a duration
	// with its unit, for example 3600s; the default is 3600s.
	CertificateValidity string `hcl:"certificate_validity" json:"certificate_validity,omitempty"`
}

// CredentialAuthorityConfig is the Credential Authority of the Targets in
// enroll mode.
type CredentialAuthorityConfig struct {
	// CredentialAuthorityKind is the kind of Credential Authority: step-ca,
	// the default and the only kind for now.
	CredentialAuthorityKind string `hcl:"kind" json:"kind,omitempty"`
	// URL is the base URL of the Credential Authority.
	URL string `hcl:"url" json:"url,omitempty"`
	// CAPath is the file holding the root certificate under which the
	// Credential Authority serves TLS.
	CAPath string `hcl:"ca_path" json:"ca_path,omitempty"`
	// Provisioner, for the kind step-ca, is the name of the JWK provisioner
	// under which this Server requests certificates.
	Provisioner string `hcl:"provisioner" json:"provisioner,omitempty"`
	// ProvisionerKeyPath, for the kind step-ca, is the file holding the
	// private key of that provisioner: an EC P-256 JWK.
	ProvisionerKeyPath string `hcl:"provisioner_key_path" json:"provisioner_key_path,omitempty"`
}

// VerifierConfig is one RATS Verifier.
type VerifierConfig struct {
	// VerifierKind is the kind of Verifier: how the Server sends it Evidence
	// and reads its Attestation Results. The Veraison kind, veraison, is the
	// default and the only kind for now.
	VerifierKind string `hcl:"kind" json:"kind,omitempty"`

	// URL is the base URL of the Verifier API: for the Veraison kind, its
	// challenge-response API.
	URL string `hcl:"url" json:"url,omitempty"`

	// CAPath is the file holding the certificate of the CA that signed the TLS
	// certificate of the Verifier: the Server trusts that CA, so the Verifier
	// rotates its own certificate under it without a change here.
	CAPath string `hcl:"ca_path" json:"ca_path,omitempty"`

	// EARKeyPath, for the Veraison kind, is the file holding the public key that
	// verifies the signature of the Attestation Results of the Verifier: an EC
	// P-256 public JWK, or a PEM public key. It is provisioned, never fetched.
	EARKeyPath string `hcl:"ear_key_path" json:"ear_key_path,omitempty"`

	// Provider is the TSM report provider of the Evidence this Verifier
	// appraises. One value: sev_guest or tdx_guest. A Verifier that appraises
	// both is configured under two names, one for each provider.
	Provider string `hcl:"provider" json:"provider,omitempty"`
	// EvidenceMediaTypes lists the media types of the Evidence this Verifier
	// appraises when the Evidence is not a TSM report, for example
	// application/psa-attestation-token. The Server sends Evidence of a media
	// type listed here to this Verifier, and Evidence in a TSM report to the
	// Verifier for its provider.
	EvidenceMediaTypes []string `hcl:"evidence_media_types" json:"evidence_media_types,omitempty"`

	// Submods, for the Veraison kind, lists the EAR submodules that the Verifier
	// speaks for. Allowed values are SEVSNP, TDX and PSA_IOT, one for each
	// platform family.
	Submods []string `hcl:"submods" json:"submods,omitempty"`
}

// SecretVaultConfig is the Secret Vault of the Targets in retrieve mode.
type SecretVaultConfig struct {
	// SecretVaultKind is the kind of Secret Vault: how the Server forwards the
	// initiate and the retrieve parts of the flow to it, or reads it. json, the
	// TACRA calls as JSON over HTTPS, is the default; hashicorp is a HashiCorp
	// Vault that this Server reads itself.
	SecretVaultKind string `hcl:"kind" json:"kind,omitempty"`

	// URL is the base URL of the Secret Vault API.
	URL string `hcl:"url" json:"url,omitempty"`

	// CAPath is the file holding the certificate of the CA that signed the TLS
	// certificate of the Secret Vault: the Server trusts that CA, so the Secret
	// Vault rotates its own certificate under it without a change here.
	CAPath string `hcl:"ca_path" json:"ca_path,omitempty"`

	// ClientCertPath and ClientKeyPath, when set, are the certificate and key
	// this Server presents to the Secret Vault instead of the ones it presents to
	// the Verifiers.
	ClientCertPath string `hcl:"client_cert_path" json:"client_cert_path,omitempty"`
	ClientKeyPath  string `hcl:"client_key_path" json:"client_key_path,omitempty"`
	// Mount is, for the kind hashicorp, the mount of the key-value secrets
	// engine, version 2; the default is secret.
	Mount string `hcl:"mount" json:"mount,omitempty"`
	// TokenPath is, for the kind hashicorp, the file holding the token this
	// Server presents to the Secret Vault. The Server reads it at each call.
	TokenPath string `hcl:"token_path" json:"token_path,omitempty"`
}

// Policy is the parsed policy of one Target.
type Policy struct {
	Name                    string
	Mode                    constants.CredentialAcquisitionMode
	CredentialTypes         []constants.CredentialType
	FreshnessKind           constants.FreshnessKind
	ExpiresIn               time.Duration
	Verifiers               []string
	AcceptableCSKAlgorithms []string
	Measurements            [][]byte
	AllowAnyMeasurement     bool
	RATSModel               constants.RATSModel
	// SecretPath and AcceptableCEKSuites are those of a policy in retrieve mode
	// whose Secret Vault this Server reads itself.
	SecretPath          string
	AcceptableCEKSuites []string
	// Retrieve is set when the policy for a Target supports both modes: it is
	// the policy for the Credential Types that Retrieval releases for the Target
	// (retrieve_credential_types). It is nil otherwise.
	Retrieve *Policy
	// CertificateName and CertificateValidity are what the configured
	// Credential Authority certifies for the Target.
	CertificateName     string
	CertificateValidity time.Duration
}

// Validate returns the parsed policies of a correct configuration, and the
// first error it encounters otherwise. It does not read any file that the
// configuration names: New and the Acquirer that New builds read them.
func (c *Config) Validate() (map[string]*Policy, error) {
	// A kind of Verifier checks its configuration against the platform
	// modules. They are built here with the product data this module ships,
	// without reading a file: the file that sevsnp_products_path names
	// replaces the product data, and the check of a kind does not depend on
	// the product data.
	modules, err := platformModules(&Config{})
	if err != nil {
		return nil, fmt.Errorf("credential_acquisition: %w", err)
	}
	return c.validate(modules)
}

// validate checks the configuration. Its caller builds the platform modules,
// because the kind of a Verifier checks its configuration against them.
// Validate is a wrapper around validate that builds the modules without
// reading a file. New calls validate with the modules that it built from the
// configuration, reading the file of product data when one is named.
func (c *Config) validate(modules []platformModule) (map[string]*Policy, error) {
	if len(c.Target) == 0 {
		return nil, errors.New("credential_acquisition: at least one Target is required")
	}
	if len(c.AcceptableEvidence) == 0 {
		return nil, errors.New("credential_acquisition: acceptable_evidence is required")
	}
	for name, v := range c.Verifier {
		if v == nil {
			return nil, fmt.Errorf("credential_acquisition: Verifier %q is empty", name)
		}
		kind, ok := verifierKindNamed(v.VerifierKind)
		if !ok {
			return nil, fmt.Errorf("credential_acquisition: Verifier %q: kind %q is not one of %s", name, v.VerifierKind, verifierKindNames())
		}
		if v.Provider == "" && len(v.EvidenceMediaTypes) == 0 {
			return nil, fmt.Errorf("credential_acquisition: Verifier %q: provider or evidence_media_types is required", name)
		}
		if err := kind.Validate(v, modules); err != nil {
			return nil, fmt.Errorf("credential_acquisition: Verifier %q: %w", name, err)
		}
	}
	if _, err := parseDuration(c.EARMaxAge, 2*time.Minute); err != nil {
		return nil, fmt.Errorf("credential_acquisition: ear_max_age: %w", err)
	}
	if _, err := parseDuration(c.EARSkew, 5*time.Second); err != nil {
		return nil, fmt.Errorf("credential_acquisition: ear_skew: %w", err)
	}
	if c.SecretVault != nil {
		kind, ok := secretVaultKindNamed(c.SecretVault.SecretVaultKind)
		if !ok {
			return nil, fmt.Errorf("credential_acquisition: secret_vault: kind %q is not one of %s", c.SecretVault.SecretVaultKind, secretVaultKindNames())
		}
		if err := kind.Validate(c.SecretVault); err != nil {
			return nil, fmt.Errorf("credential_acquisition: secret_vault: %w", err)
		}
	}

	if c.CredentialAuthority != nil {
		if err := validateCredentialAuthority(c.CredentialAuthority); err != nil {
			return nil, fmt.Errorf("credential_acquisition: credential_authority: %w", err)
		}
	}
	policies := make(map[string]*Policy, len(c.Target))
	for name, t := range c.Target {
		p, err := t.policy(name, c)
		if err != nil {
			return nil, err
		}
		policies[name] = p
	}
	return policies, nil
}

func (t *TargetConfig) policy(name string, c *Config) (*Policy, error) {
	fail := func(format string, args ...any) (*Policy, error) {
		return nil, fmt.Errorf("credential_acquisition: Target %q: "+format, append([]any{name}, args...)...)
	}
	if t == nil {
		return fail("is empty")
	}
	if name == "" {
		return fail("the Target name is required")
	}
	p := &Policy{
		Name:                    name,
		Mode:                    t.Mode,
		CredentialTypes:         t.CredentialTypes,
		FreshnessKind:           t.FreshnessKind,
		Verifiers:               t.Verifiers,
		AcceptableCSKAlgorithms: t.AcceptableCSKAlgorithms,
		AllowAnyMeasurement:     t.AllowAnyMeasurement,
	}
	switch p.Mode {
	case constants.CredentialAcquisitionModeEnroll:
		if len(p.CredentialTypes) == 0 {
			p.CredentialTypes = []constants.CredentialType{constants.CredentialTypeX509}
		}
		for _, ct := range p.CredentialTypes {
			if !slices.Contains(enrollableCredentialTypes, ct) {
				return fail("Credential Type %q cannot be enrolled; enrollment mints %v", ct, enrollableCredentialTypes)
			}
		}
		if p.FreshnessKind == "" {
			p.FreshnessKind = constants.FreshnessKindPresentNonce
		}
		if p.FreshnessKind != constants.FreshnessKindPresentNonce {
			return fail("freshness_kind %q is not supported; this Server issues present-nonce Handles", p.FreshnessKind)
		}
		if len(p.AcceptableCSKAlgorithms) == 0 {
			p.AcceptableCSKAlgorithms = slices.Clone(defaultCSKAlgorithms)
		}
		for _, alg := range p.AcceptableCSKAlgorithms {
			if !slices.Contains(supportedCSKAlgorithms, alg) {
				return fail("acceptable_csk %q is not supported; supported: %v", alg, supportedCSKAlgorithms)
			}
		}
		if len(p.Verifiers) == 0 {
			return fail("at least one Verifier must be configured")
		}
		for _, v := range p.Verifiers {
			if _, ok := c.Verifier[v]; !ok {
				return fail("Verifier %q is not configured", v)
			}
		}
		for _, m := range t.Measurements {
			b, err := decodeHex(m)
			if err != nil {
				return fail("measurement %q is not hex", m)
			}
			p.Measurements = append(p.Measurements, b)
		}
		if len(p.Measurements) == 0 && !p.AllowAnyMeasurement {
			return fail("measurements is required, unless allow_any_measurement is set")
		}
		if c.CredentialAuthority != nil && t.CertificateName == "" {
			return fail("certificate_name is required: the credential_authority assigns the name of the certificate")
		}
		p.CertificateName = t.CertificateName
		validity, err := parseDuration(t.CertificateValidity, time.Hour)
		if err != nil {
			return fail("certificate_validity: %v", err)
		}
		p.CertificateValidity = validity
		if len(t.RetrieveCredentialTypes) > 0 {
			if !c.readsSecretVault() {
				return fail("retrieve_credential_types needs a secret_vault that this Server reads itself")
			}
			retrieve := &Policy{
				Name:                name,
				Mode:                constants.CredentialAcquisitionModeRetrieve,
				CredentialTypes:     t.RetrieveCredentialTypes,
				FreshnessKind:       constants.FreshnessKindPresentNonce,
				Verifiers:           p.Verifiers,
				Measurements:        p.Measurements,
				AllowAnyMeasurement: p.AllowAnyMeasurement,
			}
			for _, ct := range retrieve.CredentialTypes {
				if !slices.Contains(constants.CredentialTypes(), ct) {
					return fail("Credential Type %q is not defined by TACRA", ct)
				}
				if slices.Contains(p.CredentialTypes, ct) {
					return fail("Credential Type %q is enrolled for the Target and cannot be retrieved as well", ct)
				}
			}
			if err := t.storePolicy(retrieve); err != nil {
				return fail("%v", err)
			}
			p.Retrieve = retrieve
		}
	case constants.CredentialAcquisitionModeRetrieve:
		if c.SecretVault == nil {
			return fail("retrieve mode needs a secret_vault")
		}
		if c.readsSecretVault() {
			// The Server appraises and releases itself: the policy names the
			// Verifiers and the launch measurements, as for enrollment.
			if t.RATSModel != "" {
				return fail("rats_model does not apply to a secret_vault that this Server reads itself")
			}
			if len(p.Verifiers) == 0 {
				return fail("at least one Verifier must be configured")
			}
			for _, v := range p.Verifiers {
				if _, ok := c.Verifier[v]; !ok {
					return fail("Verifier %q is not configured", v)
				}
			}
			for _, m := range t.Measurements {
				b, err := decodeHex(m)
				if err != nil {
					return fail("measurement %q is not hex", m)
				}
				p.Measurements = append(p.Measurements, b)
			}
			if len(p.Measurements) == 0 && !p.AllowAnyMeasurement {
				return fail("measurements is required, unless allow_any_measurement is set")
			}
			for _, ct := range p.CredentialTypes {
				if !slices.Contains(constants.CredentialTypes(), ct) {
					return fail("Credential Type %q is not defined by TACRA", ct)
				}
			}
			if p.FreshnessKind != "" && p.FreshnessKind != constants.FreshnessKindPresentNonce {
				return fail("freshness_kind %q is not supported; this Server issues present-nonce Handles", p.FreshnessKind)
			}
			p.FreshnessKind = constants.FreshnessKindPresentNonce
			if err := t.storePolicy(p); err != nil {
				return fail("%v", err)
			}
			break
		}
		switch t.RATSModel {
		case "", constants.RATSModelBackgroundCheck:
			p.RATSModel = constants.RATSModelBackgroundCheck
		case constants.RATSModelPassport:
			p.RATSModel = constants.RATSModelPassport
			if len(p.Verifiers) == 0 {
				return fail("the Passport RATS model requires one or more Verifiers: the Server obtains the Attestation Results")
			}
			for _, v := range p.Verifiers {
				if _, ok := c.Verifier[v]; !ok {
					return fail("Verifier %q is not configured", v)
				}
			}
		default:
			return fail("rats_model %q is not %s or %s", t.RATSModel, constants.RATSModelPassport, constants.RATSModelBackgroundCheck)
		}
		for _, ct := range p.CredentialTypes {
			if !slices.Contains(constants.CredentialTypes(), ct) {
				return fail("Credential Type %q is not defined by TACRA", ct)
			}
		}
		if p.FreshnessKind != "" && p.FreshnessKind != constants.FreshnessKindPresentNonce {
			return fail("freshness_kind %q is not supported; the Secret Vault issues present-nonce Handles", p.FreshnessKind)
		}
		p.FreshnessKind = constants.FreshnessKindPresentNonce
	case "":
		return fail("mode is required: enroll or retrieve")
	default:
		return fail("mode %q is not %s or %s", p.Mode, constants.CredentialAcquisitionModeEnroll, constants.CredentialAcquisitionModeRetrieve)
	}
	expiresIn, err := parseDuration(t.ExpiresIn, 5*time.Minute)
	if err != nil {
		return fail("expires_in: %v", err)
	}
	if expiresIn < time.Minute {
		return fail("expires_in %s is below the minimum of %s that TACRA recommends for a Freshness Handle", inSeconds(expiresIn), inSeconds(time.Minute))
	}
	p.ExpiresIn = expiresIn
	if p.Retrieve != nil {
		p.Retrieve.ExpiresIn = expiresIn
	}
	return p, nil
}

// readsSecretVault reports whether the Secret Vault is of a kind that this
// Server reads itself.
func (c *Config) readsSecretVault() bool {
	if c.SecretVault == nil {
		return false
	}
	kind, ok := secretVaultKindNamed(c.SecretVault.SecretVaultKind)
	return ok && kind.Store()
}

// storePolicy fills what a policy in retrieve mode needs when this Server
// reads the Secret Vault itself: the path of the credential and the suites it
// seals under.
func (t *TargetConfig) storePolicy(p *Policy) error {
	if t.SecretPath == "" {
		return errors.New("secret_path is required")
	}
	p.SecretPath = t.SecretPath
	p.AcceptableCEKSuites = slices.Clone(t.AcceptableCEKSuites)
	if len(p.AcceptableCEKSuites) == 0 {
		p.AcceptableCEKSuites = []string{container.AcceptableMLKEM768P256, container.AcceptableDHKEMP256}
	}
	for _, suite := range p.AcceptableCEKSuites {
		if _, ok := container.SuiteOf(suite); !ok {
			return fmt.Errorf("acceptable_cek %q is not a suite of the hpke-base container", suite)
		}
	}
	return nil
}

// inSeconds writes a duration in seconds, the unit of the documents.
func inSeconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + "s"
}

func parseDuration(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s is not positive", s)
	}
	return d, nil
}
