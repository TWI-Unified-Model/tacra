package casserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TWI-Unified-Model/tacra/constants"
	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Acquirer is the Credential Acquisition System Server: the three TACRA
// calls, as the host of the plug-in forwards them. The refusals it returns are
// gRPC statuses that name the reason, as TACRA enumerates them: an invalid
// or unsupported Target, an unsupported Credential Type, a rejected
// Credential Hint, a Remote Attestation failure, a permission failure, or
// Server Unreachable.
type Acquirer struct {
	log       logrus.FieldLogger
	policies  map[string]*Policy
	evidence  []string
	sessions  *sessions
	verifiers map[string]verifierClient
	vault     secretVault
	store     secretStore // a Secret Vault that this Server reads itself, in place of vault
	authority credentialAuthority
	platform  *PlatformRule
}

// New builds the Acquirer from the configuration: it loads the keys of the
// Verifiers and the TLS material, and refuses a configuration that it does
// not support.
func New(c *Config, log logrus.FieldLogger) (*Acquirer, error) {
	modules, err := platformModules(c)
	if err != nil {
		return nil, fmt.Errorf("credential_acquisition: %w", err)
	}
	policies, err := c.validate(modules)
	if err != nil {
		return nil, err
	}
	maxAge, _ := parseDuration(c.EARMaxAge, 2*time.Minute)
	skew, _ := parseDuration(c.EARSkew, 5*time.Second)
	verifiers, err := newVerifiers(c, resultsWindow{maxAge: maxAge, skew: skew, now: time.Now}, modules)
	if err != nil {
		return nil, fmt.Errorf("credential_acquisition: %w", err)
	}
	vault, store, err := newSecretVault(c)
	if err != nil {
		return nil, fmt.Errorf("credential_acquisition: %w", err)
	}
	var rule *PlatformRule
	if c.PlatformRulePath != "" {
		if rule, err = loadPlatformRule(c.PlatformRulePath, modules); err != nil {
			return nil, fmt.Errorf("credential_acquisition: platform_rule_path: %w", err)
		}
	}
	a := newAcquirer(log, policies, c.AcceptableEvidence, verifiers, vault, time.Now)
	a.store = store
	if c.CredentialAuthority != nil {
		if a.authority, err = newCredentialAuthority(c.CredentialAuthority); err != nil {
			return nil, fmt.Errorf("credential_acquisition: credential_authority: %w", err)
		}
	}
	a.platform = rule
	for name, v := range verifiers {
		log.WithFields(logrus.Fields{
			"verifier": name,
			"kind":     v.Kind(),
			"provider": v.Provider(),
		}).Info("Attested credential acquisition configured for Verifier")
	}
	for name, p := range policies {
		log.WithFields(logrus.Fields{
			"target":    name,
			"mode":      p.Mode,
			"verifiers": strings.Join(p.Verifiers, ","),
		}).Info("Attested credential acquisition configured for Target")
	}
	return a, nil
}

func newAcquirer(log logrus.FieldLogger, policies map[string]*Policy, evidence []string, verifiers map[string]verifierClient, vault secretVault, now func() time.Time) *Acquirer {
	return &Acquirer{
		log:       log,
		policies:  policies,
		evidence:  evidence,
		sessions:  newSessions(now),
		verifiers: verifiers,
		vault:     vault,
	}
}

// Initiation is Initiate-Credential-Acquisition as the host forwards it.
// WorkloadID and ClientID name the Workload and the CAS Client as the host knows
// them: SPIRE Server passes the registration entry of the Workload and the ID
// of the Agent that attested it, and a host that does not tell its callers
// apart leaves both empty.
type Initiation struct {
	WorkloadID     string
	ClientID       string
	Target         string
	CredentialType constants.CredentialType
	CredentialHint string
}

// InitiationResult is what the Workload needs to produce its key and its
// Evidence.
type InitiationResult struct {
	Mode                    constants.CredentialAcquisitionMode
	FreshnessKind           constants.FreshnessKind
	Handle                  []byte
	ExpiresInSeconds        uint32 // the lifetime of the Handle, in seconds, as the API carries it
	AcceptableCSKAlgorithms []string
	AcceptableCEKSuites     []string
	AcceptableEvidence      []string
}

// Initiate validates the Target and the Credential Type, keeps the Credential
// Hint for the second call, and returns the Freshness Handle: minted here for
// a Target in enroll mode, by the Secret Vault for one in retrieve mode.
func (a *Acquirer) Initiate(ctx context.Context, in Initiation) (*InitiationResult, error) {
	p, err := a.policy(in.Target, "")
	if err != nil {
		return nil, err
	}
	// The policy for a Target in enroll mode may name Credential Types that
	// Retrieval releases.
	if p.Retrieve != nil && in.CredentialType != "" && slices.Contains(p.Retrieve.CredentialTypes, in.CredentialType) {
		p = p.Retrieve
	}
	if err := p.supportsCredentialType(in.CredentialType); err != nil {
		return nil, err
	}
	ss := session{
		kind:           constants.FreshnessKindPresentNonce,
		target:         in.Target,
		credentialType: in.CredentialType,
		hint:           in.CredentialHint,
		workloadID:     in.WorkloadID,
		clientID:       in.ClientID,
	}
	switch p.Mode {
	case constants.CredentialAcquisitionModeEnroll:
		ss.expires = a.sessions.now().Add(p.ExpiresIn)
		handle, err := a.sessions.mint(ss)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
		return &InitiationResult{
			Mode:                    constants.CredentialAcquisitionModeEnroll,
			FreshnessKind:           constants.FreshnessKindPresentNonce,
			Handle:                  handle,
			ExpiresInSeconds:        uint32(p.ExpiresIn / time.Second), //nolint:gosec // bounded by the configuration
			AcceptableCSKAlgorithms: slices.Clone(p.AcceptableCSKAlgorithms),
			AcceptableEvidence:      slices.Clone(a.evidence),
		}, nil
	case constants.CredentialAcquisitionModeRetrieve:
		if a.store != nil {
			// The Server reads the Secret Vault itself, so it originates the Handle.
			ss.expires = a.sessions.now().Add(p.ExpiresIn)
			handle, err := a.sessions.mint(ss)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "%v", err)
			}
			return &InitiationResult{
				Mode:                constants.CredentialAcquisitionModeRetrieve,
				FreshnessKind:       constants.FreshnessKindPresentNonce,
				Handle:              handle,
				ExpiresInSeconds:    uint32(p.ExpiresIn / time.Second), //nolint:gosec // bounded by the configuration
				AcceptableCEKSuites: slices.Clone(p.AcceptableCEKSuites),
				AcceptableEvidence:  slices.Clone(a.evidence),
			}, nil
		}
		if a.vault == nil {
			return nil, status.Error(codes.Unavailable, "no Secret Vault is configured")
		}
		vi, handle, err := a.vault.Initiate(ctx, in.Target, in.CredentialType, in.CredentialHint)
		if err != nil {
			return nil, vaultError(err)
		}
		switch {
		case vi.Mode != constants.CredentialAcquisitionModeRetrieve:
			return nil, status.Errorf(codes.Unavailable, "the Secret Vault answered mode %q for a Target in retrieve mode", vi.Mode)
		case vi.FreshnessKind != constants.FreshnessKindPresentNonce:
			return nil, status.Errorf(codes.Unavailable, "the Secret Vault answered Freshness Kind %q; this Server supports present-nonce", vi.FreshnessKind)
		case len(handle) < constants.PresentNonceHandleMinimumOctets || len(handle) > constants.PresentNonceHandleMaximumOctets:
			return nil, status.Errorf(codes.Unavailable, "the Secret Vault answered a Handle of %d octets; a present-nonce Handle has %d to %d octets",
				len(handle), constants.PresentNonceHandleMinimumOctets, constants.PresentNonceHandleMaximumOctets)
		case len(vi.AcceptableCEKSuites) == 0:
			return nil, status.Error(codes.Unavailable, "the Secret Vault answered no acceptable_cek")
		}
		expiresIn := p.ExpiresIn
		if vi.ExpiresInSeconds > 0 {
			expiresIn = time.Duration(vi.ExpiresInSeconds) * time.Second
		}
		ss.expires = a.sessions.now().Add(expiresIn)
		ss.ciphers = slices.Clone(vi.AcceptableCEKSuites)
		a.sessions.remember(handle, ss)
		return &InitiationResult{
			Mode:                constants.CredentialAcquisitionModeRetrieve,
			FreshnessKind:       constants.FreshnessKindPresentNonce,
			Handle:              handle,
			ExpiresInSeconds:    uint32(expiresIn / time.Second), //nolint:gosec // bounded by the answer of the Secret Vault
			AcceptableCEKSuites: vi.AcceptableCEKSuites,
			AcceptableEvidence:  slices.Clone(a.evidence),
		}, nil
	default:
		return nil, status.Errorf(codes.Internal, "the policy for Target %q names the mode %q; the allowed modes are %s and %s",
			p.Name, p.Mode, constants.CredentialAcquisitionModeEnroll, constants.CredentialAcquisitionModeRetrieve)
	}
}

// Enrollment is Enroll-Credential as the host forwards it.
type Enrollment struct {
	WorkloadID       string
	ClientID         string
	Target           string
	CredentialType   constants.CredentialType
	CredentialHint   string
	FreshnessKind    constants.FreshnessKind
	FreshnessElement []byte
	CSR              []byte
	Evidence         []byte
	EvidenceProfile  string
	BindingMethod    string
	BindingHash      string
}

// EnrollmentResult is what the Credential Authority mints from: the CSR,
// whose key the Evidence is bound to, and the Attestation Results.
type EnrollmentResult struct {
	CSR         *x509.CertificateRequest
	Verifier    string
	Family      string
	Measurement []byte
	IssuedAt    time.Time
	// Waived lists the platform rule waivers that were applied to admit the
	// Attestation Results. Each line names a requirement that the platform does
	// not meet and that the rule waives. It is kept for the record.
	Waived []string
	// CertificateName and CertificateValidity are what the policy for the
	// Target has the configured Credential Authority certify.
	CertificateName     string
	CertificateValidity time.Duration
}

// Enroll checks the binding parameters, the Evidence format, the CSR, the
// Handle of the exchange and the Attestation Results, and returns the CSR for
// which the Credential Authority mints the certificate of the Attester.
func (a *Acquirer) Enroll(ctx context.Context, in Enrollment) (*EnrollmentResult, error) {
	p, err := a.policy(in.Target, constants.CredentialAcquisitionModeEnroll)
	if err != nil {
		return nil, err
	}
	if err := checkBinding(in.BindingMethod, in.BindingHash); err != nil {
		return nil, err
	}
	profile, err := a.profile(in.EvidenceProfile)
	if err != nil {
		return nil, err
	}
	csr, err := parseCSR(in.CSR, p.AcceptableCSKAlgorithms)
	if err != nil {
		return nil, err
	}
	// The request is well formed: the single-use Handle is consumed only now.
	if _, err := a.consumeSession(in.FreshnessKind, in.FreshnessElement, in.Target, in.CredentialType, in.CredentialHint, in.WorkloadID, in.ClientID); err != nil {
		return nil, err
	}
	// The binding covers the list of CSK algorithms that the policy accepts
	// for the Target.
	bv := BindingValue(in.FreshnessElement, in.Target, in.CSR, p.AcceptableCSKAlgorithms)
	res, err := a.appraise(ctx, p, in.Evidence, profile, bv)
	if err != nil {
		return nil, err
	}
	// The Credential Type is checked after the attestation: a request that failed attestation is refused; one that
	// passed and asks for a Credential Type the policy does not support is refused also.
	if err := p.supportsCredentialType(in.CredentialType); err != nil {
		return nil, err
	}
	return &EnrollmentResult{
		CSR:         csr,
		Verifier:    res.Verifier,
		Family:      res.Family,
		Measurement: res.Measurement,
		IssuedAt:    res.IssuedAt,
		Waived:      res.waived,

		CertificateName:     p.CertificateName,
		CertificateValidity: p.CertificateValidity,
	}, nil
}

// Retrieval is Retrieve-Credential as the host forwards it.
type Retrieval struct {
	WorkloadID       string
	ClientID         string
	Target           string
	CredentialType   constants.CredentialType
	CredentialHint   string
	FreshnessKind    constants.FreshnessKind
	FreshnessElement []byte
	CEKPub           []byte
	Evidence         []byte
	EvidenceProfile  string
	BindingMethod    string
	BindingHash      string
}

// Retrieve checks the binding parameters, the Evidence format, CEKpub and
// the Handle of the exchange, and forwards the request to the Secret Vault,
// which appraises the Evidence, checks the binding of CEKpub and releases the
// credential sealed to it. The container comes back opaque.
func (a *Acquirer) Retrieve(ctx context.Context, in Retrieval) ([]byte, error) {
	// A Server without a Secret Vault supports no Target in retrieve mode, as
	// Validate refuses such a configuration; the guard comes first all the same.
	if a.vault == nil && a.store == nil {
		return nil, status.Error(codes.Unavailable, "no Secret Vault is configured")
	}
	p, err := a.policy(in.Target, constants.CredentialAcquisitionModeRetrieve)
	if err != nil {
		return nil, err
	}
	if err := checkBinding(in.BindingMethod, in.BindingHash); err != nil {
		return nil, err
	}
	profile, err := a.profile(in.EvidenceProfile)
	if err != nil {
		return nil, err
	}
	if len(in.CEKPub) == 0 {
		return nil, status.Error(codes.InvalidArgument, "CEKpub must be specified")
	}
	// The request is well formed: the single-use Handle is consumed only now.
	ss, err := a.consumeSession(in.FreshnessKind, in.FreshnessElement, in.Target, in.CredentialType, in.CredentialHint, in.WorkloadID, in.ClientID)
	if err != nil {
		return nil, err
	}
	if a.store != nil {
		return a.release(ctx, p, in, profile)
	}
	retrieval := &vaultRetrieval{
		FreshnessKind:  in.FreshnessKind,
		Target:         in.Target,
		CredentialType: in.CredentialType,
		Handle:         base64.RawURLEncoding.EncodeToString(in.FreshnessElement),
		CredentialHint: in.CredentialHint,
		CEKPub:         base64.RawURLEncoding.EncodeToString(in.CEKPub),
	}
	switch p.RATSModel {
	case constants.RATSModelPassport:
		// The Server asks the Verifier that the policy names and forwards the
		// Attestation Results; the Secret Vault verifies them under the keys it holds.
		// The binding covers the list of acceptable algorithms that the Secret
		// Vault answered at the initiation of this exchange.
		bv := BindingValue(in.FreshnessElement, in.Target, in.CEKPub, ss.ciphers)
		v, err := route(a.verifiers, in.Evidence, profile, p.Verifiers)
		if err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "%v", err)
		}
		results, err := v.Appraise(ctx, in.Evidence, profile, bv)
		switch {
		case errors.Is(err, ErrVerifierUnavailable):
			return nil, status.Errorf(codes.Unavailable, "%v", err)
		case err != nil:
			return nil, status.Errorf(codes.PermissionDenied, "remote attestation failed: %v", err)
		}
		// The Credential Type is checked after the Attestation Results, as in Enroll. In Background Check the
		// Secret Vault appraises and applies its own policy to the Credential Type, which this Server relays.
		if err := p.supportsCredentialType(in.CredentialType); err != nil {
			return nil, err
		}
		retrieval.EAR = results
	case constants.RATSModelBackgroundCheck:
		// The Server forwards the Evidence, and the Secret Vault asks the Verifier itself.
		retrieval.Evidence = base64.RawURLEncoding.EncodeToString(in.Evidence)
		retrieval.Profile = profile
	default:
		return nil, status.Errorf(codes.Internal, "the policy for Target %q names the RATS model %q; the allowed models are %s and %s",
			p.Name, p.RATSModel, constants.RATSModelPassport, constants.RATSModelBackgroundCheck)
	}
	container, err := a.vault.Retrieve(ctx, retrieval)
	if err != nil {
		return nil, vaultError(err)
	}
	return container, nil
}

func (a *Acquirer) policy(target string, mode constants.CredentialAcquisitionMode) (*Policy, error) {
	if target == "" {
		return nil, status.Error(codes.InvalidArgument, "Target must be specified")
	}
	p, ok := a.policies[target]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unsupported Target %q", target)
	}
	if mode == constants.CredentialAcquisitionModeRetrieve && p.Mode != mode && p.Retrieve != nil {
		return p.Retrieve, nil
	}
	if mode != "" && p.Mode != mode {
		// Enroll for a Target in retrieve mode, or Retrieve in enroll mode, is a
		// malformed request, not a permission failure
		return nil, status.Errorf(codes.InvalidArgument, "Target %q is in %s mode", target, p.Mode)
	}
	return p, nil
}

// supportsCredentialType checks a Credential Type against the policy: one that
// is not a Credential Type of TACRA is invalid; one the policy does not support
// for the Target is refused with Unimplemented, the gRPC code of a feature not
// supported in this service, and the response names the ones supported.
func (p *Policy) supportsCredentialType(credentialType constants.CredentialType) error {
	if credentialType == "" {
		return nil
	}
	if !slices.Contains(constants.CredentialTypes(), credentialType) {
		return status.Errorf(codes.InvalidArgument, "Credential Type %q is not defined by TACRA", credentialType)
	}
	if len(p.CredentialTypes) > 0 && !slices.Contains(p.CredentialTypes, credentialType) {
		return status.Errorf(codes.Unimplemented, "Credential Type %q is not supported for Target %q; supported: %s",
			credentialType, p.Name, joinCredentialTypes(p.CredentialTypes))
	}
	return nil
}

// joinCredentialTypes lists Credential Types for a message.
func joinCredentialTypes(types []constants.CredentialType) string {
	names := make([]string, 0, len(types))
	for _, t := range types {
		names = append(names, string(t))
	}
	return strings.Join(names, ", ")
}

func checkBinding(method, hash string) error {
	if method != constants.BindingMethod || hash != constants.BindingHash {
		return status.Errorf(codes.InvalidArgument, "binding %q with %q is not recognized; this Server accepts %s with %s",
			method, hash, constants.BindingMethod, constants.BindingHash)
	}
	return nil
}

func (a *Acquirer) consumeSession(kind constants.FreshnessKind, element []byte, target string, credentialType constants.CredentialType, hint, workloadID, clientID string) (session, error) {
	if kind != constants.FreshnessKindPresentNonce {
		return session{}, status.Errorf(codes.InvalidArgument, "Freshness Kind %q differs from %s, the kind named at initiation", kind, constants.FreshnessKindPresentNonce)
	}
	if len(element) < constants.PresentNonceHandleMinimumOctets || len(element) > constants.PresentNonceHandleMaximumOctets {
		return session{}, status.Errorf(codes.InvalidArgument, "the Handle has %d octets; a present-nonce Handle has %d to %d octets",
			len(element), constants.PresentNonceHandleMinimumOctets, constants.PresentNonceHandleMaximumOctets)
	}
	ss, err := a.sessions.consume(element, kind, target, credentialType, hint, workloadID, clientID)
	if err != nil {
		return session{}, status.Errorf(codes.InvalidArgument, "freshness: %v", err)
	}
	return ss, nil
}

func (a *Acquirer) profile(profile string) (string, error) {
	if profile == "" {
		return a.evidence[0], nil
	}
	if !slices.Contains(a.evidence, profile) {
		return "", status.Errorf(codes.InvalidArgument, "Evidence format %q is not accepted; accepted: %s", profile, strings.Join(a.evidence, ", "))
	}
	return profile, nil
}

// parseCSR parses the CSR, checks its proof of possession, and that its key
// and signature are of one of the acceptable CSK algorithms.
func parseCSR(der []byte, acceptable []string) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "malformed CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid CSR signature: %v", err)
	}
	pub, isECDSA := csr.PublicKey.(*ecdsa.PublicKey)
	for _, alg := range acceptable {
		switch alg {
		case constants.CSKAlgorithmECDSAP256:
			if isECDSA && pub.Curve == elliptic.P256() && csr.SignatureAlgorithm == x509.ECDSAWithSHA256 {
				return csr, nil
			}
		case constants.CSKAlgorithmECDSAP384:
			if isECDSA && pub.Curve == elliptic.P384() && csr.SignatureAlgorithm == x509.ECDSAWithSHA384 {
				return csr, nil
			}
		}
	}
	return nil, status.Errorf(codes.InvalidArgument, "the CSR key or signature is not one of the acceptable CSK algorithms: %s", strings.Join(acceptable, ", "))
}

// appraise sends the Evidence to the Verifier that the policy names for its
// media type or its provider, has that Verifier verify its Attestation
// Results against the binding value, and applies the platform rule.
func (a *Acquirer) appraise(ctx context.Context, p *Policy, evidence []byte, profile string, bindingValue []byte) (*attestationResults, error) {
	v, err := route(a.verifiers, evidence, profile, p.Verifiers)
	if err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "%v", err)
	}
	results, err := v.Appraise(ctx, evidence, profile, bindingValue)
	switch {
	case errors.Is(err, ErrVerifierUnavailable):
		return nil, status.Errorf(codes.Unavailable, "%v", err)
	case err != nil:
		return nil, status.Errorf(codes.PermissionDenied, "remote attestation failed: %v", err)
	}
	name := v.Name()
	res, err := v.Verify(results, bindingValue)
	if err != nil {
		a.log.WithError(err).WithField("verifier", name).Warn("Attestation Results refused")
		return nil, status.Errorf(codes.PermissionDenied, "remote attestation failed: %v", err)
	}
	if !p.AllowAnyMeasurement && !slices.ContainsFunc(p.Measurements, func(m []byte) bool { return bytes.Equal(m, res.Measurement) }) {
		return nil, status.Errorf(codes.PermissionDenied, "remote attestation failed: the launch measurement is not admitted for Target %q: %x", p.Name, res.Measurement)
	}
	if a.platform != nil {
		waived, err := a.platform.Check(res)
		if err != nil {
			a.log.WithError(err).WithField("verifier", name).Warn("Attestation Results refused by the platform rule")
			return nil, status.Errorf(codes.PermissionDenied, "remote attestation failed: %v", err)
		}
		res.waived = waived
		for _, w := range waived {
			a.log.WithField("verifier", name).WithField("waiver", w).Warn("Attestation Results admitted under a waiver of the platform rule")
		}
	} else if c, ok := res.Claims.(claimsWithoutRule); ok {
		// A platform rule is not configured. Some families refuse a guest even
		// then: SEV-SNP refuses a guest whose policy allows debugging, for
		// example. The claims of such a family say whether they are refused.
		if err := c.refusedWithoutRule(); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "remote attestation failed: %v", err)
		}
	}
	return res, nil
}

// vaultError turns a refusal of the Secret Vault into the status the Workload
// sees: the gRPC code of the HTTP status of the refusal, with the reason the
// Secret Vault gives.
func vaultError(err error) error {
	if refusal, ok := errors.AsType[*vaultRefusal](err); ok {
		code := codes.Unavailable
		switch refusal.Status {
		case http.StatusBadRequest, http.StatusUnsupportedMediaType:
			code = codes.InvalidArgument
		case http.StatusForbidden:
			code = codes.PermissionDenied
		case http.StatusUnprocessableEntity:
			code = codes.Unimplemented // a Credential Type that the Secret Vault does not support for the Target
		case http.StatusNotFound:
			code = codes.NotFound
		case http.StatusTooManyRequests:
			code = codes.ResourceExhausted
		}
		return status.Errorf(code, "%v", refusal)
	}
	return status.Errorf(codes.Unavailable, "%v", err)
}
