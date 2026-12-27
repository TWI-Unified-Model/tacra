package cai

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/TWI-Unified-Model/tacra/constants"
	"github.com/TWI-Unified-Model/tacra/container"
	caapiv1 "github.com/TWI-Unified-Model/tacra/gen/go/caapi/v1"
	"github.com/TWI-Unified-Model/tacra/platform"
	"github.com/TWI-Unified-Model/tacra/platform/sim"
)

const testTarget = "https://server.example"

// testCertificate is the credential that fakeCAAPI issues.
const testCertificate = "a certificate"

var (
	testHandle      = bytes.Repeat([]byte{0x0c}, 32)
	testMeasurement = sha256.Sum256([]byte("a measured program"))
)

type fakeCAAPI struct {
	init     func(context.Context, *caapiv1.InitiateCredentialAcquistionRequest) (*caapiv1.InitiateCredentialAcquisitionResponse, error)
	enroll   func(context.Context, *caapiv1.EnrollCredentialRequest) (*caapiv1.EnrollCredentialResponse, error)
	retrieve func(context.Context, *caapiv1.RetrieveCredentialRequest) (*caapiv1.RetrieveCredentialResponse, error)
}

func (f *fakeCAAPI) InitiateRemoteAttestation(ctx context.Context, in *caapiv1.InitiateCredentialAcquistionRequest, _ ...grpc.CallOption) (*caapiv1.InitiateCredentialAcquisitionResponse, error) {
	if f.init != nil {
		return f.init(ctx, in)
	}
	return nil, status.Error(codes.Unimplemented, "init")
}

func (f *fakeCAAPI) EnrollCredential(ctx context.Context, in *caapiv1.EnrollCredentialRequest, _ ...grpc.CallOption) (*caapiv1.EnrollCredentialResponse, error) {
	if f.enroll != nil {
		return f.enroll(ctx, in)
	}
	return nil, status.Error(codes.Unimplemented, "enroll")
}

func (f *fakeCAAPI) RetrieveCredential(ctx context.Context, in *caapiv1.RetrieveCredentialRequest, _ ...grpc.CallOption) (*caapiv1.RetrieveCredentialResponse, error) {
	if f.retrieve != nil {
		return f.retrieve(ctx, in)
	}
	return nil, status.Error(codes.Unimplemented, "retrieve")
}

func newTestCAI(t *testing.T, fake *fakeCAAPI) (*Client, *sim.Simulated) {
	t.Helper()
	p, err := sim.NewSimulated(sim.WithMeasurement(testMeasurement[:]))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(p, fake)
	if err != nil {
		t.Fatal(err)
	}
	return c, p
}

// limitedPlugin is a Platform Plug-in that supports only some of the
// algorithms that the simulated platform supports: for any other algorithm
// it returns the same error as a plug-in that does not support the algorithm.
type limitedPlugin struct {
	platform.Plugin
	cskAlgorithms []platform.SigningAlgorithm
	cekAlgorithms []platform.EncryptionAlgorithm
}

func (p limitedPlugin) GenerateCSK(alg platform.SigningAlgorithm) (*platform.KeyPair, error) {
	if !slices.Contains(p.cskAlgorithms, alg) {
		return nil, fmt.Errorf("%w: %d", platform.ErrUnsupportedSigningAlgorithm, alg)
	}
	return p.Plugin.GenerateCSK(alg)
}

func (p limitedPlugin) GenerateCEK(alg platform.EncryptionAlgorithm) (*platform.KeyPair, error) {
	if !slices.Contains(p.cekAlgorithms, alg) {
		return nil, fmt.Errorf("%w: %d", platform.ErrUnsupportedEncryptionAlgorithm, alg)
	}
	return p.Plugin.GenerateCEK(alg)
}

// newLimitedCAI returns a CAI whose Platform Plug-in is the simulated
// platform, limited to the given algorithms.
func newLimitedCAI(t *testing.T, fake *fakeCAAPI, cskAlgorithms []platform.SigningAlgorithm, cekAlgorithms []platform.EncryptionAlgorithm) (*Client, *sim.Simulated) {
	t.Helper()
	p, err := sim.NewSimulated(sim.WithMeasurement(testMeasurement[:]))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(limitedPlugin{Plugin: p, cskAlgorithms: cskAlgorithms, cekAlgorithms: cekAlgorithms}, fake)
	if err != nil {
		t.Fatal(err)
	}
	return c, p
}

// initiation answers Initiate-Credential-Acquisition with the given mode, the
// Freshness Kind present-nonce and the given list of acceptable algorithms.
func initiation(mode Mode, ciphers ...string) func(context.Context, *caapiv1.InitiateCredentialAcquistionRequest) (*caapiv1.InitiateCredentialAcquisitionResponse, error) {
	return func(context.Context, *caapiv1.InitiateCredentialAcquistionRequest) (*caapiv1.InitiateCredentialAcquisitionResponse, error) {
		return &caapiv1.InitiateCredentialAcquisitionResponse{Mode: mode, FreshnessKind: FreshnessPresentNonce, FreshnessHandle: testHandle, Ciphers: ciphers}, nil
	}
}

// boundNonce verifies the Evidence under the Attestation Key of the plug-in
// and returns the nonce of the token, which is the binding value.
func boundNonce(t *testing.T, p *sim.Simulated, evidence []byte) []byte {
	t.Helper()
	claims, err := sim.VerifyEvidence(evidence, p.AttestationPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := claims.GetNonce()
	if err != nil {
		t.Fatal(err)
	}
	return nonce
}

// seal is the Secret Vault of the tests: it seals one item to CEKpub of the
// request, under the associated data that the request names.
func seal(t *testing.T, in *caapiv1.RetrieveCredentialRequest, credential []byte, change func(*container.AAD, *container.Content)) []byte {
	t.Helper()
	notExportable := false
	aad := container.AAD{GroupID: "group", Target: container.B64(in.GetTarget()), Handle: in.GetFreshnessElement(), CredentialHint: in.GetCredentialHint()}
	content := container.Content{
		CredentialItems: []container.Item{{
			Type:       "jwt",
			Value:      base64.RawURLEncoding.EncodeToString(credential),
			Purpose:    []string{"authenticate"},
			Algorithm:  "ES256",
			Exportable: &notExportable,
		}},
		Metadata: map[string]any{"validity_seconds": 3600},
	}
	if change != nil {
		change(&aad, &content)
	}
	sealed, err := container.Seal(in.GetCekPub(), aad, content)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAcquireCredentialRetrieve(t *testing.T) {
	for _, tt := range []struct {
		name    string
		ciphers []string
	}{
		{name: "a list of one algorithm", ciphers: []string{container.AcceptableDHKEMP256}},
		{name: "a list of two algorithms", ciphers: []string{container.AcceptableMLKEM768P256, container.AcceptableDHKEMP256}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var p *sim.Simulated
			fake := &fakeCAAPI{init: initiation(ModeRetrieve, tt.ciphers...)}
			fake.retrieve = func(_ context.Context, in *caapiv1.RetrieveCredentialRequest) (*caapiv1.RetrieveCredentialResponse, error) {
				if in.GetTarget() != testTarget || in.GetCredentialType() != CredentialTypeJWT || in.GetCredentialHint() != "hint" {
					t.Fatalf("request names %q, %v, %q", in.GetTarget(), in.GetCredentialType(), in.GetCredentialHint())
				}
				if in.GetFreshnessKind() != FreshnessPresentNonce || !bytes.Equal(in.GetFreshnessElement(), testHandle) {
					t.Fatal("the request does not carry the Freshness Kind and the Handle as the freshness element")
				}
				if in.GetEvidenceProfile() != sim.MediaTypePSAToken {
					t.Fatalf("Evidence media type %q", in.GetEvidenceProfile())
				}
				expected := platform.BindingValue(testHandle, testTarget, in.GetCekPub(), tt.ciphers)
				if !bytes.Equal(boundNonce(t, p, in.GetEvidence()), expected[:]) {
					t.Fatal("the Evidence does not bind the Handle, the Target, CEKpub of the request and the list of acceptable algorithms")
				}
				return &caapiv1.RetrieveCredentialResponse{WrappedCredential: seal(t, in, []byte("header.payload.signature"), nil)}, nil
			}
			var c *Client
			c, p = newTestCAI(t, fake)

			cred, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeJWT, "hint")
			if err != nil {
				t.Fatal(err)
			}
			if cred.Type != CredentialTypeJWT || string(cred.Document) != "header.payload.signature" || cred.PrivateKey != nil {
				t.Fatalf("credential %+v", cred)
			}
		})
	}
}

func TestAcquireCredentialRetrieveRefusals(t *testing.T) {
	exportable := true
	for _, tt := range []struct {
		name     string
		answer   func(*testing.T, *caapiv1.RetrieveCredentialRequest) []byte
		expected error
	}{
		{
			name: "a container for another Target", expected: ErrUnwrap,
			answer: func(t *testing.T, in *caapiv1.RetrieveCredentialRequest) []byte {
				return seal(t, in, []byte("secret"), func(aad *container.AAD, _ *container.Content) { aad.Target = container.B64("https://other.example") })
			},
		},
		{
			name: "a container for another freshness element", expected: ErrUnwrap,
			answer: func(t *testing.T, in *caapiv1.RetrieveCredentialRequest) []byte {
				return seal(t, in, []byte("secret"), func(aad *container.AAD, _ *container.Content) { aad.Handle = bytes.Repeat([]byte{0x01}, 32) })
			},
		},
		{
			name: "an item that may leave the TEE", expected: ErrUnwrap,
			answer: func(t *testing.T, in *caapiv1.RetrieveCredentialRequest) []byte {
				return seal(t, in, []byte("secret"), func(_ *container.AAD, content *container.Content) {
					content.CredentialItems[0].Exportable = &exportable
				})
			},
		},
		{
			name: "a validity longer than the CAI accepts", expected: ErrUnwrap,
			answer: func(t *testing.T, in *caapiv1.RetrieveCredentialRequest) []byte {
				return seal(t, in, []byte("secret"), func(_ *container.AAD, content *container.Content) {
					content.Metadata["validity_seconds"] = MaxValiditySeconds + 1
				})
			},
		},
		{
			name: "no item", expected: ErrEmptyCredential,
			answer: func(t *testing.T, in *caapiv1.RetrieveCredentialRequest) []byte {
				return seal(t, in, nil, func(_ *container.AAD, content *container.Content) { content.CredentialItems = nil })
			},
		},
		{
			name: "octets that are not a valid container", expected: ErrUnwrap,
			answer: func(*testing.T, *caapiv1.RetrieveCredentialRequest) []byte { return []byte("not a container") },
		},
		{
			name: "no container", expected: ErrEmptyCredential,
			answer: func(*testing.T, *caapiv1.RetrieveCredentialRequest) []byte { return nil },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeCAAPI{init: initiation(ModeRetrieve, container.AcceptableDHKEMP256)}
			fake.retrieve = func(_ context.Context, in *caapiv1.RetrieveCredentialRequest) (*caapiv1.RetrieveCredentialResponse, error) {
				return &caapiv1.RetrieveCredentialResponse{WrappedCredential: tt.answer(t, in)}, nil
			}
			c, _ := newTestCAI(t, fake)
			if _, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeJWT, ""); !errors.Is(err, tt.expected) {
				t.Fatalf("got %v, expected %v", err, tt.expected)
			}
		})
	}
}

func TestAcquireCredentialEnroll(t *testing.T) {
	for _, tt := range []struct {
		name string
		hint string
	}{
		{name: "with a Credential Hint", hint: "payments"},
		{name: "without a Credential Hint"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var p *sim.Simulated
			var requested *x509.CertificateRequest
			fake := &fakeCAAPI{init: initiation(ModeEnroll, constants.CSKAlgorithmECDSAP256)}
			fake.enroll = func(_ context.Context, in *caapiv1.EnrollCredentialRequest) (*caapiv1.EnrollCredentialResponse, error) {
				csr, err := x509.ParseCertificateRequest(in.GetCsr())
				if err != nil {
					t.Fatal(err)
				}
				if err := csr.CheckSignature(); err != nil {
					t.Fatalf("the CSR does not prove possession of its key: %v", err)
				}
				requested = csr
				if in.GetFreshnessKind() != FreshnessPresentNonce || !bytes.Equal(in.GetFreshnessElement(), testHandle) || in.GetEvidenceProfile() != sim.MediaTypePSAToken {
					t.Fatal("the request does not carry the Freshness Kind, the freshness element and the media type of the Evidence")
				}
				if in.GetCredentialHint() != tt.hint {
					t.Fatalf("Credential Hint %q", in.GetCredentialHint())
				}
				expected := platform.BindingValue(testHandle, testTarget, in.GetCsr(), []string{constants.CSKAlgorithmECDSAP256})
				if !bytes.Equal(boundNonce(t, p, in.GetEvidence()), expected[:]) {
					t.Fatal("the Evidence does not bind the Handle, the Target, the CSR of the request and the list of acceptable algorithms")
				}
				return &caapiv1.EnrollCredentialResponse{PlaintextCredential: []byte(testCertificate)}, nil
			}
			var c *Client
			c, p = newTestCAI(t, fake)

			cred, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeX509, tt.hint)
			if err != nil {
				t.Fatal(err)
			}
			if cred.Type != CredentialTypeX509 || string(cred.Document) != testCertificate || cred.PrivateKey == nil {
				t.Fatalf("credential %+v", cred)
			}
			// The CSR carries the key of the credential and names nothing but the Credential Hint.
			requestedKey, err := x509.MarshalPKIXPublicKey(requested.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			returnedKey, err := x509.MarshalPKIXPublicKey(cred.PrivateKey.Public())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(requestedKey, returnedKey) {
				t.Fatal("the CSR does not carry the public key of the CSK that the CAI returned")
			}
			if requested.Subject.CommonName != tt.hint || len(requested.DNSNames)+len(requested.URIs)+len(requested.IPAddresses)+len(requested.EmailAddresses) != 0 {
				t.Fatalf("the CSR names %q and %d alternative names", requested.Subject.CommonName, len(requested.DNSNames)+len(requested.URIs))
			}
		})
	}
}

// The CAI generates the CSK for the first algorithm on the list that the
// Platform Plug-in supports, and the Evidence binds the list as the CAS
// returned it.
func TestAcquireCredentialEnrollChoosesTheFirstSupportedAlgorithm(t *testing.T) {
	p256, p384 := constants.CSKAlgorithmECDSAP256, constants.CSKAlgorithmECDSAP384
	both := []platform.SigningAlgorithm{platform.SigningAlgorithmECDSAP256, platform.SigningAlgorithmECDSAP384}
	for _, tt := range []struct {
		name      string
		ciphers   []string
		supported []platform.SigningAlgorithm
		curve     elliptic.Curve
		signature x509.SignatureAlgorithm
	}{
		{name: "the first algorithm on the list", ciphers: []string{p384, p256}, supported: both, curve: elliptic.P384(), signature: x509.ECDSAWithSHA384},
		{name: "the same algorithms in the other order", ciphers: []string{p256, p384}, supported: both, curve: elliptic.P256(), signature: x509.ECDSAWithSHA256},
		{name: "a name that the CAI does not know comes first", ciphers: []string{"a name that the CAI does not know", p384, p256}, supported: both,
			curve: elliptic.P384(), signature: x509.ECDSAWithSHA384},
		{name: "an algorithm that the Platform Plug-in does not support comes first", ciphers: []string{p384, p256},
			supported: []platform.SigningAlgorithm{platform.SigningAlgorithmECDSAP256}, curve: elliptic.P256(), signature: x509.ECDSAWithSHA256},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var p *sim.Simulated
			var requested *x509.CertificateRequest
			fake := &fakeCAAPI{init: initiation(ModeEnroll, tt.ciphers...)}
			fake.enroll = func(_ context.Context, in *caapiv1.EnrollCredentialRequest) (*caapiv1.EnrollCredentialResponse, error) {
				csr, err := x509.ParseCertificateRequest(in.GetCsr())
				if err != nil {
					t.Fatal(err)
				}
				requested = csr
				expected := platform.BindingValue(testHandle, testTarget, in.GetCsr(), tt.ciphers)
				if !bytes.Equal(boundNonce(t, p, in.GetEvidence()), expected[:]) {
					t.Fatal("the Evidence does not bind the list of acceptable algorithms as the CAS returned it")
				}
				return &caapiv1.EnrollCredentialResponse{PlaintextCredential: []byte(testCertificate)}, nil
			}
			var c *Client
			c, p = newLimitedCAI(t, fake, tt.supported, nil)
			if _, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeX509, ""); err != nil {
				t.Fatal(err)
			}
			key, ok := requested.PublicKey.(*ecdsa.PublicKey)
			if !ok || key.Curve != tt.curve {
				t.Fatalf("CSR key %T, expected ECDSA %s", requested.PublicKey, tt.curve.Params().Name)
			}
			if requested.SignatureAlgorithm != tt.signature {
				t.Fatalf("CSR signature %v, expected %v", requested.SignatureAlgorithm, tt.signature)
			}
		})
	}
}

// The CAI generates the CEK for the first algorithm on the list that the
// Platform Plug-in supports, and the Evidence binds the list as the CAS
// returned it.
func TestAcquireCredentialRetrieveChoosesTheFirstSupportedAlgorithm(t *testing.T) {
	hybrid, p256 := container.AcceptableMLKEM768P256, container.AcceptableDHKEMP256
	both := []platform.EncryptionAlgorithm{platform.EncryptionAlgorithmMLKEM768P256, platform.EncryptionAlgorithmECDHP256}
	for _, tt := range []struct {
		name      string
		ciphers   []string
		supported []platform.EncryptionAlgorithm
		suite     container.Suite
	}{
		{name: "the first algorithm on the list", ciphers: []string{hybrid, p256}, supported: both, suite: container.SuiteMLKEM768P256},
		{name: "the same algorithms in the other order", ciphers: []string{p256, hybrid}, supported: both, suite: container.SuiteDHKEMP256},
		{name: "a name that the CAI does not know comes first", ciphers: []string{"a name that the CAI does not know", hybrid, p256}, supported: both,
			suite: container.SuiteMLKEM768P256},
		{name: "an algorithm that the Platform Plug-in does not support comes first", ciphers: []string{hybrid, p256},
			supported: []platform.EncryptionAlgorithm{platform.EncryptionAlgorithmECDHP256}, suite: container.SuiteDHKEMP256},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var p *sim.Simulated
			fake := &fakeCAAPI{init: initiation(ModeRetrieve, tt.ciphers...)}
			fake.retrieve = func(_ context.Context, in *caapiv1.RetrieveCredentialRequest) (*caapiv1.RetrieveCredentialResponse, error) {
				suite, err := container.SuiteOfCEKPub(in.GetCekPub())
				if err != nil {
					t.Fatal(err)
				}
				if suite != tt.suite {
					t.Fatalf("CEKpub is of the suite %s, expected %s", suite.KEM, tt.suite.KEM)
				}
				expected := platform.BindingValue(testHandle, testTarget, in.GetCekPub(), tt.ciphers)
				if !bytes.Equal(boundNonce(t, p, in.GetEvidence()), expected[:]) {
					t.Fatal("the Evidence does not bind the list of acceptable algorithms as the CAS returned it")
				}
				return &caapiv1.RetrieveCredentialResponse{WrappedCredential: seal(t, in, []byte("secret"), nil)}, nil
			}
			var c *Client
			c, p = newLimitedCAI(t, fake, nil, tt.supported)
			cred, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeAPIKey, "")
			if err != nil || string(cred.Document) != "secret" {
				t.Fatalf("credential %+v, %v", cred, err)
			}
		})
	}
}

// The CAI does not continue an exchange whose list does not name any
// algorithm that the Platform Plug-in supports.
func TestAcquireCredentialWithoutASupportedAlgorithm(t *testing.T) {
	for _, tt := range []struct {
		name         string
		mode         Mode
		ciphers      []string
		supportedCSK []platform.SigningAlgorithm
		supportedCEK []platform.EncryptionAlgorithm
		expected     error
	}{
		{name: "Enrollment with an empty list", mode: ModeEnroll, expected: ErrMissingCiphers},
		{name: "Retrieval with an empty list", mode: ModeRetrieve, expected: ErrMissingCiphers},
		{name: "Enrollment with a name that the CAI does not know", mode: ModeEnroll, ciphers: []string{"a name that the CAI does not know"},
			supportedCSK: []platform.SigningAlgorithm{platform.SigningAlgorithmECDSAP256}, expected: ErrUnsupportedCiphers},
		{name: "Enrollment with the CEK algorithms", mode: ModeEnroll, ciphers: []string{container.AcceptableMLKEM768P256, container.AcceptableDHKEMP256},
			supportedCSK: []platform.SigningAlgorithm{platform.SigningAlgorithmECDSAP256}, expected: ErrUnsupportedCiphers},
		{name: "Retrieval with the CSK algorithms", mode: ModeRetrieve, ciphers: []string{constants.CSKAlgorithmECDSAP256, constants.CSKAlgorithmECDSAP384},
			supportedCEK: []platform.EncryptionAlgorithm{platform.EncryptionAlgorithmECDHP256}, expected: ErrUnsupportedCiphers},
		{name: "Enrollment with an algorithm that the Platform Plug-in does not support", mode: ModeEnroll, ciphers: []string{constants.CSKAlgorithmECDSAP384},
			supportedCSK: []platform.SigningAlgorithm{platform.SigningAlgorithmECDSAP256}, expected: ErrUnsupportedCiphers},
		{name: "Retrieval with an algorithm that the Platform Plug-in does not support", mode: ModeRetrieve, ciphers: []string{container.AcceptableMLKEM768P256},
			supportedCEK: []platform.EncryptionAlgorithm{platform.EncryptionAlgorithmECDHP256}, expected: ErrUnsupportedCiphers},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeCAAPI{init: initiation(tt.mode, tt.ciphers...)}
			fake.enroll = func(context.Context, *caapiv1.EnrollCredentialRequest) (*caapiv1.EnrollCredentialResponse, error) {
				t.Fatal("the CAI continued the exchange with Enroll-Credential")
				return nil, nil
			}
			fake.retrieve = func(context.Context, *caapiv1.RetrieveCredentialRequest) (*caapiv1.RetrieveCredentialResponse, error) {
				t.Fatal("the CAI continued the exchange with Retrieve-Credential")
				return nil, nil
			}
			c, _ := newLimitedCAI(t, fake, tt.supportedCSK, tt.supportedCEK)
			if _, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeX509, ""); !errors.Is(err, tt.expected) {
				t.Fatalf("got %v, expected %v", err, tt.expected)
			}
		})
	}
}

func TestAcquireCredentialWithoutAMode(t *testing.T) {
	c, _ := newTestCAI(t, &fakeCAAPI{init: initiation(ModeUnspecified, constants.CSKAlgorithmECDSAP256)})
	if _, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeX509, ""); !errors.Is(err, ErrUnsupportedMode) {
		t.Fatalf("got %v, expected %v", err, ErrUnsupportedMode)
	}
}

func TestAcquireCredentialValidation(t *testing.T) {
	c, p := newTestCAI(t, &fakeCAAPI{})
	if _, err := c.AcquireCredential(context.Background(), "", CredentialTypeX509, ""); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("got %v, expected ErrInvalidTarget", err)
	}
	if _, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeUnspecified, ""); !errors.Is(err, ErrInvalidCredentialType) {
		t.Fatalf("got %v, expected ErrInvalidCredentialType", err)
	}
	var none *Client
	if _, err := none.AcquireCredential(context.Background(), testTarget, CredentialTypeX509, ""); !errors.Is(err, ErrNilClient) {
		t.Fatalf("got %v, expected ErrNilClient", err)
	}
	if _, err := New(nil, &fakeCAAPI{}); !errors.Is(err, ErrNilPlugin) {
		t.Fatalf("got %v, expected ErrNilPlugin", err)
	}
	if _, err := New(p, nil); !errors.Is(err, ErrNilCAAPI) {
		t.Fatalf("got %v, expected ErrNilCAAPI", err)
	}
}

func TestAcquireCredentialCASError(t *testing.T) {
	var hint string
	fake := &fakeCAAPI{init: func(_ context.Context, in *caapiv1.InitiateCredentialAcquistionRequest) (*caapiv1.InitiateCredentialAcquisitionResponse, error) {
		hint = in.GetCredentialHint()
		return nil, status.Error(codes.PermissionDenied, "the Target is not supported")
	}}
	c, _ := newTestCAI(t, fake)
	_, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeX509, "payments")
	var failure *Error
	if !errors.As(err, &failure) || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("got %v, expected a CAAPI error with the code PermissionDenied", err)
	}
	if hint != "payments" {
		t.Fatalf("Initiate-Credential-Acquisition carried the Credential Hint %q", hint)
	}
}

func TestAcquireCredentialFreshness(t *testing.T) {
	for _, tt := range []struct {
		name     string
		kind     FreshnessKind
		handle   []byte
		expected error
		element  func(*sim.Simulated, *caapiv1.RetrieveCredentialRequest) bool
	}{
		{name: "present-nonce", kind: FreshnessPresentNonce, handle: testHandle, element: func(_ *sim.Simulated, in *caapiv1.RetrieveCredentialRequest) bool {
			return bytes.Equal(in.GetFreshnessElement(), testHandle)
		}},
		{name: "present-epoch", kind: FreshnessPresentEpoch, handle: testHandle, element: func(_ *sim.Simulated, in *caapiv1.RetrieveCredentialRequest) bool {
			return bytes.Equal(in.GetFreshnessElement(), testHandle)
		}},
		{name: "absent-epoch", kind: FreshnessAbsentEpoch, element: func(p *sim.Simulated, in *caapiv1.RetrieveCredentialRequest) bool {
			return bytes.Equal(in.GetFreshnessElement(), p.LocalEpoch())
		}},
		{name: "absent-timestamp", kind: FreshnessAbsentTimestamp, element: func(_ *sim.Simulated, in *caapiv1.RetrieveCredentialRequest) bool {
			return len(in.GetFreshnessElement()) == platform.TimestampElementSize
		}},
		{name: "absent-none", kind: FreshnessAbsentNone, element: func(_ *sim.Simulated, in *caapiv1.RetrieveCredentialRequest) bool {
			return len(in.GetFreshnessElement()) == 0
		}},
		{name: "present-nonce without a Handle", kind: FreshnessPresentNonce, expected: ErrInvalidFreshnessHandle},
		{name: "present-nonce with a Handle of 7 octets", kind: FreshnessPresentNonce, handle: make([]byte, 7), expected: ErrInvalidFreshnessHandle},
		{name: "absent-none with a Handle", kind: FreshnessAbsentNone, handle: testHandle, expected: ErrUnexpectedFreshnessHandle},
		{name: "absent-epoch with a Handle", kind: FreshnessAbsentEpoch, handle: testHandle, expected: ErrUnexpectedFreshnessHandle},
		{name: "no Freshness Kind", kind: FreshnessUnspecified, expected: ErrUnsupportedFreshnessKind},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var p *sim.Simulated
			fake := &fakeCAAPI{init: func(context.Context, *caapiv1.InitiateCredentialAcquistionRequest) (*caapiv1.InitiateCredentialAcquisitionResponse, error) {
				return &caapiv1.InitiateCredentialAcquisitionResponse{Mode: ModeRetrieve, FreshnessKind: tt.kind, FreshnessHandle: tt.handle, Ciphers: []string{container.AcceptableDHKEMP256}}, nil
			}}
			fake.retrieve = func(_ context.Context, in *caapiv1.RetrieveCredentialRequest) (*caapiv1.RetrieveCredentialResponse, error) {
				if in.GetFreshnessKind() != tt.kind || !tt.element(p, in) {
					t.Fatalf("the request carries the Freshness Kind %v and a freshness element of %d octets", in.GetFreshnessKind(), len(in.GetFreshnessElement()))
				}
				expected := platform.BindingValue(in.GetFreshnessElement(), testTarget, in.GetCekPub(), []string{container.AcceptableDHKEMP256})
				if !bytes.Equal(boundNonce(t, p, in.GetEvidence()), expected[:]) {
					t.Fatal("the Evidence does not bind the freshness element that the request carries")
				}
				return &caapiv1.RetrieveCredentialResponse{WrappedCredential: seal(t, in, []byte("secret"), nil)}, nil
			}
			var c *Client
			c, p = newTestCAI(t, fake)
			cred, err := c.AcquireCredential(context.Background(), testTarget, CredentialTypeAPIKey, "")
			if tt.expected != nil {
				if !errors.Is(err, tt.expected) {
					t.Fatalf("got %v, expected %v", err, tt.expected)
				}
				return
			}
			if err != nil || string(cred.Document) != "secret" {
				t.Fatalf("credential %+v, %v", cred, err)
			}
		})
	}
}
