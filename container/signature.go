package container

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/TWI-Unified-Model/tacra/constants"
)

// The signature of the Secret Vault over the container: the label of its
// input, and the mandatory algorithm, named as the IANA registry of JSON Web
// Signature and Encryption Algorithms names it.
const (
	signatureLabel = "tacra container-sig v1"

	// SignatureES256 is ECDSA with the curve P-256 and SHA-256. The signature
	// is R || S, each of 32 octets (RFC 7518, Section 3.4).
	SignatureES256 = "ES256"

	es256Octets = 64
)

// formatPKCS8 is the format of an item that carries a private key.
const formatPKCS8 = "pkcs8"

// Refusals that concern the signature of the Secret Vault.
var (
	ErrSignatureRequired     = errors.New("container: the Attester holds Secret Vault verification material, and the container does not carry a signature")
	ErrSignatureAlgorithm    = errors.New("container: the signature algorithm of the container is not one that this Attester supports")
	ErrCertificateChain      = errors.New("container: the certificate chain of the container does not validate to a trust anchor of this Attester as the certificate of a Secret Vault")
	ErrSecretUnauthenticated = errors.New("container: an item carries a secret, and the Attester does not hold Secret Vault verification material")
)

// Signature is the signature member of the container: the name of the
// algorithm, the signature, and what identifies the verification key, the kid
// of a configured key or a certificate chain with the leaf certificate first.
type Signature struct {
	Alg string `json:"alg"`
	Sig B64    `json:"sig"`
	Kid string `json:"kid,omitempty"`
	X5c []B64  `json:"x5c,omitempty"`
}

// VerificationKey is a public key of a Secret Vault that the Attester holds,
// with the kid that names it.
type VerificationKey struct {
	Kid string
	Key *ecdsa.PublicKey
}

// VerificationMaterial is the Secret Vault verification material that the
// Attester holds for a Target: public keys, or PKIX trust anchors with the
// identity constraint on the leaf certificate.
type VerificationMaterial struct {
	// Keys are the configured public keys. A signature that carries a kid
	// verifies under a key of that kid, and a signature without one under any
	// of them.
	Keys []VerificationKey
	// TrustAnchors validate the certificate chain of a container that carries
	// one.
	TrustAnchors *x509.CertPool
	// LeafIdentity is the identity constraint on the leaf certificate. It is
	// nil only when the trust anchors are dedicated to container-signing keys.
	LeafIdentity func(leaf *x509.Certificate) error
	// ValidationTime is the time at which a certificate chain is validated. The
	// zero value is the time of the system clock.
	ValidationTime time.Time
}

// BundleBody returns the JSON Canonicalization Scheme serialization of the
// container with its signature member omitted.
func BundleBody(b *Bundle) ([]byte, error) {
	body := *b
	body.Signature = nil
	return Canonical(body)
}

// SignatureInput returns the octet string that the Secret Vault signs: the
// label, the name of the algorithm, CEKpub as the request carried it and the
// body of the container, each length-prefixed.
func SignatureInput(alg string, cekPub, body []byte) []byte {
	return lp(nil, []byte(signatureLabel), []byte(alg), cekPub, body)
}

// Sign signs the container with ES256 under the container-signing key of the
// Secret Vault, for the request that carried cekPub, and sets the signature
// member. A kid or a certificate chain that is not empty identifies the
// verification key.
func Sign(b *Bundle, cekPub []byte, key *ecdsa.PrivateKey, kid string, chain [][]byte) error {
	if key.Curve != elliptic.P256() {
		return ErrSignatureAlgorithm
	}
	body, err := BundleBody(b)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(SignatureInput(SignatureES256, cekPub, body))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return err
	}
	sig := make([]byte, es256Octets)
	r.FillBytes(sig[:es256Octets/2])
	s.FillBytes(sig[es256Octets/2:])
	signature := &Signature{Alg: SignatureES256, Sig: sig, Kid: kid}
	for _, der := range chain {
		signature.X5c = append(signature.X5c, B64(der))
	}
	b.Signature = signature
	return nil
}

// OpenContainer opens a container with the checks of the Attester in the order
// in which TACRA gives them: the container, its suite and its associated data,
// then the signature of the Secret Vault when the Attester holds verification
// material, then the unsealing, and, when the Attester does not hold any
// verification material, the refusal of an item that carries a secret. The
// signature is verified over exp.CEKPub, CEKpub as the request carried it.
func OpenContainer(b *Bundle, exp Expect, material *VerificationMaterial) (*Content, error) {
	// 1. The container, its suite and its associated data.
	if b.Container != ContainerBase {
		return nil, ErrContainer
	}
	if _, ok := SuiteID(b.Suite); !ok {
		return nil, ErrContainer
	}
	if !bytes.Equal(b.AAD.Target, []byte(exp.Target)) || !bytes.Equal(b.AAD.Handle, exp.Handle) || b.AAD.CredentialHint != exp.CredentialHint {
		return nil, ErrAAD
	}

	// 2. The signature of the Secret Vault, before CEKpri is used.
	if material != nil {
		if err := verifySignature(b, exp.CEKPub, material); err != nil {
			return nil, err
		}
	}

	// 3. The unsealing.
	aadBytes, err := Canonical(b.AAD)
	if err != nil {
		return nil, err
	}
	kdf, aead := kdfAEAD()
	r, err := hpke.NewRecipient(b.Enc, exp.CEK, kdf, aead, InfoBase(exp.Target, exp.Handle))
	if err != nil {
		return nil, fmt.Errorf("container: %w", err)
	}
	pt, err := r.Open(aadBytes, b.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("container: %w", err)
	}
	var c Content
	if err := json.Unmarshal(pt, &c); err != nil {
		return nil, err
	}

	// 4. Without verification material, an item that carries a secret.
	if material == nil {
		for _, it := range c.CredentialItems {
			if carriesSecret(it) {
				return nil, fmt.Errorf("%w: %s", ErrSecretUnauthenticated, it.Type)
			}
		}
	}
	return &c, nil
}

// carriesSecret says whether an item is a pre-shared key, an API key, a JSON
// Web Token used as a bearer token, or a private key.
func carriesSecret(it Item) bool {
	switch constants.CredentialType(it.Type) {
	case constants.CredentialTypePSK, constants.CredentialTypeAPIKey, constants.CredentialTypeJWT:
		return true
	}
	return it.Format == formatPKCS8
}

// verifySignature refuses a container that does not carry a signature, that
// names an algorithm other than ES256, whose certificate chain does not
// validate, or whose signature does not verify over the input of the request
// that carried cekPub.
func verifySignature(b *Bundle, cekPub []byte, material *VerificationMaterial) error {
	sig := b.Signature
	if sig == nil {
		return ErrSignatureRequired
	}
	if sig.Alg != SignatureES256 {
		return ErrSignatureAlgorithm
	}
	keys, err := verificationKeys(sig, material)
	if err != nil {
		return err
	}
	if cekPub == nil || len(sig.Sig) != es256Octets {
		return ErrSignature
	}
	body, err := BundleBody(b)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(SignatureInput(sig.Alg, cekPub, body))
	r := new(big.Int).SetBytes(sig.Sig[:es256Octets/2])
	s := new(big.Int).SetBytes(sig.Sig[es256Octets/2:])
	for _, key := range keys {
		if ecdsa.Verify(key, digest[:], r, s) {
			return nil
		}
	}
	return ErrSignature
}

// verificationKeys returns the keys under which the signature may verify: the
// key of the leaf certificate when the container carries a certificate chain
// and the Attester holds trust anchors, and otherwise the configured keys that
// the kid names, or every configured key when the signature does not carry a
// kid.
func verificationKeys(sig *Signature, material *VerificationMaterial) ([]*ecdsa.PublicKey, error) {
	if len(sig.X5c) > 0 && material.TrustAnchors != nil {
		key, err := leafKey(sig.X5c, material)
		if err != nil {
			return nil, err
		}
		return []*ecdsa.PublicKey{key}, nil
	}
	var keys []*ecdsa.PublicKey
	for _, k := range material.Keys {
		if (sig.Kid == "" || k.Kid == sig.Kid) && k.Key.Curve == elliptic.P256() {
			keys = append(keys, k.Key)
		}
	}
	if len(keys) == 0 {
		return nil, ErrSignature
	}
	return keys, nil
}

// leafKey validates the certificate chain to a trust anchor at the validation
// time, checks that the leaf certificate authorizes digital signatures and
// meets the identity constraint, and returns its public key.
func leafKey(chain []B64, material *VerificationMaterial) (*ecdsa.PublicKey, error) {
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateChain, err)
	}
	intermediates := x509.NewCertPool()
	for _, der := range chain[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCertificateChain, err)
		}
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         material.TrustAnchors,
		Intermediates: intermediates,
		CurrentTime:   material.ValidationTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateChain, err)
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("%w: the leaf certificate does not authorize digital signatures", ErrCertificateChain)
	}
	if material.LeafIdentity != nil {
		if err := material.LeafIdentity(leaf); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCertificateChain, err)
		}
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrSignatureAlgorithm
	}
	return key, nil
}
