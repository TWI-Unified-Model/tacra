package container

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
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
	ErrSignatureAlgorithm    = errors.New("container: the signature algorithm is not one that the container module supports")
	ErrCertificateChain      = errors.New("container: the certificate chain of the container does not validate to a trust anchor of this Attester as the certificate of a Secret Vault")
	ErrSecretUnauthenticated = errors.New("container: an item is not public material, and the Attester does not hold Secret Vault verification material")
	ErrSigner                = errors.New("container: the signer did not return a signature of the algorithm of its key")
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
	Key crypto.PublicKey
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
	// LeafIdentity is the identity constraint on the leaf certificate, a
	// Subject Alternative Name or a dedicated Extended Key Usage for instance.
	LeafIdentity func(leaf *x509.Certificate) error
	// DedicatedTrustAnchors says that the trust anchors are dedicated
	// exclusively to container-signing keys of Secret Vaults. Only then is a
	// certificate chain accepted without an identity constraint.
	DedicatedTrustAnchors bool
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

// Sign signs the container under the container-signing key of the Secret
// Vault, for the request that carried cekPub, and sets the signature member.
// The signer holds the key, which need not be in the memory of the program.
// The algorithm is the one of the key: ES256 for an ECDSA key on the curve
// P-256. A kid or a certificate chain that is not empty identifies the
// verification key.
func Sign(b *Bundle, cekPub []byte, signer crypto.Signer, kid string, chain [][]byte) error {
	var (
		alg  string
		sign func(signer crypto.Signer, input []byte) ([]byte, error)
	)
	switch key := signer.Public().(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() {
			return ErrSignatureAlgorithm
		}
		alg, sign = SignatureES256, signES256
	default:
		return ErrSignatureAlgorithm
	}
	body, err := BundleBody(b)
	if err != nil {
		return err
	}
	sig, err := sign(signer, SignatureInput(alg, cekPub, body))
	if err != nil {
		return err
	}
	signature := &Signature{Alg: alg, Sig: sig, Kid: kid}
	for _, der := range chain {
		signature.X5c = append(signature.X5c, B64(der))
	}
	b.Signature = signature
	return nil
}

// signES256 returns the ES256 signature of the input as R || S, each of 32
// octets. The signer of an ECDSA key returns the two integers as an ASN.1
// sequence.
func signES256(signer crypto.Signer, input []byte) ([]byte, error) {
	digest := sha256.Sum256(input)
	der, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	const bits = 8 * es256Octets / 2
	var rs struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &rs)
	if err != nil || len(rest) != 0 || rs.R.Sign() <= 0 || rs.S.Sign() <= 0 || rs.R.BitLen() > bits || rs.S.BitLen() > bits {
		return nil, ErrSigner
	}
	sig := make([]byte, es256Octets)
	rs.R.FillBytes(sig[:es256Octets/2])
	rs.S.FillBytes(sig[es256Octets/2:])
	return sig, nil
}

// OpenContainer opens a container with the checks of the Attester in the order
// in which TACRA gives them: the container, its suite and its associated data,
// then the signature of the Secret Vault when the Attester holds verification
// material, then the unsealing, and, when the Attester does not hold any
// verification material, the refusal of an item that is not public material.
// The signature is verified over exp.CEKPub, CEKpub as the request carried it.
// VaultKey and RequireOrigin of exp concern the origin member, which Open
// checks, and OpenContainer does not read them.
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

	// 4. Without verification material, an item that is not public material.
	if material == nil {
		for _, it := range c.CredentialItems {
			if !publicMaterial(it) {
				return nil, fmt.Errorf("%w: %s", ErrSecretUnauthenticated, it.Type)
			}
		}
	}
	return &c, nil
}

// publicMaterial says whether an item is public material: a certificate, a
// Workload Identity Certificate or a Workload Identity Token, and not the
// private key of one. A pre-shared key, an API key and a JSON Web Token used
// as a bearer token are secrets, and an item of a Credential Type that TACRA
// does not define is not known to be public material.
func publicMaterial(it Item) bool {
	switch constants.CredentialType(it.Type) {
	case constants.CredentialTypeX509, constants.CredentialTypeWIC, constants.CredentialTypeWIT:
		return it.Format != formatPKCS8
	case constants.CredentialTypePSK, constants.CredentialTypeAPIKey, constants.CredentialTypeJWT:
		return false
	default:
		return false
	}
}

// verifySignature refuses a container that does not carry a signature, that
// names an algorithm that the module does not support, whose certificate
// chain does not validate, or whose signature does not verify over the input
// of the request that carried cekPub.
func verifySignature(b *Bundle, cekPub []byte, material *VerificationMaterial) error {
	sig := b.Signature
	if sig == nil {
		return ErrSignatureRequired
	}
	var verify func(key crypto.PublicKey, input, sig []byte) bool
	switch sig.Alg {
	case SignatureES256:
		verify = verifyES256
	default:
		return ErrSignatureAlgorithm
	}
	keys, err := verificationKeys(sig, material)
	if err != nil {
		return err
	}
	if cekPub == nil {
		return ErrSignature
	}
	body, err := BundleBody(b)
	if err != nil {
		return err
	}
	input := SignatureInput(sig.Alg, cekPub, body)
	for _, key := range keys {
		if verify(key, input, sig.Sig) {
			return nil
		}
	}
	return ErrSignature
}

// verifyES256 says whether sig, R || S of 32 octets each, is the ES256
// signature of the input under key, an ECDSA key on the curve P-256.
func verifyES256(key crypto.PublicKey, input, sig []byte) bool {
	k, ok := key.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() || len(sig) != es256Octets {
		return false
	}
	digest := sha256.Sum256(input)
	r := new(big.Int).SetBytes(sig[:es256Octets/2])
	s := new(big.Int).SetBytes(sig[es256Octets/2:])
	return ecdsa.Verify(k, digest[:], r, s)
}

// verificationKeys returns the keys under which the signature may verify: the
// key of the leaf certificate when the container carries a certificate chain
// and the Attester holds trust anchors, and otherwise the configured keys that
// the kid names, or every configured key when the signature does not carry a
// kid.
func verificationKeys(sig *Signature, material *VerificationMaterial) ([]crypto.PublicKey, error) {
	if len(sig.X5c) > 0 && material.TrustAnchors != nil {
		key, err := leafKey(sig.X5c, material)
		if err != nil {
			return nil, err
		}
		return []crypto.PublicKey{key}, nil
	}
	var keys []crypto.PublicKey
	for _, k := range material.Keys {
		if sig.Kid == "" || k.Kid == sig.Kid {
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
// meets the identity constraint, and returns its public key. Without an
// identity constraint it accepts a chain only to dedicated trust anchors.
func leafKey(chain []B64, material *VerificationMaterial) (crypto.PublicKey, error) {
	if material.LeafIdentity == nil && !material.DedicatedTrustAnchors {
		return nil, fmt.Errorf("%w: the Attester does not hold an identity constraint, and its trust anchors are not dedicated to container-signing keys", ErrCertificateChain)
	}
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
	// A leaf certificate without the key usage extension does not restrict
	// the use of its key.
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("%w: the leaf certificate does not authorize digital signatures", ErrCertificateChain)
	}
	if material.LeafIdentity != nil {
		if err := material.LeafIdentity(leaf); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCertificateChain, err)
		}
	}
	return leaf.PublicKey, nil
}
