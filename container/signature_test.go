package container

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/TWI-Unified-Model/tacra/constants"
)

const (
	testTarget    = "https://ledger.tacra.example"
	testHint      = "workload.tacra.example"
	testKid       = "vault-key-2"
	testVaultName = "vault.tacra.example"

	otherSignatureAlgorithm = "ES384"

	// undefinedCredentialType is a Credential Type that TACRA does not define.
	undefinedCredentialType = "undefined"

	// writeVectorsEnv, when it is set, makes TestWriteSignatureVectors write the
	// test vectors of testdata again.
	writeVectorsEnv = "TACRA_WRITE_SIGNATURE_VECTORS"
)

var testHandle = []byte("0123456789abcdef0123456789abcdef")

// The Credential Types of the items of the tests, by their names in the
// constants module.
var (
	typeX509   = string(constants.CredentialTypeX509)
	typeWIC    = string(constants.CredentialTypeWIC)
	typeWIT    = string(constants.CredentialTypeWIT)
	typePSK    = string(constants.CredentialTypePSK)
	typeAPIKey = string(constants.CredentialTypeAPIKey)
	typeJWT    = string(constants.CredentialTypeJWT)
)

// request is one Retrieve-Credential request of a test: its CEK, CEKpub as the
// request carries it, and the private key as a test vector records it.
type request struct {
	suite  Suite
	cek    hpke.PrivateKey
	cekPub []byte
	seed   []byte // MLKEM768-P256: the seed of the CEK
	pkcs8  []byte // P-256: the CEK as PKCS#8
}

func testRequests(t *testing.T) []request {
	mlkem, mlkemPub, err := GenerateCEK()
	require.NoError(t, err)
	seed, err := mlkem.Bytes()
	require.NoError(t, err)
	p256, p256Pub, err := GenerateCEKP256()
	require.NoError(t, err)
	p256CEK, err := DHKEMPrivateKey(p256)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(p256)
	require.NoError(t, err)
	return []request{
		{suite: SuiteMLKEM768P256, cek: mlkem, cekPub: mlkemPub, seed: seed},
		{suite: SuiteDHKEMP256, cek: p256CEK, cekPub: p256Pub, pkcs8: pkcs8},
	}
}

func testItem(credentialType, format string) Item {
	notExportable := false
	return Item{
		Type:       credentialType,
		Format:     format,
		Value:      base64.RawURLEncoding.EncodeToString([]byte("the octets of the credential")),
		Kid:        "0123456789abcdef",
		Purpose:    []string{"authenticate"},
		Algorithm:  SignatureES256,
		Exportable: &notExportable,
	}
}

func testContent(items ...Item) Content {
	return Content{CredentialItems: items, Metadata: map[string]any{"validity_seconds": 3600}}
}

func sealFor(t *testing.T, r request, items ...Item) *Bundle {
	aad := AAD{GroupID: "a0f1c2d3e4f50617", Target: B64(testTarget), Handle: B64(testHandle), CredentialHint: testHint}
	sealed, err := Seal(r.cekPub, aad, testContent(items...))
	require.NoError(t, err)
	return sealed
}

func expectFor(r request) Expect {
	return Expect{Target: testTarget, Handle: testHandle, CredentialHint: testHint, CEK: r.cek, CEKPub: r.cekPub}
}

// copyOf returns a copy of the container that a test may change.
func copyOf(b *Bundle) *Bundle {
	c := *b
	c.Enc = slices.Clone(b.Enc)
	c.Ciphertext = slices.Clone(b.Ciphertext)
	if b.Signature != nil {
		s := *b.Signature
		s.Sig = slices.Clone(b.Signature.Sig)
		c.Signature = &s
	}
	return &c
}

func TestSignatureInput(t *testing.T) {
	got := SignatureInput(SignatureES256, []byte{0x01, 0x02, 0x03}, []byte(`{"a":"b"}`))
	expected := "00000016" + hex.EncodeToString([]byte("tacra container-sig v1")) +
		"00000005" + hex.EncodeToString([]byte(SignatureES256)) +
		"00000003" + "010203" +
		"00000009" + hex.EncodeToString([]byte(`{"a":"b"}`))
	require.Equal(t, expected, hex.EncodeToString(got))
}

func TestBundleBody(t *testing.T) {
	b := &Bundle{
		Container:  ContainerBase,
		Suite:      SuiteDHKEMP256,
		Enc:        B64("enc"),
		Ciphertext: B64("ct"),
		AAD:        AAD{GroupID: "group", Target: B64("t"), Handle: B64("h"), CredentialHint: "hint"},
	}
	expected := fmt.Sprintf(`{"aad":{"credential_hint":"hint","group_id":"group","handle":"aA","target":"dA"},"ciphertext":"Y3Q","container":%q,"enc":"ZW5j","suite":{"aead":%q,"kdf":%q,"kem":%q}}`,
		ContainerBase, SuiteDHKEMP256.AEAD, SuiteDHKEMP256.KDF, SuiteDHKEMP256.KEM)
	body, err := BundleBody(b)
	require.NoError(t, err)
	require.Equal(t, expected, string(body))

	// The signature member is not a part of the body.
	b.Signature = &Signature{Alg: SignatureES256, Sig: B64("sig"), Kid: testKid}
	body, err = BundleBody(b)
	require.NoError(t, err)
	require.Equal(t, expected, string(body))
	require.NotNil(t, b.Signature)

	// A request without a freshness element and without a Credential Hint.
	b.AAD = AAD{GroupID: "group", Target: B64("t")}
	body, err = BundleBody(b)
	require.NoError(t, err)
	require.Contains(t, string(body), `{"aad":{"group_id":"group","target":"dA"},`)

	// The strings of the body are escaped as the JSON Canonicalization Scheme
	// escapes them: the quotation mark, the backslash and the control
	// characters, and every other character as it is.
	b.AAD = AAD{GroupID: "group", Target: B64("t"), CredentialHint: "a\"b\\c\u0001\u00e9<\u2028"}
	body, err = BundleBody(b)
	require.NoError(t, err)
	require.Contains(t, string(body), `{"aad":{"credential_hint":"a\"b\\c\u0001`+"\u00e9<\u2028"+`","group_id":"group","target":"dA"},`)
}

// derSignature returns the DER encoding of an ES256 signature given as R || S.
func derSignature(t *testing.T, sig []byte) []byte {
	der, err := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(sig[:es256Octets/2]),
		new(big.Int).SetBytes(sig[es256Octets/2:]),
	})
	require.NoError(t, err)
	return der
}

func TestSignThenOpen(t *testing.T) {
	vaultKey, otherKey := newKey(t), newKey(t)
	_, otherCEKPub, err := GenerateCEKP256()
	require.NoError(t, err)
	otherAlgorithmKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for _, r := range testRequests(t) {
		t.Run(r.suite.KEM, func(t *testing.T) {
			sealed := sealFor(t, r, testItem(typePSK, ""))
			require.NoError(t, Sign(sealed, r.cekPub, vaultKey, testKid, nil))
			require.Equal(t, SignatureES256, sealed.Signature.Alg)
			require.Len(t, sealed.Signature.Sig, es256Octets)
			require.Equal(t, testKid, sealed.Signature.Kid)
			require.Empty(t, sealed.Signature.X5c)

			newMaterial := func() *VerificationMaterial {
				return &VerificationMaterial{Keys: []VerificationKey{{Kid: "vault-key-1", Key: &otherKey.PublicKey}, {Kid: testKid, Key: &vaultKey.PublicKey}}}
			}
			opened, err := OpenContainer(sealed, expectFor(r), newMaterial())
			require.NoError(t, err)
			require.Len(t, opened.CredentialItems, 1)
			require.Equal(t, typePSK, opened.CredentialItems[0].Type)

			// The container as it travels: the JSON of the wire, read again.
			wire, err := json.Marshal(sealed)
			require.NoError(t, err)
			var received Bundle
			require.NoError(t, json.Unmarshal(wire, &received))
			_, err = OpenContainer(&received, expectFor(r), newMaterial())
			require.NoError(t, err)

			// A signature without a kid verifies under one of the configured keys.
			withoutKid := copyOf(sealed)
			withoutKid.Signature.Kid = ""
			_, err = OpenContainer(withoutKid, expectFor(r), newMaterial())
			require.NoError(t, err)

			otherSuite := SuiteDHKEMP256
			if r.suite == SuiteDHKEMP256 {
				otherSuite = SuiteMLKEM768P256
			}
			for _, tt := range []struct {
				name     string
				change   func(b *Bundle, e *Expect, v *VerificationMaterial)
				expected error
			}{
				{name: "the signature member is omitted", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.Signature = nil }, expected: ErrSignatureRequired},
				{name: "another algorithm is named", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.Signature.Alg = otherSignatureAlgorithm }, expected: ErrSignatureAlgorithm},
				{name: "the signature is one octet short", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.Signature.Sig = b.Signature.Sig[:es256Octets-1] }, expected: ErrSignature},
				{name: "the signature in the DER encoding", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) {
					b.Signature.Sig = derSignature(t, b.Signature.Sig)
				}, expected: ErrSignature},
				{name: "an octet of the signature is changed", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.Signature.Sig[10] ^= 0x01 }, expected: ErrSignature},
				{name: "the encapsulated key is changed", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.Enc[0] ^= 0x01 }, expected: ErrSignature},
				{name: "the ciphertext is changed", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.Ciphertext[0] ^= 0x01 }, expected: ErrSignature},
				{name: "the credential group is changed", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.AAD.GroupID = "another group" }, expected: ErrSignature},
				{name: "the suite is changed", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.Suite = otherSuite }, expected: ErrSignature},
				{name: "the container was signed for another request", change: func(_ *Bundle, e *Expect, _ *VerificationMaterial) { e.CEKPub = otherCEKPub }, expected: ErrSignature},
				{name: "CEKpub of the request is not given", change: func(_ *Bundle, e *Expect, _ *VerificationMaterial) { e.CEKPub = nil }, expected: ErrSignature},
				{name: "the kid names a key that the Attester does not hold", change: func(b *Bundle, _ *Expect, _ *VerificationMaterial) { b.Signature.Kid = "vault-key-0" }, expected: ErrSignature},
				{name: "the Attester holds another key under the kid", change: func(_ *Bundle, _ *Expect, v *VerificationMaterial) {
					v.Keys = []VerificationKey{{Kid: testKid, Key: &otherKey.PublicKey}}
				}, expected: ErrSignature},
				{name: "the Attester holds a key of another algorithm under the kid", change: func(_ *Bundle, _ *Expect, v *VerificationMaterial) {
					v.Keys = []VerificationKey{{Kid: testKid, Key: otherAlgorithmKey}}
				}, expected: ErrSignature},
				{name: "the Attester does not hold any key", change: func(_ *Bundle, _ *Expect, v *VerificationMaterial) { v.Keys = nil }, expected: ErrSignature},
			} {
				t.Run(tt.name, func(t *testing.T) {
					b, e, v := copyOf(sealed), expectFor(r), newMaterial()
					tt.change(b, &e, v)
					_, err := OpenContainer(b, e, v)
					require.ErrorIs(t, err, tt.expected)
				})
			}
		})
	}
}

// The ES256 signature has a fixed length: R || S in which S is without its
// leading zero octet holds the same two integers, and it is refused.
func TestES256SignatureHasAFixedLength(t *testing.T) {
	vaultKey := newKey(t)
	r := testRequests(t)[1]
	material := &VerificationMaterial{Keys: []VerificationKey{{Kid: testKid, Key: vaultKey.Public()}}}
	sealed := sealFor(t, r, testItem(typePSK, ""))
	const attempts = 100000
	for range attempts {
		require.NoError(t, Sign(sealed, r.cekPub, vaultKey, testKid, nil))
		if sealed.Signature.Sig[es256Octets/2] == 0 {
			break
		}
	}
	require.Zero(t, sealed.Signature.Sig[es256Octets/2], "a signature in which S begins with a zero octet")
	_, err := OpenContainer(sealed, expectFor(r), material)
	require.NoError(t, err)

	shorter := copyOf(sealed)
	shorter.Signature.Sig = slices.Concat(sealed.Signature.Sig[:es256Octets/2], sealed.Signature.Sig[es256Octets/2+1:])
	require.Len(t, shorter.Signature.Sig, es256Octets-1)
	_, err = OpenContainer(shorter, expectFor(r), material)
	require.ErrorIs(t, err, ErrSignature)
}

func TestSignRefusesAKeyOfAnotherAlgorithm(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	r := testRequests(t)[1]
	for _, tt := range []struct {
		name   string
		signer crypto.Signer
	}{
		{name: "an ECDSA key on the curve P-384", signer: p384},
		{name: "an Ed25519 key", signer: ed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sealed := sealFor(t, r, testItem(typePSK, ""))
			require.ErrorIs(t, Sign(sealed, r.cekPub, tt.signer, "", nil), ErrSignatureAlgorithm)
			require.Nil(t, sealed.Signature)
		})
	}
}

// heldKeySigner signs under a key that the program does not read: it gives
// the public key and the signing operation only, as a signing service does.
// output, when it is set, replaces what the signer returns.
type heldKeySigner struct {
	key    *ecdsa.PrivateKey
	output func(der []byte) []byte
}

func (s heldKeySigner) Public() crypto.PublicKey {
	return s.key.Public()
}

func (s heldKeySigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	der, err := s.key.Sign(random, digest, opts)
	if err != nil || s.output == nil {
		return der, err
	}
	return s.output(der), nil
}

func TestSignWithASignerThatHoldsTheKey(t *testing.T) {
	vaultKey := newKey(t)
	r := testRequests(t)[1]
	material := &VerificationMaterial{Keys: []VerificationKey{{Kid: testKid, Key: vaultKey.Public()}}}

	sealed := sealFor(t, r, testItem(typePSK, ""))
	require.NoError(t, Sign(sealed, r.cekPub, heldKeySigner{key: vaultKey}, testKid, nil))
	require.Equal(t, SignatureES256, sealed.Signature.Alg)
	require.Len(t, sealed.Signature.Sig, es256Octets)
	_, err := OpenContainer(sealed, expectFor(r), material)
	require.NoError(t, err)

	integers := func(first, second *big.Int) func([]byte) []byte {
		return func([]byte) []byte {
			der, err := asn1.Marshal(struct{ R, S *big.Int }{first, second})
			require.NoError(t, err)
			return der
		}
	}
	one := big.NewInt(1)
	tooLong := new(big.Int).Lsh(one, 8*es256Octets/2)
	for _, tt := range []struct {
		name   string
		output func(der []byte) []byte
	}{
		{name: "octets that are not an ASN.1 sequence", output: func([]byte) []byte { return []byte("not a signature") }},
		{name: "octets after the signature", output: func(der []byte) []byte { return append(der, 0x00) }},
		{name: "an empty octet string", output: func([]byte) []byte { return nil }},
		{name: "R that is zero", output: integers(big.NewInt(0), one)},
		{name: "S that is zero", output: integers(one, big.NewInt(0))},
		{name: "R that is longer than 32 octets", output: integers(tooLong, one)},
		{name: "S that is longer than 32 octets", output: integers(one, tooLong)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sealed := sealFor(t, r, testItem(typePSK, ""))
			require.ErrorIs(t, Sign(sealed, r.cekPub, heldKeySigner{key: vaultKey, output: tt.output}, testKid, nil), ErrSigner)
			require.Nil(t, sealed.Signature)
		})
	}
}

// The container, its suite and its associated data are checked before the
// signature: a container that fails both checks is refused for the first one.
func TestOpenContainerChecksTheRequestFirst(t *testing.T) {
	vaultKey := newKey(t)
	r := testRequests(t)[1]
	sealed := sealFor(t, r, testItem(typePSK, ""))
	require.NoError(t, Sign(sealed, r.cekPub, vaultKey, testKid, nil))
	material := &VerificationMaterial{Keys: []VerificationKey{{Kid: testKid, Key: &vaultKey.PublicKey}}}

	for _, tt := range []struct {
		name     string
		change   func(b *Bundle, e *Expect)
		expected error
	}{
		{name: "another container", change: func(b *Bundle, _ *Expect) { b.Container = "hpke-auth" }, expected: ErrContainer},
		{name: "a suite that the Attester does not support", change: func(b *Bundle, _ *Expect) { b.Suite.KEM = "DHKEM(X25519, HKDF-SHA256)" }, expected: ErrContainer},
		{name: "another Target", change: func(_ *Bundle, e *Expect) { e.Target = "https://db.tacra.example" }, expected: ErrAAD},
		{name: "another freshness element", change: func(_ *Bundle, e *Expect) { e.Handle = []byte("another freshness element") }, expected: ErrAAD},
		{name: "another Credential Hint", change: func(_ *Bundle, e *Expect) { e.CredentialHint = "other.tacra.example" }, expected: ErrAAD},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, e := copyOf(sealed), expectFor(r)
			tt.change(b, &e)
			_, err := OpenContainer(b, e, material)
			require.ErrorIs(t, err, tt.expected)

			// The same container with a signature that does not verify.
			b.Signature.Sig[10] ^= 0x01
			_, err = OpenContainer(b, e, material)
			require.ErrorIs(t, err, tt.expected)

			// The same container without verification material.
			_, err = OpenContainer(b, e, nil)
			require.ErrorIs(t, err, tt.expected)
		})
	}
}

// newCertificate issues a certificate for pub. A nil parent makes it
// self-signed.
func newCertificate(t *testing.T, template, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func nameIs(name string) func(leaf *x509.Certificate) error {
	return func(leaf *x509.Certificate) error {
		if !slices.Contains(leaf.DNSNames, name) {
			return errors.New("the leaf certificate does not name " + name)
		}
		return nil
	}
}

func TestOpenWithCertificateChain(t *testing.T) {
	now := time.Now()
	authority := func(name string, serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             now.Add(-72 * time.Hour),
			NotAfter:              now.Add(72 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
	}
	rootKey, otherRootKey, intermediateKey, vaultKey, otherKey := newKey(t), newKey(t), newKey(t), newKey(t), newKey(t)
	root := newCertificate(t, authority("TACRA test root", 1), nil, &rootKey.PublicKey, rootKey)
	otherRoot := newCertificate(t, authority("another test root", 2), nil, &otherRootKey.PublicKey, otherRootKey)
	intermediate := newCertificate(t, authority("TACRA test intermediate", 3), root, &intermediateKey.PublicKey, rootKey)
	leaf := func(name string, usage x509.KeyUsage, notBefore, notAfter time.Time) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(4),
			Subject:      pkix.Name{CommonName: name},
			DNSNames:     []string{name},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     usage,
		}
		return newCertificate(t, template, intermediate, &vaultKey.PublicKey, intermediateKey)
	}
	valid := leaf(testVaultName, x509.KeyUsageDigitalSignature, now.Add(-time.Hour), now.Add(time.Hour))
	expired := leaf(testVaultName, x509.KeyUsageDigitalSignature, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	pool := func(c *x509.Certificate) *x509.CertPool {
		p := x509.NewCertPool()
		p.AddCert(c)
		return p
	}

	r := testRequests(t)[1]
	for _, tt := range []struct {
		name     string
		leaf     *x509.Certificate
		signer   *ecdsa.PrivateKey
		material VerificationMaterial
		expected error
	}{
		{name: "a chain to the trust anchor", leaf: valid, signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root), LeafIdentity: nameIs(testVaultName)}},
		{name: "a chain to another root", leaf: valid, signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(otherRoot), LeafIdentity: nameIs(testVaultName)}, expected: ErrCertificateChain},
		{name: "a leaf certificate that does not authorize digital signatures", leaf: leaf(testVaultName, x509.KeyUsageKeyEncipherment, now.Add(-time.Hour), now.Add(time.Hour)), signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root), LeafIdentity: nameIs(testVaultName)}, expected: ErrCertificateChain},
		{name: "a leaf certificate of another party", leaf: leaf("other.tacra.example", x509.KeyUsageDigitalSignature, now.Add(-time.Hour), now.Add(time.Hour)), signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root), LeafIdentity: nameIs(testVaultName)}, expected: ErrCertificateChain},
		{name: "dedicated trust anchors, without an identity constraint", leaf: leaf("other.tacra.example", x509.KeyUsageDigitalSignature, now.Add(-time.Hour), now.Add(time.Hour)), signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root), DedicatedTrustAnchors: true}},
		{name: "trust anchors that are not dedicated, without an identity constraint", leaf: valid, signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root)}, expected: ErrCertificateChain},
		{name: "dedicated trust anchors, with an identity constraint that the leaf certificate does not meet", leaf: leaf("other.tacra.example", x509.KeyUsageDigitalSignature, now.Add(-time.Hour), now.Add(time.Hour)), signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root), LeafIdentity: nameIs(testVaultName), DedicatedTrustAnchors: true}, expected: ErrCertificateChain},
		{name: "a leaf certificate without the key usage extension", leaf: leaf(testVaultName, 0, now.Add(-time.Hour), now.Add(time.Hour)), signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root), LeafIdentity: nameIs(testVaultName)}},
		{name: "a signature under a key other than the key of the leaf certificate", leaf: valid, signer: otherKey,
			material: VerificationMaterial{TrustAnchors: pool(root), LeafIdentity: nameIs(testVaultName)}, expected: ErrSignature},
		{name: "a leaf certificate that has expired", leaf: expired, signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root), LeafIdentity: nameIs(testVaultName)}, expected: ErrCertificateChain},
		// The validity period holds only against the time that the Attester is
		// given: the same certificate validates at a time inside the period.
		{name: "the expired leaf certificate at a validation time inside its validity period", leaf: expired, signer: vaultKey,
			material: VerificationMaterial{TrustAnchors: pool(root), LeafIdentity: nameIs(testVaultName), ValidationTime: now.Add(-36 * time.Hour)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sealed := sealFor(t, r, testItem(typePSK, ""))
			require.NoError(t, Sign(sealed, r.cekPub, tt.signer, "", [][]byte{tt.leaf.Raw, intermediate.Raw}))
			require.Len(t, sealed.Signature.X5c, 2)

			wire, err := json.Marshal(sealed)
			require.NoError(t, err)
			var received Bundle
			require.NoError(t, json.Unmarshal(wire, &received))

			opened, err := OpenContainer(&received, expectFor(r), &tt.material)
			if tt.expected != nil {
				require.ErrorIs(t, err, tt.expected)
				return
			}
			require.NoError(t, err)
			require.Len(t, opened.CredentialItems, 1)
		})
	}
}

func TestUnauthenticatedRetrieval(t *testing.T) {
	r := testRequests(t)[1]
	for _, tt := range []struct {
		name     string
		item     Item
		expected error
	}{
		{name: "a certificate", item: testItem(typeX509, "")},
		{name: "a Workload Identity Certificate", item: testItem(typeWIC, "")},
		{name: "a Workload Identity Token", item: testItem(typeWIT, "")},
		{name: "a pre-shared key", item: testItem(typePSK, ""), expected: ErrSecretUnauthenticated},
		{name: "an API key", item: testItem(typeAPIKey, ""), expected: ErrSecretUnauthenticated},
		{name: "a bearer token", item: testItem(typeJWT, ""), expected: ErrSecretUnauthenticated},
		{name: "the private key of a certificate", item: testItem(typeX509, formatPKCS8), expected: ErrSecretUnauthenticated},
		{name: "the private key of a Workload Identity Certificate", item: testItem(typeWIC, formatPKCS8), expected: ErrSecretUnauthenticated},
		{name: "an item of a Credential Type that TACRA does not define", item: testItem(undefinedCredentialType, ""), expected: ErrSecretUnauthenticated},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opened, err := OpenContainer(sealFor(t, r, testItem(typeX509, ""), tt.item), expectFor(r), nil)
			if tt.expected != nil {
				require.ErrorIs(t, err, tt.expected)
				return
			}
			require.NoError(t, err)
			require.Len(t, opened.CredentialItems, 2)
		})
	}

	// A signature is not verified without verification material, so a signed
	// container with a secret is refused as well.
	vaultKey := newKey(t)
	signed := sealFor(t, r, testItem(typePSK, ""))
	require.NoError(t, Sign(signed, r.cekPub, vaultKey, testKid, nil))
	_, err := OpenContainer(signed, expectFor(r), nil)
	require.ErrorIs(t, err, ErrSecretUnauthenticated)

	// An Attester that holds verification material refuses a container without a
	// signature, also one with public material only.
	material := &VerificationMaterial{Keys: []VerificationKey{{Kid: testKid, Key: &vaultKey.PublicKey}}}
	_, err = OpenContainer(sealFor(t, r, testItem(typeX509, "")), expectFor(r), material)
	require.ErrorIs(t, err, ErrSignatureRequired)
}

// signatureVector is a test vector of the signature of the Secret Vault: a
// signed container, the CEK that opens it, the verification key, and the two
// intermediate values of the signature input.
type signatureVector struct {
	Description    string          `json:"description"`
	Suite          Suite           `json:"suite"`
	CEKSeed        string          `json:"cek_seed,omitempty"`  // MLKEM768-P256: the seed of the CEK
	CEKPKCS8       string          `json:"cek_pkcs8,omitempty"` // P-256: the CEK as PKCS#8
	CEKPub         string          `json:"cek_pub"`
	VaultSPKI      string          `json:"vault_signing_spki"`
	Target         string          `json:"target"`
	Freshness      string          `json:"freshness"`
	CredentialHint string          `json:"credential_hint"`
	BundleBody     string          `json:"bundle_body"`
	SigInput       string          `json:"sig_input"`
	Bundle         json.RawMessage `json:"bundle"`
	Plaintext      string          `json:"plaintext"`
}

var signatureVectorFiles = map[Suite]string{
	SuiteMLKEM768P256: "signature-es256-mlkem768-p256.json",
	SuiteDHKEMP256:    "signature-es256-dhkem-p256.json",
}

func TestWriteSignatureVectors(t *testing.T) {
	if os.Getenv(writeVectorsEnv) == "" {
		t.Skip(writeVectorsEnv + " is not set")
	}
	for _, r := range testRequests(t) {
		vaultKey := newKey(t)
		spki, err := x509.MarshalPKIXPublicKey(&vaultKey.PublicKey)
		require.NoError(t, err)
		content := testContent(testItem(typePSK, ""))
		plaintext, err := Canonical(content)
		require.NoError(t, err)
		sealed := sealFor(t, r, content.CredentialItems...)
		require.NoError(t, Sign(sealed, r.cekPub, vaultKey, testKid, nil))
		body, err := BundleBody(sealed)
		require.NoError(t, err)
		bundle, err := json.Marshal(sealed)
		require.NoError(t, err)
		v := signatureVector{
			Description:    "hpke-base container with " + r.suite.KEM + ", signed by the Secret Vault with " + SignatureES256 + " under the key that the kid names; sig_input is the label, the name of the algorithm, cek_pub and bundle_body, each with its length as four octets in network order",
			Suite:          r.suite,
			CEKSeed:        hex.EncodeToString(r.seed),
			CEKPKCS8:       hex.EncodeToString(r.pkcs8),
			CEKPub:         hex.EncodeToString(r.cekPub),
			VaultSPKI:      hex.EncodeToString(spki),
			Target:         testTarget,
			Freshness:      hex.EncodeToString(testHandle),
			CredentialHint: testHint,
			BundleBody:     string(body),
			SigInput:       hex.EncodeToString(SignatureInput(SignatureES256, r.cekPub, body)),
			Bundle:         bundle,
			Plaintext:      string(plaintext),
		}
		out, err := json.MarshalIndent(v, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join("testdata", signatureVectorFiles[r.suite]), append(out, '\n'), 0o600))
	}
}

func TestSignatureVectors(t *testing.T) {
	for suite, file := range signatureVectorFiles {
		t.Run(suite.KEM, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", file))
			require.NoError(t, err)
			var v signatureVector
			require.NoError(t, json.Unmarshal(raw, &v))
			require.Equal(t, suite, v.Suite)
			var b Bundle
			require.NoError(t, json.Unmarshal(v.Bundle, &b))

			var cek hpke.PrivateKey
			if suite == SuiteMLKEM768P256 {
				cek, err = hpke.MLKEM768P256().NewPrivateKey(unhex(t, v.CEKSeed))
				require.NoError(t, err)
			} else {
				key, perr := x509.ParsePKCS8PrivateKey(unhex(t, v.CEKPKCS8))
				require.NoError(t, perr)
				cek, err = DHKEMPrivateKey(key)
				require.NoError(t, err)
			}
			pub, err := x509.ParsePKIXPublicKey(unhex(t, v.VaultSPKI))
			require.NoError(t, err)
			cekPub := unhex(t, v.CEKPub)

			body, err := BundleBody(&b)
			require.NoError(t, err)
			require.Equal(t, v.BundleBody, string(body))
			require.Equal(t, v.SigInput, hex.EncodeToString(SignatureInput(b.Signature.Alg, cekPub, body)))

			exp := Expect{Target: v.Target, Handle: unhex(t, v.Freshness), CredentialHint: v.CredentialHint, CEK: cek, CEKPub: cekPub}
			material := &VerificationMaterial{Keys: []VerificationKey{{Kid: b.Signature.Kid, Key: pub.(*ecdsa.PublicKey)}}}
			opened, err := OpenContainer(&b, exp, material)
			require.NoError(t, err)
			plaintext, err := Canonical(opened)
			require.NoError(t, err)
			require.Equal(t, v.Plaintext, string(plaintext))
		})
	}
}
