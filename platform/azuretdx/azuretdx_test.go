package azuretdx

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	tdxabi "github.com/google/go-tdx-guest/abi"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/TWI-Unified-Model/tacra/platform"
)

// Fixed inputs of the Evidence tests. The clock, testNow, is
// 2026-12-15T20:00:00Z, so that the absent-timestamp element is known in
// advance.
var (
	testNow    = time.Date(2026, time.December, 15, 20, 0, 0, 0, time.UTC)
	testEpoch  = bytes.Repeat([]byte{0xe7}, 32)
	testNonce  = bytes.Repeat([]byte{0x42}, 32)
	testTarget = "spiffe://example.org/workload"
	// testCiphers stands for a list of acceptable algorithms: the plug-in
	// binds the names and does not read them.
	testCiphers = []string{"the first algorithm", "the second algorithm"}
)

func testClock() time.Time {
	return testNow
}

// The size of the signature data that follows the body of a mock TDX quote.
const mockQuoteSignatureSize = 16

// newMockQuote returns a version 4 TDX quote that carries reportData as its
// REPORTDATA.
func newMockQuote(reportData []byte) []byte {
	quote := make([]byte, quoteHeaderSize+quoteBodySize+mockQuoteSignatureSize)
	binary.LittleEndian.PutUint16(quote[quoteVersionOffset:], tdxabi.QuoteVersion)
	binary.LittleEndian.PutUint32(quote[quoteTEETypeOffset:], tdxabi.TeeTDX)
	copy(quote[quoteReportDataStart:quoteReportDataEnd], reportData)
	return quote
}

// mockSources records what the back-end asked of the hardware, and answers
// with a mock HCL report, a TDX quote of its TD report and a fixed vTPM quote.
type mockSources struct {
	t          *testing.T
	reportType uint32
	// hclReport, when set, is returned in place of a report that names the
	// user data written.
	hclReport []byte
	// quote, when set, is returned in place of a quote of the TD report.
	quote []byte
	// quoteSize, when set, is the size the quote of the TD report is cut to.
	quoteSize int
	// quoteVersion and quoteTEEType, when set, replace the version and the
	// TEE type of the quote of the TD report.
	quoteVersion uint16
	quoteTEEType uint32
	// tpmQuoteErr, when set, is the answer of the vTPM quote.
	tpmQuoteErr error

	userData       []byte
	tdReport       []byte
	qualifyingData []byte
	slots          []int
	report         *mockHCLReport
	answeredQuote  []byte
	tpmQuote       *vtpmQuote
}

func (m *mockSources) HCLReport(userData []byte) ([]byte, error) {
	m.userData = bytes.Clone(userData)
	if m.hclReport != nil {
		return m.hclReport, nil
	}
	m.report = newMockHCLReport(m.t, userData, m.reportType)
	return m.report.raw, nil
}

// TDQuote answers with a version 4 TDX quote whose REPORTDATA is the report
// data of tdReport, as IMDS does.
func (m *mockSources) TDQuote(_ context.Context, tdReport []byte) ([]byte, error) {
	m.tdReport = bytes.Clone(tdReport)
	if m.quote != nil {
		m.answeredQuote = m.quote
		return m.quote, nil
	}
	quote := newMockQuote(tdReport[tdReportDataOffset : tdReportDataOffset+tdReportDataSize])
	if m.quoteVersion != 0 {
		binary.LittleEndian.PutUint16(quote[quoteVersionOffset:], m.quoteVersion)
	}
	if m.quoteTEEType != 0 {
		binary.LittleEndian.PutUint32(quote[quoteTEETypeOffset:], m.quoteTEEType)
	}
	if m.quoteSize > 0 {
		quote = quote[:m.quoteSize]
	}
	m.answeredQuote = quote
	return quote, nil
}

func (m *mockSources) TPMQuote(qualifyingData []byte, slots []int) (*vtpmQuote, error) {
	m.qualifyingData = bytes.Clone(qualifyingData)
	m.slots = slices.Clone(slots)
	if m.tpmQuoteErr != nil {
		return nil, m.tpmQuoteErr
	}
	return m.tpmQuote, nil
}

func newMockAzureTDX(t *testing.T, opts ...Option) (*AzureTDX, *mockSources) {
	t.Helper()
	pcrValues := make([][]byte, 0, len(defaultPCRs))
	for _, slot := range defaultPCRs {
		pcrValues = append(pcrValues, bytes.Repeat([]byte{byte(slot)}, sha256.Size))
	}
	mock := &mockSources{
		t:          t,
		reportType: hclTDXReportType,
		tpmQuote: &vtpmQuote{
			report:    []byte("TPMS_ATTEST"),
			signature: []byte("RSASSA signature"),
			pcrValues: pcrValues,
		},
	}
	opts = append([]Option{withSources(mock), WithClock(testClock), WithLocalEpoch(testEpoch)}, opts...)
	p, err := NewAzureTDX(opts...)
	if err != nil {
		t.Fatal(err)
	}
	return p, mock
}

// enrollmentRequest returns a request for Enrollment with a P-256 CSR, and
// the CSR.
func enrollmentRequest(t *testing.T, handle []byte) (platform.EvidenceRequest, []byte) {
	t.Helper()
	csk, err := platform.NewP256KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := csk.Signer()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return platform.EvidenceRequest{
		FreshnessKind:   platform.FreshnessKindPresentNonce,
		FreshnessHandle: handle,
		BoundKey:        csk.Public(),
		CSR:             csr,
		BoundKeyUse:     platform.BoundKeyUseSign,
		Target:          testTarget,
		Ciphers:         testCiphers,
	}, csr
}

// decodedEvidence is AttestationEvidence as decodeEvidence reads it back.
type decodedEvidence struct {
	quote, userData, varData []byte
	varDataOperation         uint64
	report, signature        []byte
	pcrValues                [][]byte
}

// decodeEvidence reads AttestationEvidence back with protowire, independently
// of marshal, and fails the test on any field it does not expect.
func decodeEvidence(t *testing.T, token []byte) decodedEvidence {
	t.Helper()
	var decoded decodedEvidence
	walk := func(b []byte, field func(number protowire.Number, wireType protowire.Type, value []byte, varint uint64)) {
		for len(b) > 0 {
			number, wireType, n := protowire.ConsumeTag(b)
			if n < 0 {
				t.Fatalf("a tag that does not parse: %v", protowire.ParseError(n))
			}
			b = b[n:]
			switch wireType {
			case protowire.BytesType:
				value, m := protowire.ConsumeBytes(b)
				if m < 0 {
					t.Fatalf("a bytes field that does not parse: %v", protowire.ParseError(m))
				}
				field(number, wireType, value, 0)
				b = b[m:]
			case protowire.VarintType:
				varint, m := protowire.ConsumeVarint(b)
				if m < 0 {
					t.Fatalf("a varint field that does not parse: %v", protowire.ParseError(m))
				}
				field(number, wireType, nil, varint)
				b = b[m:]
			default:
				t.Fatalf("wire type %d, expected bytes or varint", wireType)
			}
		}
	}
	walk(token, func(number protowire.Number, wireType protowire.Type, value []byte, varint uint64) {
		switch {
		case number == fieldQuote && wireType == protowire.BytesType:
			decoded.quote = value
		case number == fieldUserData && wireType == protowire.BytesType:
			decoded.userData = value
		case number == fieldVarData && wireType == protowire.BytesType:
			decoded.varData = value
		case number == fieldVarDataOperation && wireType == protowire.VarintType:
			decoded.varDataOperation = varint
		case number == fieldTPMQuote && wireType == protowire.BytesType:
			walk(value, func(number protowire.Number, wireType protowire.Type, value []byte, _ uint64) {
				switch {
				case number == fieldTPMReport && wireType == protowire.BytesType:
					decoded.report = value
				case number == fieldTPMSignature && wireType == protowire.BytesType:
					decoded.signature = value
				case number == fieldTPMPCRValues && wireType == protowire.BytesType:
					decoded.pcrValues = append(decoded.pcrValues, value)
				default:
					t.Fatalf("TpmQuoteEvidence field %d, which the message does not define", number)
				}
			})
		default:
			t.Fatalf("AttestationEvidence field %d, which the message does not define", number)
		}
	})
	return decoded
}

func TestEvidenceCarriesTheBinding(t *testing.T) {
	p, mock := newMockAzureTDX(t)
	req, csr := enrollmentRequest(t, testNonce)

	evidence, err := p.GenerateEvidence(req)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.MediaType != MediaType {
		t.Errorf("media type %q, expected %q", evidence.MediaType, MediaType)
	}

	bindingValue := platform.BindingValue(testNonce, testTarget, csr, testCiphers)
	if !bytes.Equal(mock.userData, bindingValue[:]) {
		t.Error("the HCL user data is not BindingValue(Freshness Handle, Target, CSR, ciphers)")
	}
	if !bytes.Equal(mock.tdReport, mock.report.tdReport) {
		t.Error("IMDS was not given the TD report nested in the HCL report")
	}
	if !bytes.Equal(mock.qualifyingData, testNonce) {
		t.Error("the qualifying data of the vTPM quote is not the Freshness Handle")
	}
	if !slices.Equal(mock.slots, defaultPCRs) {
		t.Errorf("PCRs %v, expected %v", mock.slots, defaultPCRs)
	}

	decoded := decodeEvidence(t, evidence.Token)
	if !bytes.Equal(decoded.quote, mock.answeredQuote) {
		t.Error("quote is not the quote of IMDS")
	}
	if len(decoded.userData) != sha512.Size || !bytes.Equal(decoded.userData, bindingValue[:]) {
		t.Error("user_data is not the 64-octet binding value")
	}
	if !bytes.Equal(decoded.varData, mock.report.varData) {
		t.Error("var_data is not the HCL variable data")
	}
	if decoded.varDataOperation != varDataOperationSHA256 {
		t.Errorf("var_data_operation %d, expected %d (SHA-256)", decoded.varDataOperation, varDataOperationSHA256)
	}
	if !bytes.Equal(decoded.report, mock.tpmQuote.report) || !bytes.Equal(decoded.signature, mock.tpmQuote.signature) {
		t.Error("tpm_quote does not carry the report and signature of the vTPM quote")
	}
	if !slices.EqualFunc(decoded.pcrValues, mock.tpmQuote.pcrValues, bytes.Equal) {
		t.Error("pcr_values are not the PCR values of the vTPM quote, in order")
	}
	// The check of a Verifier: the quote carries SHA-256 of var_data,
	// followed by zeros.
	expected := make([]byte, tdReportDataSize)
	digest := sha256.Sum256(decoded.varData)
	copy(expected, digest[:])
	if !bytes.Equal(decoded.quote[quoteReportDataStart:quoteReportDataEnd], expected) {
		t.Error("the quote does not carry SHA-256 of var_data")
	}
}

func TestEvidenceAllFreshnessKinds(t *testing.T) {
	cek, err := platform.NewP256KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(cek.Public())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		kind     platform.FreshnessKind
		handle   []byte
		expected []byte
	}{
		{platform.FreshnessKindPresentNonce, testNonce, testNonce},
		{platform.FreshnessKindPresentEpoch, testEpoch, testEpoch},
		{platform.FreshnessKindAbsentEpoch, testEpoch, testEpoch},
		{platform.FreshnessKindAbsentTimestamp, nil, platform.TimestampElement(testNow.Unix())},
		{platform.FreshnessKindAbsentNone, nil, nil},
	} {
		p, mock := newMockAzureTDX(t)
		req := platform.EvidenceRequest{FreshnessKind: c.kind, FreshnessHandle: c.handle, Target: testTarget,
			BoundKey: cek.Public(), BoundKeyUse: platform.BoundKeyUseEncrypt, Ciphers: testCiphers}
		evidence, err := p.GenerateEvidence(req)
		if err != nil {
			t.Fatalf("kind %d: %v", c.kind, err)
		}
		expected := platform.BindingValue(c.expected, testTarget, spki, testCiphers)
		if !bytes.Equal(decodeEvidence(t, evidence.Token).userData, expected[:]) {
			t.Errorf("kind %d: user_data is not the binding value", c.kind)
		}
		if !bytes.Equal(mock.qualifyingData, c.expected) {
			t.Errorf("kind %d: qualifying data %x, expected the freshness element %x", c.kind, mock.qualifyingData, c.expected)
		}
		// The CAI sends the freshness element of the claims to the
		// Credential Acquisition Server, which recomputes the binding value
		// from it.
		var claims map[string]any
		if err := cbor.Unmarshal(evidence.Claims, &claims); err != nil {
			t.Fatalf("kind %d: claims: %v", c.kind, err)
		}
		element, _ := claims[platform.TSMClaimFreshnessElement].([]byte)
		if !bytes.Equal(element, c.expected) {
			t.Errorf("kind %d: the claims carry the freshness element %x, expected %x", c.kind, element, c.expected)
		}
		boundValue, _ := claims[platform.TSMClaimBindingValue].([]byte)
		if !bytes.Equal(boundValue, expected[:]) {
			t.Errorf("kind %d: the claims do not carry the binding value", c.kind)
		}
		if kind, _ := claims[platform.TSMClaimFreshnessKind].(uint64); kind != uint64(c.kind) {
			t.Errorf("kind %d: the claims carry the Freshness Kind %v, expected %d", c.kind, claims[platform.TSMClaimFreshnessKind], c.kind)
		}
		if target, _ := claims[platform.TSMClaimTarget].(string); target != testTarget {
			t.Errorf("kind %d: the claims carry the Target %q, expected %q", c.kind, target, testTarget)
		}
	}
}

func TestFreshnessHandleOutOfRangeIsRefused(t *testing.T) {
	for _, size := range []int{0, 7, 65} {
		p, mock := newMockAzureTDX(t)
		req, _ := enrollmentRequest(t, make([]byte, size))
		if _, err := p.GenerateEvidence(req); !errors.Is(err, platform.ErrInvalidFreshnessHandle) {
			t.Errorf("%d-octet Freshness Handle: got %v, expected ErrInvalidFreshnessHandle", size, err)
		}
		if mock.userData != nil || mock.qualifyingData != nil {
			t.Errorf("a %d-octet Freshness Handle reached the vTPM", size)
		}
	}
}

func TestRefusedQuoteWritesNothing(t *testing.T) {
	p, mock := newMockAzureTDX(t)
	mock.tpmQuoteErr = errors.New("the qualifying data is too long")
	req, _ := enrollmentRequest(t, testNonce)
	if _, err := p.GenerateEvidence(req); !errors.Is(err, mock.tpmQuoteErr) {
		t.Fatalf("got %v, expected the error of the vTPM quote", err)
	}
	if mock.userData != nil {
		t.Error("the user data was written although the vTPM refused the quote")
	}
}

func TestKeys(t *testing.T) {
	p, _ := newMockAzureTDX(t)
	for _, alg := range []platform.SigningAlgorithm{platform.SigningAlgorithmUnspecified, platform.SigningAlgorithmECDSAP256} {
		csk, err := p.GenerateCSK(alg)
		if err != nil {
			t.Fatalf("CSK algorithm %d: %v", alg, err)
		}
		if public, ok := csk.Public().(*ecdsa.PublicKey); !ok || public.Curve != elliptic.P256() {
			t.Errorf("CSK algorithm %d: %T, expected ECDSA P-256", alg, csk.Public())
		}
	}
	csk, err := p.GenerateCSK(platform.SigningAlgorithmECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	if public, ok := csk.Public().(*ecdsa.PublicKey); !ok || public.Curve != elliptic.P384() {
		t.Errorf("CSK algorithm ECDSA P-384: %T, expected ECDSA P-384", csk.Public())
	}
	csk, err = p.GenerateCSK(platform.SigningAlgorithmRSA2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := csk.Public().(*rsa.PublicKey); !ok {
		t.Errorf("CSK algorithm RSA-2048: %T, expected RSA", csk.Public())
	}
	const unknownAlgorithm = 99
	if _, err := p.GenerateCSK(unknownAlgorithm); !errors.Is(err, platform.ErrUnsupportedSigningAlgorithm) {
		t.Errorf("CSK algorithm %d: got %v, expected ErrUnsupportedSigningAlgorithm", unknownAlgorithm, err)
	}
	for _, alg := range []platform.EncryptionAlgorithm{platform.EncryptionAlgorithmECDHP256, platform.EncryptionAlgorithmRSA2048, platform.EncryptionAlgorithmMLKEM768P256} {
		if _, err := p.GenerateCEK(alg); err != nil {
			t.Errorf("CEK algorithm %d: %v", alg, err)
		}
	}
	if _, err := p.GenerateCEK(unknownAlgorithm); !errors.Is(err, platform.ErrUnsupportedEncryptionAlgorithm) {
		t.Errorf("CEK algorithm %d: got %v, expected ErrUnsupportedEncryptionAlgorithm", unknownAlgorithm, err)
	}
	if !bytes.Equal(p.LocalEpoch(), testEpoch) {
		t.Error("LocalEpoch is not the epoch WithLocalEpoch set")
	}
}

func TestStaleHCLReportIsRefused(t *testing.T) {
	p, mock := newMockAzureTDX(t)
	mock.hclReport = newMockHCLReport(t, bytes.Repeat([]byte{testOtherUserDataOctet}, sha512.Size), hclTDXReportType).raw
	req, _ := enrollmentRequest(t, testNonce)
	if _, err := p.GenerateEvidence(req); err == nil {
		t.Fatal("a report that names other user data was accepted")
	}
	if mock.tdReport != nil {
		t.Error("a stale report reached IMDS")
	}

	p, mock = newMockAzureTDX(t)
	mock.reportType = hclSNPReportType
	if _, err := p.GenerateEvidence(req); err == nil {
		t.Fatal("a report that nests an SEV-SNP report was accepted")
	}
	if mock.tdReport != nil {
		t.Error("a report that nests an SEV-SNP report reached IMDS")
	}
}

// hclReportWithTDReportData returns the raw HCL report that names userData,
// with the report data of its TD report replaced by reportData.
func hclReportWithTDReportData(t *testing.T, userData, reportData []byte) []byte {
	t.Helper()
	raw := bytes.Clone(newMockHCLReport(t, userData, hclTDXReportType).raw)
	copy(raw[hclHWReportOffset+tdReportDataOffset:], reportData)
	return raw
}

func TestReportDataMismatchIsRefused(t *testing.T) {
	// The binding value of the request below: a stale report is not what is
	// tested here, so the HCL report must name it.
	req, csr := enrollmentRequest(t, testNonce)
	bindingValue := platform.BindingValue(testNonce, testTarget, csr, testCiphers)
	otherReportData := bytes.Repeat([]byte{testOtherUserDataOctet}, tdReportDataSize)

	p, mock := newMockAzureTDX(t)
	mock.hclReport = hclReportWithTDReportData(t, bindingValue[:], otherReportData)
	if _, err := p.GenerateEvidence(req); !errors.Is(err, platform.ErrReportDataMismatch) {
		t.Errorf("a TD report with other report data: got %v, expected ErrReportDataMismatch", err)
	}
	if mock.tdReport != nil {
		t.Error("a TD report with other report data reached IMDS")
	}

	p, mock = newMockAzureTDX(t)
	mock.quote = newMockQuote(otherReportData)
	if _, err := p.GenerateEvidence(req); !errors.Is(err, platform.ErrReportDataMismatch) {
		t.Errorf("a quote with other report data: got %v, expected ErrReportDataMismatch", err)
	}

	p, mock = newMockAzureTDX(t)
	mock.quote = []byte("not a TDX quote")
	if _, err := p.GenerateEvidence(req); err == nil {
		t.Error("an answer of IMDS that is not a TDX quote was accepted")
	}

	// A quote of the right length and report data, of another version or
	// TEE type.
	const (
		otherQuoteVersion = tdxabi.QuoteVersion - 1
		otherTEEType      = tdxabi.TeeTDX + 1
	)
	p, mock = newMockAzureTDX(t)
	mock.quoteVersion = otherQuoteVersion
	if _, err := p.GenerateEvidence(req); err == nil {
		t.Errorf("a version %d quote was accepted", otherQuoteVersion)
	}
	p, mock = newMockAzureTDX(t)
	mock.quoteTEEType = otherTEEType
	if _, err := p.GenerateEvidence(req); err == nil {
		t.Errorf("a quote of TEE type %d was accepted", otherTEEType)
	}

	p, mock = newMockAzureTDX(t)
	mock.quoteSize = quoteMinSize - 1
	if _, err := p.GenerateEvidence(req); err == nil {
		t.Error("a TDX quote without the length of its signature data was accepted")
	}
}

func TestPCRSelection(t *testing.T) {
	const (
		lowerPCR  = 7
		higherPCR = 16
	)
	p, mock := newMockAzureTDX(t, WithPCRs([]int{lowerPCR, higherPCR}))
	req, _ := enrollmentRequest(t, testNonce)
	if _, err := p.GenerateEvidence(req); err != nil {
		t.Fatal(err)
	}
	if expected := []int{lowerPCR, higherPCR}; !slices.Equal(mock.slots, expected) {
		t.Errorf("PCRs %v, expected %v", mock.slots, expected)
	}

	for _, slots := range [][]int{nil, {}, {higherPCR, lowerPCR}, {lowerPCR, lowerPCR}, {-1}, {vtpmPCRSlotLimit}} {
		if _, err := NewAzureTDX(withSources(&mockSources{t: t}), WithPCRs(slots)); err == nil {
			t.Errorf("PCRs %v were accepted", slots)
		}
	}
}

// TestEvidenceEncoding pins the protobuf encoding octet for octet.
func TestEvidenceEncoding(t *testing.T) {
	got := attestationEvidence{
		quote:            []byte{0x01},
		userData:         []byte{0x02},
		varData:          []byte{0x03},
		varDataOperation: varDataOperationSHA256,
		tpmQuote:         &vtpmQuote{report: []byte{0x04}, signature: []byte{0x05}, pcrValues: [][]byte{{0x06}, {0x07}}},
	}.marshal()
	expected := []byte{
		0x0a, 0x01, 0x01, // quote = 1
		0x12, 0x01, 0x02, // user_data = 2
		0x1a, 0x01, 0x03, // var_data = 3
		0x20, 0x02, // var_data_operation = 4
		0x2a, 0x0c, // tpm_quote = 5, 12 octets
		0x0a, 0x01, 0x04, // report = 1
		0x12, 0x01, 0x05, // signature = 2
		0x1a, 0x01, 0x06, // pcr_values = 3
		0x1a, 0x01, 0x07, // pcr_values = 3
	}
	if !bytes.Equal(got, expected) {
		t.Errorf("got      %x\nexpected %x", got, expected)
	}
	if empty := (attestationEvidence{}).marshal(); len(empty) != 0 {
		t.Errorf("an empty message encodes as %x, expected an empty encoding", empty)
	}
}
