package azuretdx

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/go-tpm/legacy/tpm2"
)

// tpmGeneratedMagic is the magic of every TPMS_ATTEST, TPM_GENERATED_VALUE.
const tpmGeneratedMagic = 0xff544347

// mockSignature is the RSA signature of every mock TPMT_SIGNATURE.
var mockSignature = []byte("signature")

// mockSession is a scripted vTPM. Each HCL report read returns the next of
// hclReports; each PCR read returns pcrValues; each quote covers the next of
// quotedValues, or pcrValues once those run out.
type mockSession struct {
	t            *testing.T
	hclReports   [][]byte
	pcrValues    map[int][]byte
	quotedValues []map[int][]byte

	writes  [][]byte
	batches [][]int
	quotes  int
	closed  bool
}

func (m *mockSession) writeUserData(userData []byte) error {
	m.writes = append(m.writes, bytes.Clone(userData))
	return nil
}

func (m *mockSession) readHCLReport() ([]byte, error) {
	if len(m.hclReports) == 0 {
		return nil, errors.New("the mock has handed out every HCL report")
	}
	report := m.hclReports[0]
	m.hclReports = m.hclReports[1:]
	return report, nil
}

func (m *mockSession) readPCRs(selection tpm2.PCRSelection) (map[int][]byte, error) {
	m.batches = append(m.batches, slices.Clone(selection.PCRs))
	read := make(map[int][]byte)
	for _, slot := range selection.PCRs {
		if value, ok := m.pcrValues[slot]; ok {
			read[slot] = value
		}
	}
	return read, nil
}

func (m *mockSession) quote(qualifyingData []byte, selection tpm2.PCRSelection) ([]byte, []byte, error) {
	values := m.pcrValues
	if m.quotes < len(m.quotedValues) {
		values = m.quotedValues[m.quotes]
	}
	m.quotes++
	var concatenated []byte
	for _, slot := range selection.PCRs {
		concatenated = append(concatenated, values[slot]...)
	}
	digest := sha256.Sum256(concatenated)
	return encodeQuote(m.t, qualifyingData, selection, digest[:]), encodeSignature(m.t, tpm2.AlgRSASSA, tpm2.AlgSHA256), nil
}

func (m *mockSession) Close() error {
	m.closed = true
	return nil
}

// mockOpen returns an open function of vtpm that opens mock.
func mockOpen(mock *mockSession) func() (tpmSession, error) {
	return func() (tpmSession, error) {
		return mock, nil
	}
}

func encodeQuote(t *testing.T, qualifyingData []byte, selection tpm2.PCRSelection, digest []byte) []byte {
	t.Helper()
	signer := vtpmAKHandle
	attestation, err := tpm2.AttestationData{
		Magic:             tpmGeneratedMagic,
		Type:              tpm2.TagAttestQuote,
		QualifiedSigner:   tpm2.Name{Handle: &signer},
		ExtraData:         qualifyingData,
		AttestedQuoteInfo: &tpm2.QuoteInfo{PCRSelection: selection, PCRDigest: digest},
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return attestation
}

// encodeCertify returns a TPMS_ATTEST of TPM2_Certify, an attested structure
// that is not a quote.
func encodeCertify(t *testing.T, qualifyingData []byte) []byte {
	t.Helper()
	signer := vtpmAKHandle
	attestation, err := tpm2.AttestationData{
		Magic:               tpmGeneratedMagic,
		Type:                tpm2.TagAttestCertify,
		QualifiedSigner:     tpm2.Name{Handle: &signer},
		ExtraData:           qualifyingData,
		AttestedCertifyInfo: &tpm2.CertifyInfo{Name: tpm2.Name{Handle: &signer}, QualifiedName: tpm2.Name{Handle: &signer}},
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return attestation
}

func encodeSignature(t *testing.T, scheme, hash tpm2.Algorithm) []byte {
	t.Helper()
	signature, err := tpm2.Signature{Alg: scheme, RSA: &tpm2.SignatureRSA{HashAlg: hash, Signature: mockSignature}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

// The fills of the mock PCR values: those the vTPM reads, and those of a
// PCR extended between the read and the quote.
const (
	readFill  = 0
	movedFill = 1
)

// pcrValuesOf returns a SHA-256 value for each slot, filled with fill.
func pcrValuesOf(slots []int, fill byte) map[int][]byte {
	values := make(map[int][]byte)
	for _, slot := range slots {
		values[slot] = bytes.Repeat([]byte{fill + byte(slot)}, sha256.Size)
	}
	return values
}

func TestQuote(t *testing.T) {
	selection := tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: defaultPCRs}
	mock := &mockSession{t: t, pcrValues: pcrValuesOf(defaultPCRs, readFill)}
	quote, err := quoteVTPM(mock, testNonce, defaultPCRs)
	if err != nil {
		t.Fatal(err)
	}
	if mock.quotes != 1 {
		t.Errorf("%d quotes, expected 1", mock.quotes)
	}
	for i, slot := range defaultPCRs {
		if !bytes.Equal(quote.pcrValues[i], mock.pcrValues[slot]) {
			t.Errorf("PCR value %d is not the value of PCR %d", i, slot)
		}
	}
	if !bytes.Equal(quote.signature, mockSignature) {
		t.Error("the signature is not the bare RSASSA signature")
	}
	if _, err := quotedPCRDigest(quote.report, testNonce, selection); err != nil {
		t.Errorf("the report is not the quote of the vTPM: %v", err)
	}
}

func TestQuoteRetriesWhenAPCRMoves(t *testing.T) {
	moved := pcrValuesOf(defaultPCRs, movedFill)
	mock := &mockSession{t: t, pcrValues: pcrValuesOf(defaultPCRs, readFill), quotedValues: []map[int][]byte{moved}}
	if _, err := quoteVTPM(mock, testNonce, defaultPCRs); err != nil {
		t.Fatal(err)
	}
	if mock.quotes != 2 {
		t.Errorf("%d quotes, expected 2: one raced, one matched", mock.quotes)
	}

	always := make([]map[int][]byte, vtpmMaxAttempts)
	for i := range always {
		always[i] = moved
	}
	mock = &mockSession{t: t, pcrValues: pcrValuesOf(defaultPCRs, readFill), quotedValues: always}
	if _, err := quoteVTPM(mock, testNonce, defaultPCRs); err == nil {
		t.Error("a quote whose digest never matched the PCR values read was accepted")
	}
	if mock.quotes != vtpmMaxAttempts {
		t.Errorf("%d quotes, expected %d", mock.quotes, vtpmMaxAttempts)
	}
}

func TestReadPCRsInBatches(t *testing.T) {
	// TPM2_PCR_Read answers at most eight digests a call: one full batch and
	// part of another.
	const (
		pcrReadBatch   = 8
		secondBatchLen = 3
	)
	slots := make([]int, pcrReadBatch+secondBatchLen)
	for i := range slots {
		slots[i] = i
	}
	mock := &mockSession{t: t, pcrValues: pcrValuesOf(slots, readFill)}
	values, err := readPCRs(mock, tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: slots})
	if err != nil {
		t.Fatal(err)
	}
	if expected := [][]int{slots[:pcrReadBatch], slots[pcrReadBatch:]}; !slices.EqualFunc(mock.batches, expected, slices.Equal) {
		t.Errorf("batches %v, expected %v", mock.batches, expected)
	}
	for i, slot := range slots {
		if !bytes.Equal(values[i], mock.pcrValues[slot]) {
			t.Errorf("value %d is not the value of PCR %d", i, slot)
		}
	}

	last := slots[len(slots)-1]
	mock.pcrValues[last] = mock.pcrValues[last][:sha256.Size-1]
	if _, err := readPCRs(mock, tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: slots}); err == nil {
		t.Error("a PCR value shorter than SHA-256 was accepted")
	}
	delete(mock.pcrValues, last)
	if _, err := readPCRs(mock, tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: slots}); err == nil {
		t.Error("a PCR the vTPM did not return was accepted")
	}
}

func TestQuotedPCRDigestRefusals(t *testing.T) {
	selection := tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: defaultPCRs}
	digest := make([]byte, sha256.Size)
	if _, err := quotedPCRDigest(encodeQuote(t, testNonce, selection, digest), testNonce, selection); err != nil {
		t.Fatalf("a quote over this qualifying data and selection: %v", err)
	}
	for _, c := range []struct {
		name        string
		attestation []byte
	}{
		{"other qualifying data", encodeQuote(t, testEpoch, selection, digest)},
		{"other PCRs", encodeQuote(t, testNonce, tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: defaultPCRs[:1]}, digest)},
		{"another bank", encodeQuote(t, testNonce, tpm2.PCRSelection{Hash: tpm2.AlgSHA1, PCRs: defaultPCRs}, digest)},
		{"a digest of another size", encodeQuote(t, testNonce, selection, make([]byte, sha512.Size))},
		{"an attested structure that is not a quote", encodeCertify(t, testNonce)},
		{"not a TPMS_ATTEST", []byte("not a TPMS_ATTEST")},
	} {
		if _, err := quotedPCRDigest(c.attestation, testNonce, selection); err == nil {
			t.Errorf("%s was accepted", c.name)
		}
	}
}

func TestRSASSASignatureRefusals(t *testing.T) {
	if _, err := rsaSSASignature(encodeSignature(t, tpm2.AlgRSASSA, tpm2.AlgSHA256)); err != nil {
		t.Fatalf("an RSASSA-SHA256 signature: %v", err)
	}
	if _, err := rsaSSASignature(encodeSignature(t, tpm2.AlgRSAPSS, tpm2.AlgSHA256)); err == nil {
		t.Error("an RSAPSS signature was accepted")
	}
	if _, err := rsaSSASignature(encodeSignature(t, tpm2.AlgRSASSA, tpm2.AlgSHA1)); err == nil {
		t.Error("a signature over SHA-1 was accepted")
	}
	if _, err := rsaSSASignature([]byte("not a TPMT_SIGNATURE")); err == nil {
		t.Error("octets that are not a TPMT_SIGNATURE were accepted")
	}
}

// The HCL renews its report on a read: the report is read at once after the
// write, and HCLReport waits only before an attempt that follows a report for
// other user data.
func TestHCLReportRetriesAStaleReport(t *testing.T) {
	userData := bytes.Repeat([]byte{testUserDataOctet}, sha512.Size)
	stale := newMockHCLReport(t, bytes.Repeat([]byte{testOtherUserDataOctet}, sha512.Size), hclTDXReportType).raw
	fresh := newMockHCLReport(t, userData, hclTDXReportType).raw
	var waits []time.Duration
	sleep := func(d time.Duration) {
		waits = append(waits, d)
	}

	// The first report names the user data: one write, one read, and the
	// wait is not used.
	mock := &mockSession{t: t, hclReports: [][]byte{fresh}}
	v := &vtpm{open: mockOpen(mock), sleep: sleep}
	raw, err := v.HCLReport(userData)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, fresh) {
		t.Error("the report returned is not the one that names the user data")
	}
	if len(mock.writes) != 1 || len(waits) != 0 {
		t.Errorf("%d writes of the user data and %d waits, expected 1 and 0", len(mock.writes), len(waits))
	}

	// The first report names other user data: one wait, a second write, and
	// the second report.
	waits = nil
	mock = &mockSession{t: t, hclReports: [][]byte{stale, fresh}}
	v = &vtpm{open: mockOpen(mock), sleep: sleep}
	raw, err = v.HCLReport(userData)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, fresh) {
		t.Error("the report returned is not the one that names the user data")
	}
	if len(mock.writes) != 2 || !bytes.Equal(mock.writes[1], userData) {
		t.Errorf("%d writes of the user data, expected 2", len(mock.writes))
	}
	if !slices.Equal(waits, []time.Duration{vtpmReportRenewalWait}) {
		t.Errorf("the waits were %v, expected one of %v", waits, vtpmReportRenewalWait)
	}
	if !mock.closed {
		t.Error("the vTPM was not closed")
	}

	// Every report names other user data: a wait before each attempt after
	// the first, and an error.
	waits = nil
	mock = &mockSession{t: t, hclReports: slices.Repeat([][]byte{stale}, vtpmMaxAttempts)}
	v = &vtpm{open: mockOpen(mock), sleep: sleep}
	if _, err := v.HCLReport(userData); err == nil {
		t.Error("a report that never named the user data was accepted")
	}
	if len(mock.writes) != vtpmMaxAttempts {
		t.Errorf("%d writes of the user data, expected %d", len(mock.writes), vtpmMaxAttempts)
	}
	if len(waits) != vtpmMaxAttempts-1 {
		t.Errorf("%d waits, expected %d", len(waits), vtpmMaxAttempts-1)
	}
}
