package azuretdx

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// The user data of the HCL report tests, and a hardware report type that is
// neither SEV-SNP nor TDX.
const (
	testUserDataOctet      = 0x5a
	testOtherUserDataOctet = 0xa5
	unknownHCLReportType   = 1
)

// hclMockFiller is the modulus of the octet pattern that fills the hardware
// report of a mock HCL report, a prime so that the pattern does not line up
// with any field.
const hclMockFiller = 251

// TestHCLReportLayout pins the offsets of the HCL report that hcl.go adds up
// from the struct definitions.
func TestHCLReportLayout(t *testing.T) {
	for _, layout := range []struct {
		name          string
		got, expected int
	}{
		{"AttestationHeader", hclAttestationHeaderSize, 32},
		{"size_of TdReport", hclTDReportSize, 1024},
		{"hw_report offset", hclHWReportOffset, 32},
		{"hcl_data offset", hclDataOffset, 1216},
		{"report_type offset", hclDataReportTypeOffset, 1224},
		{"variable_data_size offset", hclDataVariableDataSizeOffset, 1232},
		{"size_of AttestationReport", hclAttestationReportSize, 1236},
		{"end of the TD report", hclHWReportOffset + hclTDReportSize, 1056},
	} {
		if layout.got != layout.expected {
			t.Errorf("%s: %d, expected %d", layout.name, layout.got, layout.expected)
		}
	}
	if signature := binary.LittleEndian.Uint32([]byte("HCLA")); signature != hclAttestationSignature {
		t.Errorf("signature %#x, expected %#x, HCLA as a little-endian uint32", hclAttestationSignature, signature)
	}
}

// mockHCLReport is an HCL report shaped as the Azure firmware writes one: the
// variable data names userData, and the report data of the nested TD report
// is SHA-256 of the variable data, followed by zeros.
type mockHCLReport struct {
	raw      []byte
	varData  []byte
	tdReport []byte
}

func newMockHCLReport(t *testing.T, userData []byte, reportType uint32) *mockHCLReport {
	t.Helper()
	varData, err := json.Marshal(map[string]any{
		"keys":      []map[string]string{{"kid": "HCLAkPub", "kty": "RSA", "e": "AQAB", "n": "AQAB"}},
		"user-data": hex.EncodeToString(userData),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, hclAttestationReportSize+len(varData))
	binary.LittleEndian.PutUint32(raw, hclAttestationSignature)
	for i := hclHWReportOffset; i < hclDataOffset; i++ {
		raw[i] = byte(i % hclMockFiller)
	}
	reportData := make([]byte, tdReportDataSize)
	digest := sha256.Sum256(varData)
	copy(reportData, digest[:])
	copy(raw[hclHWReportOffset+tdReportDataOffset:], reportData)
	binary.LittleEndian.PutUint32(raw[hclDataReportTypeOffset:], reportType)
	binary.LittleEndian.PutUint32(raw[hclDataVariableDataSizeOffset:], uint32(len(varData))) //nolint:gosec // test data
	copy(raw[hclAttestationReportSize:], varData)
	return &mockHCLReport{raw: raw, varData: varData, tdReport: raw[hclHWReportOffset : hclHWReportOffset+hclTDReportSize]}
}

func TestParseHCLReport(t *testing.T) {
	userData := bytes.Repeat([]byte{testUserDataOctet}, sha512.Size)
	mock := newMockHCLReport(t, userData, hclTDXReportType)

	report, err := parseHCLReport(mock.raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(report.varData(), mock.varData) {
		t.Error("the variable data is not the one the report carries")
	}
	if err := report.commitsTo(userData); err != nil {
		t.Errorf("a report that names the user data: %v", err)
	}
	if err := report.commitsTo(bytes.Repeat([]byte{testOtherUserDataOctet}, len(userData))); err == nil {
		t.Error("a report that names other user data was accepted")
	}
	tdReport, err := report.tdReport()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tdReport, mock.tdReport) {
		t.Error("the TD report is not the one nested in the HCL report")
	}
	if err := checkTDReportData(tdReport, report.reportData()); err != nil {
		t.Errorf("a TD report that carries SHA-256 of the variable data: %v", err)
	}

	if _, err := parseHCLReport(mock.raw[:hclAttestationReportSize-1]); err == nil {
		t.Error("a report shorter than its fixed section was accepted")
	}
	if _, err := parseHCLReport(mock.raw[:len(mock.raw)-1]); err == nil {
		t.Error("a report shorter than the variable data it declares was accepted")
	}
	unsigned := bytes.Clone(mock.raw)
	binary.LittleEndian.PutUint32(unsigned, hclAttestationSignature+1)
	if _, err := parseHCLReport(unsigned); err == nil {
		t.Error("a report without the signature of an HCL report was accepted")
	}
	unknown := bytes.Clone(mock.raw)
	binary.LittleEndian.PutUint32(unknown[hclDataReportTypeOffset:], unknownHCLReportType)
	if _, err := parseHCLReport(unknown); err == nil {
		t.Error("a report that nests an unknown hardware report type was accepted")
	}
	snp, err := parseHCLReport(newMockHCLReport(t, userData, hclSNPReportType).raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snp.tdReport(); err == nil {
		t.Error("a report that nests an SEV-SNP report gave a TD report")
	}
}
