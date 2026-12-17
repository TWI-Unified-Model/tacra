package azuretdx

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	sevabi "github.com/google/go-sev-guest/abi"
	tdxabi "github.com/google/go-tdx-guest/abi"

	"github.com/TWI-Unified-Model/tacra/platform"
)

// The layout of the HCL report: HclReport and TdReport of the crate
// az-cvm-vtpm in github.com/kinvolk/azure-cvm-tooling (MIT), as #[repr(C)]
// structs on x86-64, so every multi-octet field is little-endian. The sums
// below are the ones those struct definitions add up; TestHCLReportLayout pins
// the absolute values.
const (
	// AttestationHeader: signature, version, report_size, request_type,
	// status and reserved[3], each a uint32.
	hclAttestationHeaderSize = 8 * hclFieldSize

	// The size of an SEV-SNP attestation report. It exceeds a TD report, so
	// it is MAX_REPORT_SIZE: hw_report is that wide even when it nests a TD
	// report.
	hclSNPReportSize = sevabi.ReportSize

	// The size of TdReport: ReportMac (256), tee_tcb_info (239), a reserved
	// gap (17) and TdInfo (512).
	hclTDReportSize = 256 + 239 + 17 + 512

	hclMaxReportSize = hclSNPReportSize

	hclHWReportOffset = hclAttestationHeaderSize
	hclDataOffset     = hclHWReportOffset + hclMaxReportSize

	// IgvmRequestData: data_size, version, report_type,
	// report_data_hash_type and variable_data_size, each a uint32, then the
	// variable data.
	hclDataReportTypeOffset       = hclDataOffset + 2*hclFieldSize
	hclDataVariableDataSizeOffset = hclDataOffset + 4*hclFieldSize
	hclIGVMRequestDataSize        = 5 * hclFieldSize

	// The size of AttestationReport, where the variable data starts.
	hclAttestationReportSize = hclDataOffset + hclIGVMRequestDataSize

	hclFieldSize = 4

	// The signature of the AttestationHeader, "HCLA" as a little-endian
	// uint32.
	hclAttestationSignature = 0x414c4348
)

// The report data of a TD report: after the report_type (4), a reserved field
// (12), cpu_svn (16), tee_tcb_info_hash (48) and tee_info_hash (48) of its
// ReportMac. The HCL fills it with SHA-256 of its variable data, followed by
// zeros.
const (
	tdReportDataOffset = 4 + 12 + 16 + 48 + 48
	tdReportDataSize   = tdxabi.ReportDataSize
)

// The hardware report types an HCL report can nest.
const (
	hclSNPReportType = 2
	hclTDXReportType = 4
)

// hclReport is a parsed HCL report. It keeps the original octets, as the
// nested TD report and the variable data must reach the Verifier exactly as
// the HCL wrote them.
type hclReport struct {
	raw              []byte
	reportType       uint32
	variableDataSize int
}

// parseHCLReport checks that raw is long enough for its fixed section and for
// the variable data it declares, that it starts with the signature of an HCL
// report, and that it nests a hardware report of a known type.
func parseHCLReport(raw []byte) (*hclReport, error) {
	if len(raw) < hclAttestationReportSize {
		return nil, fmt.Errorf("azuretdx: the HCL report is %d octets, shorter than its %d-octet fixed section", len(raw), hclAttestationReportSize)
	}
	if signature := binary.LittleEndian.Uint32(raw[:hclFieldSize]); signature != hclAttestationSignature {
		return nil, fmt.Errorf("azuretdx: the HCL report starts with %#x, not the signature %#x", signature, hclAttestationSignature)
	}
	declared := binary.LittleEndian.Uint32(raw[hclDataVariableDataSizeOffset : hclDataVariableDataSizeOffset+hclFieldSize])
	if uint64(len(raw)) < uint64(hclAttestationReportSize)+uint64(declared) {
		return nil, fmt.Errorf("azuretdx: the HCL report declares %d octets of variable data but carries %d", declared, len(raw)-hclAttestationReportSize)
	}
	reportType := binary.LittleEndian.Uint32(raw[hclDataReportTypeOffset : hclDataReportTypeOffset+hclFieldSize])
	if reportType != hclTDXReportType && reportType != hclSNPReportType {
		return nil, fmt.Errorf("azuretdx: the HCL report nests hardware report type %d, neither TDX (%d) nor SEV-SNP (%d)", reportType, hclTDXReportType, hclSNPReportType)
	}
	return &hclReport{raw: raw, reportType: reportType, variableDataSize: int(declared)}, nil
}

// varData returns the variable data of the HCL: JSON that carries the HCLAkPub
// JWK, the key of the vTPM quote, and the user data in hex.
func (r *hclReport) varData() []byte {
	return r.raw[hclAttestationReportSize : hclAttestationReportSize+r.variableDataSize]
}

// commitsTo checks that the report names userData as its user data, that is,
// that it is the report the write of this request produced. The HCL renews
// its report on a read, at most once in 2 s, and the NV index of the user
// data is shared, so a read can return an earlier report, made for the user
// data of an earlier request or of another writer.
func (r *hclReport) commitsTo(userData []byte) error {
	varData := r.varData()
	if len(varData) == 0 {
		return errors.New("azuretdx: the HCL report does not carry any variable data")
	}
	var declared struct {
		UserData string `json:"user-data"`
	}
	if err := json.Unmarshal(varData, &declared); err != nil {
		return fmt.Errorf("azuretdx: the HCL variable data is not JSON: %w", err)
	}
	if !strings.EqualFold(declared.UserData, hex.EncodeToString(userData)) {
		return errors.New("azuretdx: the HCL report names user data that this request did not write")
	}
	return nil
}

// tdReport returns the nested TD report, which IMDS turns into a quote. It is
// a subslice of the HCL report, as IMDS checks the MAC over the octets as the
// HCL wrote them.
func (r *hclReport) tdReport() ([]byte, error) {
	if r.reportType != hclTDXReportType {
		return nil, fmt.Errorf("azuretdx: the HCL report nests a report of type %d, not TDX", r.reportType)
	}
	return r.raw[hclHWReportOffset : hclHWReportOffset+hclTDReportSize], nil
}

// reportData returns the report data that the TD report, and so the TDX
// quote, must carry for this report: SHA-256 of the variable data, followed
// by zeros.
func (r *hclReport) reportData() []byte {
	digest := sha256.Sum256(r.varData())
	reportData := make([]byte, tdReportDataSize)
	copy(reportData, digest[:])
	return reportData
}

// checkTDReportData checks that the TD report carries reportData.
func checkTDReportData(tdReport, reportData []byte) error {
	if !bytes.Equal(tdReport[tdReportDataOffset:tdReportDataOffset+tdReportDataSize], reportData) {
		return fmt.Errorf("azuretdx: the TD report does not carry SHA-256 of the HCL variable data: %w", platform.ErrReportDataMismatch)
	}
	return nil
}
