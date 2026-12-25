package azuretdx

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/TWI-Unified-Model/tacra/platform"
)

// MediaType is the media type of the Evidence of this back-end, the protobuf
// message AttestationEvidence that the package comment describes.
const MediaType = "application/vnd.hushmesh.azure-tdx-vtpm+proto"

// defaultPCRs are the SHA-256 PCRs the vTPM quotes unless WithPCRs names
// others: PCR 11, where systemd-stub measures a unified kernel image and with
// it the kernel command line, and PCR 15, where systemd measures the machine
// ID and the identity of the root file system. Both are extended only when the
// image boots a unified kernel image through systemd-stub; on another image
// they stay zero, and the image names its own PCRs with WithPCRs. PCR 16 is
// left out: any process with access to the TPM can reset it.
var defaultPCRs = []int{11, 15}

// varDataOperationSHA256 says that the report data of the TD report is the
// SHA-256 of var_data. The field holds 0 when unspecified, 1 when the report
// data is not derived from var_data, and 2 for SHA-256; 0 stays apart from the
// other two so that a field left out reads as neither.
const varDataOperationSHA256 = 2

// The field numbers of AttestationEvidence and TpmQuoteEvidence.
const (
	fieldQuote            protowire.Number = 1
	fieldUserData         protowire.Number = 2
	fieldVarData          protowire.Number = 3
	fieldVarDataOperation protowire.Number = 4
	fieldTPMQuote         protowire.Number = 5

	fieldTPMReport    protowire.Number = 1
	fieldTPMSignature protowire.Number = 2
	fieldTPMPCRValues protowire.Number = 3
)

// sources are the I/O of the back-end: the HCL report from the vTPM, the TDX
// quote from IMDS, and the vTPM quote. The tests replace them with a mock.
type sources interface {
	HCLReport(userData []byte) ([]byte, error)
	TDQuote(ctx context.Context, tdReport []byte) ([]byte, error)
	TPMQuote(qualifyingData []byte, slots []int) (*vtpmQuote, error)
}

// hardwareSources are the sources of a confidential VM.
type hardwareSources struct {
	*vtpm
	*imds
}

// AzureTDX is the back-end of an Intel TDX confidential VM on Azure. Keys are
// generated in guest memory.
type AzureTDX struct {
	sources     sources
	devicePaths []string
	pcrs        []int
	clock       func() time.Time
	localEpoch  []byte
}

// Option configures the back-end.
type Option func(*AzureTDX)

// WithPCRs names the SHA-256 PCRs the vTPM quotes, in ascending order, in
// place of 11 and 15.
func WithPCRs(slots []int) Option {
	return func(p *AzureTDX) {
		p.pcrs = slices.Clone(slots)
	}
}

// WithVTPMDevice names the vTPM device, in place of /dev/tpmrm0 and then
// /dev/tpm0.
func WithVTPMDevice(path string) Option {
	return func(p *AzureTDX) {
		p.devicePaths = []string{path}
	}
}

// WithClock sets the clock used for the absent-timestamp freshness element.
func WithClock(clock func() time.Time) Option {
	return func(p *AzureTDX) {
		p.clock = clock
	}
}

// WithLocalEpoch sets the epoch identifier held locally for absent-epoch.
func WithLocalEpoch(epoch []byte) Option {
	return func(p *AzureTDX) {
		p.localEpoch = slices.Clone(epoch)
	}
}

// withSources replaces the vTPM and IMDS (tests use a mock).
func withSources(s sources) Option {
	return func(p *AzureTDX) {
		p.sources = s
	}
}

// NewAzureTDX returns the back-end, reaching the vTPM device and IMDS.
func NewAzureTDX(opts ...Option) (*AzureTDX, error) {
	p := &AzureTDX{
		devicePaths: slices.Clone(defaultVTPMDevicePaths),
		pcrs:        slices.Clone(defaultPCRs),
		clock:       time.Now,
	}
	for _, opt := range opts {
		opt(p)
	}
	if err := checkPCRSelection(p.pcrs); err != nil {
		return nil, err
	}
	if p.sources == nil {
		p.sources = hardwareSources{vtpm: newVTPM(p.devicePaths), imds: newIMDS()}
	}
	return p, nil
}

// Name implements platform.Plugin.
func (p *AzureTDX) Name() string {
	return "azure-tdx"
}

// GenerateCEK implements platform.Plugin.
func (p *AzureTDX) GenerateCEK(alg platform.EncryptionAlgorithm) (*platform.KeyPair, error) {
	switch alg {
	case platform.EncryptionAlgorithmECDHP256:
		return platform.NewP256KeyPair()
	case platform.EncryptionAlgorithmRSA2048:
		return platform.NewRSA2048KeyPair()
	case platform.EncryptionAlgorithmMLKEM768P256:
		return platform.NewMLKEM768P256KeyPair()
	default:
		return nil, fmt.Errorf("%w: %d", platform.ErrUnsupportedEncryptionAlgorithm, alg)
	}
}

// GenerateCSK implements platform.Plugin.
func (p *AzureTDX) GenerateCSK(alg platform.SigningAlgorithm) (*platform.KeyPair, error) {
	switch alg {
	case platform.SigningAlgorithmUnspecified, platform.SigningAlgorithmECDSAP256:
		return platform.NewP256KeyPair()
	case platform.SigningAlgorithmECDSAP384:
		return platform.NewP384KeyPair()
	case platform.SigningAlgorithmRSA2048:
		return platform.NewRSA2048KeyPair()
	default:
		return nil, fmt.Errorf("%w: %d", platform.ErrUnsupportedSigningAlgorithm, alg)
	}
}

// LocalEpoch implements platform.Plugin.
func (p *AzureTDX) LocalEpoch() []byte {
	return slices.Clone(p.localEpoch)
}

// AttestationPublicKey implements platform.Plugin. The Evidence carries its
// own keys: the TDX quote is certified by the Quoting Enclave, and the vTPM
// quote by HCLAkPub, which the HCL variable data publishes. It returns nil.
func (p *AzureTDX) AttestationPublicKey() *ecdsa.PublicKey {
	return nil
}

// GenerateEvidence implements platform.Plugin, for Enrollment and Retrieval.
func (p *AzureTDX) GenerateEvidence(req platform.EvidenceRequest) (*platform.Evidence, error) {
	element, err := platform.FreshnessElement(req, p.clock())
	if err != nil {
		return nil, err
	}
	subject, err := platform.Subject(req)
	if err != nil {
		return nil, err
	}
	bindingValue := platform.BindingValue(element, req.Target, subject, req.Ciphers)
	userData := bindingValue[:]

	// The vTPM quote comes first: a freshness element too long to be its
	// qualifying data then fails before the shared NV index is written.
	tpmQuote, err := p.sources.TPMQuote(element, slices.Clone(p.pcrs))
	if err != nil {
		return nil, err
	}
	raw, err := p.sources.HCLReport(userData)
	if err != nil {
		return nil, err
	}
	report, err := parseHCLReport(raw)
	if err != nil {
		return nil, err
	}
	// The vTPM source checks this already; checking it here as well keeps a
	// stale report away from IMDS whatever the source.
	if err := report.commitsTo(userData); err != nil {
		return nil, err
	}
	tdReport, err := report.tdReport()
	if err != nil {
		return nil, err
	}
	// As in the TDX back-end of the platform module: fail here rather than
	// hand out Evidence that the Verifier would refuse.
	reportData := report.reportData()
	if err := checkTDReportData(tdReport, reportData); err != nil {
		return nil, err
	}
	quote, err := p.sources.TDQuote(context.Background(), tdReport)
	if err != nil {
		return nil, err
	}
	if err := checkQuote(quote, reportData); err != nil {
		return nil, err
	}

	evidence := attestationEvidence{
		quote:            quote,
		userData:         userData,
		varData:          report.varData(),
		varDataOperation: varDataOperationSHA256,
		tpmQuote:         tpmQuote,
	}
	// The claims of the other back-ends: the CAI reads the freshness element
	// from them, as for absent-timestamp it exists only here.
	claims, err := cbor.Marshal(map[string]any{
		platform.TSMClaimFreshnessKind:    int32(req.FreshnessKind),
		platform.TSMClaimFreshnessElement: element,
		platform.TSMClaimTarget:           req.Target,
		platform.TSMClaimBindingValue:     userData,
	})
	if err != nil {
		return nil, fmt.Errorf("azuretdx: claims CBOR: %w", err)
	}
	return &platform.Evidence{Token: evidence.marshal(), MediaType: MediaType, Claims: claims}, nil
}

// attestationEvidence is the message AttestationEvidence of the package
// comment, field for field.
type attestationEvidence struct {
	quote            []byte
	userData         []byte
	varData          []byte
	varDataOperation uint32
	tpmQuote         *vtpmQuote
}

// marshal encodes the message as proto3 does: the fields in number order,
// empty fields left out, and every element of a repeated field kept.
func (e attestationEvidence) marshal() []byte {
	var b []byte
	b = appendBytesField(b, fieldQuote, e.quote)
	b = appendBytesField(b, fieldUserData, e.userData)
	b = appendBytesField(b, fieldVarData, e.varData)
	if e.varDataOperation != 0 {
		b = protowire.AppendTag(b, fieldVarDataOperation, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(e.varDataOperation))
	}
	if e.tpmQuote != nil {
		var encodedTPMQuote []byte
		encodedTPMQuote = appendBytesField(encodedTPMQuote, fieldTPMReport, e.tpmQuote.report)
		encodedTPMQuote = appendBytesField(encodedTPMQuote, fieldTPMSignature, e.tpmQuote.signature)
		for _, value := range e.tpmQuote.pcrValues {
			encodedTPMQuote = protowire.AppendTag(encodedTPMQuote, fieldTPMPCRValues, protowire.BytesType)
			encodedTPMQuote = protowire.AppendBytes(encodedTPMQuote, value)
		}
		b = protowire.AppendTag(b, fieldTPMQuote, protowire.BytesType)
		b = protowire.AppendBytes(b, encodedTPMQuote)
	}
	return b
}

// appendBytesField appends a bytes field, or nothing when value is empty, as
// proto3 leaves out a field that holds its default.
func appendBytesField(b []byte, number protowire.Number, value []byte) []byte {
	if len(value) == 0 {
		return b
	}
	b = protowire.AppendTag(b, number, protowire.BytesType)
	return protowire.AppendBytes(b, value)
}
