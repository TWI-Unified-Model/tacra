package azuretdx

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// The vTPM of an Azure confidential VM serves two things that must not be
// confused: the HCL report at one NV index, which nests the TD report and
// names the 64 octets last written to a second NV index as its user data;
// and quotes signed by the HCL attestation key, whose public half the HCL
// publishes in the variable data of its report as the HCLAkPub JWK.
const (
	vtpmHCLReportNVIndex = tpmutil.Handle(0x01400001)
	vtpmUserDataNVIndex  = tpmutil.Handle(0x01400002)
	vtpmAKHandle         = tpmutil.Handle(0x81000003)
)

const (
	// The HCL renews its report when the NV index of the report is read, and
	// not more than once in 2 s. A read within 2 s of a renewal returns the
	// report of that renewal, also when the user data was written after it.
	// After such a report the next attempt waits this long: the 2 s and a
	// margin.
	vtpmReportRenewalWait = 2200 * time.Millisecond

	// The attempts at the write and read of the HCL report, and at the PCR
	// read and the quote. A PCR extended between those two commands makes the
	// quote cover values it does not carry, so they are tried again.
	vtpmMaxAttempts = 3

	// TPM2_PCR_Read answers at most eight digests a call.
	vtpmPCRReadBatch = 8

	vtpmPCRDigestSize = sha256.Size

	// The PCRs a three-octet TPMS_PCR_SELECTION can name, eight an octet: the
	// selection that go-tpm encodes and the Azure vTPM accepts.
	vtpmPCRSlotLimit = 8 * 3
)

// defaultVTPMDevicePaths are the vTPM devices tried, the resource manager
// first: /dev/tpm0 admits one user at a time, and the Workload is rarely the
// only user of the TPM on the VM.
var defaultVTPMDevicePaths = []string{"/dev/tpmrm0", "/dev/tpm0"}

// checkPCRSelection checks that slots name at least one PCR, in strictly
// ascending order, each one that a TPMS_PCR_SELECTION of three octets can
// name.
func checkPCRSelection(slots []int) error {
	if len(slots) == 0 {
		return errors.New("azuretdx: the vTPM quote must cover at least one PCR")
	}
	for i, slot := range slots {
		if slot < 0 || slot >= vtpmPCRSlotLimit {
			return fmt.Errorf("azuretdx: PCR %d is not one of PCRs 0 to %d", slot, vtpmPCRSlotLimit-1)
		}
		if i > 0 && slot <= slots[i-1] {
			return fmt.Errorf("azuretdx: the PCRs %v are not in strictly ascending order", slots)
		}
	}
	return nil
}

// tpmSession is the vTPM device, open, as the commands the back-end issues to
// it. The tests replace it with a mock.
type tpmSession interface {
	writeUserData(userData []byte) error
	readHCLReport() ([]byte, error)
	readPCRs(selection tpm2.PCRSelection) (map[int][]byte, error)
	quote(qualifyingData []byte, selection tpm2.PCRSelection) (attestation, signature []byte, err error)
	Close() error
}

// vtpm reaches the vTPM. Each operation opens the device and closes it again.
type vtpm struct {
	open func() (tpmSession, error)
	// sleep waits between two attempts at the HCL report. The tests replace
	// it.
	sleep func(time.Duration)
}

// newVTPM returns a vtpm that opens the first of devicePaths that opens.
func newVTPM(devicePaths []string) *vtpm {
	open := func() (tpmSession, error) {
		device, err := openVTPM(devicePaths)
		if err != nil {
			return nil, err
		}
		return deviceSession{device: device}, nil
	}
	return &vtpm{open: open, sleep: time.Sleep}
}

// hclReportLock serializes the write and the read of the HCL report within
// this process; the attempts of HCLReport cover writers in other processes.
var hclReportLock sync.Mutex

// HCLReport writes userData as the user data of the HCL and reads the HCL
// report back at once: the HCL renews the report on that read. A report that
// names other user data was renewed less than 2 s ago, for an earlier request
// or for another writer. HCLReport then waits until a read renews the report
// again, and tries again.
func (v *vtpm) HCLReport(userData []byte) ([]byte, error) {
	hclReportLock.Lock()
	defer hclReportLock.Unlock()

	session, err := v.open()
	if err != nil {
		return nil, err
	}
	defer session.Close()

	var stale error
	for attempt := 1; attempt <= vtpmMaxAttempts; attempt++ {
		if attempt > 1 {
			v.sleep(vtpmReportRenewalWait)
		}
		if err := session.writeUserData(userData); err != nil {
			return nil, err
		}
		raw, err := session.readHCLReport()
		if err != nil {
			return nil, err
		}
		report, err := parseHCLReport(raw)
		if err != nil {
			return nil, err
		}
		if err := report.commitsTo(userData); err != nil {
			stale = fmt.Errorf("%w (attempt %d of %d)", err, attempt, vtpmMaxAttempts)
			continue
		}
		return raw, nil
	}
	return nil, stale
}

// vtpmQuote is a TPM2_Quote by the HCL attestation key: the marshalled
// TPMS_ATTEST, the bare RSASSA signature over it, and the SHA-256 PCR values
// it covers, in ascending slot order.
type vtpmQuote struct {
	report    []byte
	signature []byte
	pcrValues [][]byte
}

// TPMQuote quotes the given SHA-256 PCRs, ascending, with qualifyingData as
// the qualifying data.
func (v *vtpm) TPMQuote(qualifyingData []byte, slots []int) (*vtpmQuote, error) {
	session, err := v.open()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	return quoteVTPM(session, qualifyingData, slots)
}

// quoteVTPM reads the selected PCRs and quotes them, and tries again when the
// values read do not hash to the digest quoted.
func quoteVTPM(session tpmSession, qualifyingData []byte, slots []int) (*vtpmQuote, error) {
	selection := tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: slots}

	var raced error
	for attempt := 1; attempt <= vtpmMaxAttempts; attempt++ {
		pcrValues, err := readPCRs(session, selection)
		if err != nil {
			return nil, err
		}
		attestation, rawSignature, err := session.quote(qualifyingData, selection)
		if err != nil {
			return nil, err
		}
		signature, err := rsaSSASignature(rawSignature)
		if err != nil {
			return nil, err
		}
		quoted, err := quotedPCRDigest(attestation, qualifyingData, selection)
		if err != nil {
			return nil, err
		}
		observed := sha256.Sum256(bytes.Join(pcrValues, nil))
		if !bytes.Equal(observed[:], quoted) {
			raced = fmt.Errorf("azuretdx: the PCR values read do not hash to the quoted digest (attempt %d of %d)", attempt, vtpmMaxAttempts)
			continue
		}
		return &vtpmQuote{report: attestation, signature: signature, pcrValues: pcrValues}, nil
	}
	return nil, raced
}

// readPCRs returns the selected digests in ascending slot order, the order in
// which the TPM hashes them into the quoted digest, reading them a batch at a
// time.
func readPCRs(session tpmSession, selection tpm2.PCRSelection) ([][]byte, error) {
	values := make([][]byte, 0, len(selection.PCRs))
	for start := 0; start < len(selection.PCRs); start += vtpmPCRReadBatch {
		batch := tpm2.PCRSelection{
			Hash: selection.Hash,
			PCRs: selection.PCRs[start:min(start+vtpmPCRReadBatch, len(selection.PCRs))],
		}
		read, err := session.readPCRs(batch)
		if err != nil {
			return nil, err
		}
		for _, slot := range batch.PCRs {
			value, ok := read[slot]
			if !ok || len(value) != vtpmPCRDigestSize {
				return nil, fmt.Errorf("azuretdx: the vTPM did not return a SHA-256 value for PCR %d", slot)
			}
			values = append(values, value)
		}
	}
	return values, nil
}

// rsaSSASignature takes the signature out of its TPMT_SIGNATURE: the Verifier
// checks the bare RSA signature against HCLAkPub.
func rsaSSASignature(raw []byte) ([]byte, error) {
	signature, err := tpm2.DecodeSignature(bytes.NewBuffer(raw))
	if err != nil {
		return nil, fmt.Errorf("azuretdx: the vTPM signature: %w", err)
	}
	if signature.Alg != tpm2.AlgRSASSA || signature.RSA == nil {
		return nil, fmt.Errorf("azuretdx: the vTPM signed with scheme %#x, not RSASSA", uint16(signature.Alg))
	}
	if signature.RSA.HashAlg != tpm2.AlgSHA256 {
		return nil, fmt.Errorf("azuretdx: the vTPM signed over hash %#x, not SHA-256", uint16(signature.RSA.HashAlg))
	}
	return signature.RSA.Signature, nil
}

// quotedPCRDigest reads back what the TPM signed, checks that it is a quote
// over this qualifying data and selection, and returns the PCR digest it
// quotes.
func quotedPCRDigest(attestation, qualifyingData []byte, selection tpm2.PCRSelection) ([]byte, error) {
	data, err := tpm2.DecodeAttestationData(attestation)
	if err != nil {
		return nil, fmt.Errorf("azuretdx: the quoted TPMS_ATTEST: %w", err)
	}
	// DecodeAttestationData fills AttestedQuoteInfo only for a quote.
	if data.AttestedQuoteInfo == nil {
		return nil, fmt.Errorf("azuretdx: the vTPM attested structure %#x, not a quote", uint16(data.Type))
	}
	if !bytes.Equal(data.ExtraData, qualifyingData) {
		return nil, errors.New("azuretdx: the quote does not carry the qualifying data asked for")
	}
	quoted := data.AttestedQuoteInfo.PCRSelection
	if quoted.Hash != selection.Hash || !slices.Equal(quoted.PCRs, selection.PCRs) {
		return nil, fmt.Errorf("azuretdx: the quote covers PCRs %v in bank %#x, not %v in bank %#x", quoted.PCRs, uint16(quoted.Hash), selection.PCRs, uint16(selection.Hash))
	}
	if len(data.AttestedQuoteInfo.PCRDigest) != vtpmPCRDigestSize {
		return nil, fmt.Errorf("azuretdx: the quote carries a %d-octet PCR digest, not %d", len(data.AttestedQuoteInfo.PCRDigest), vtpmPCRDigestSize)
	}
	return data.AttestedQuoteInfo.PCRDigest, nil
}

// deviceSession issues the commands of tpmSession to a vTPM device.
type deviceSession struct {
	device io.ReadWriteCloser
}

func (s deviceSession) writeUserData(userData []byte) error {
	return writeNVIndex(s.device, vtpmUserDataNVIndex, userData)
}

func (s deviceSession) readHCLReport() ([]byte, error) {
	raw, err := tpm2.NVReadEx(s.device, vtpmHCLReportNVIndex, tpm2.HandleOwner, "", 0)
	if err != nil {
		return nil, fmt.Errorf("azuretdx: reading the HCL report from NV index %#x: %w", uint32(vtpmHCLReportNVIndex), err)
	}
	return raw, nil
}

func (s deviceSession) readPCRs(selection tpm2.PCRSelection) (map[int][]byte, error) {
	read, err := tpm2.ReadPCRs(s.device, selection)
	if err != nil {
		return nil, fmt.Errorf("azuretdx: reading PCRs %v: %w", selection.PCRs, err)
	}
	return read, nil
}

// quote quotes with the HCL attestation key. AlgNull selects the scheme of the
// key, RSASSA-SHA256 for that key, which rsaSSASignature checks.
func (s deviceSession) quote(qualifyingData []byte, selection tpm2.PCRSelection) ([]byte, []byte, error) {
	attestation, signature, err := tpm2.QuoteRaw(s.device, vtpmAKHandle, "", "", qualifyingData, selection, tpm2.AlgNull)
	if err != nil {
		return nil, nil, fmt.Errorf("azuretdx: TPM2_Quote with the HCL attestation key at %#x: %w", uint32(vtpmAKHandle), err)
	}
	return attestation, signature, nil
}

func (s deviceSession) Close() error {
	return s.device.Close()
}

// writeNVIndex writes data to an NV index, defining the index first when it is
// not defined, and defining it again when it is defined for another size.
func writeNVIndex(device io.ReadWriter, index tpmutil.Handle, data []byte) error {
	if len(data) > math.MaxUint16 {
		return fmt.Errorf("azuretdx: NV index %#x cannot hold %d octets", uint32(index), len(data))
	}
	public, readErr := tpm2.NVReadPublic(device, index)
	switch {
	case readErr != nil:
		// The index is not defined, or the transport failed: the define that
		// follows tells the two apart.
		if err := defineNVIndex(device, index, len(data)); err != nil {
			return fmt.Errorf("%w (NV index %#x did not read back: %w)", err, uint32(index), readErr)
		}
	case int(public.DataSize) != len(data):
		// The index of the user data belongs to whoever last defined it, so
		// one of another size is released and defined again.
		if err := tpm2.NVUndefineSpace(device, "", tpm2.HandleOwner, index); err != nil {
			return fmt.Errorf("azuretdx: releasing the %d-octet NV index %#x: %w", public.DataSize, uint32(index), err)
		}
		if err := defineNVIndex(device, index, len(data)); err != nil {
			return err
		}
	}
	if err := tpm2.NVWrite(device, tpm2.HandleOwner, index, "", data, 0); err != nil {
		return fmt.Errorf("azuretdx: writing %d octets to NV index %#x: %w", len(data), uint32(index), err)
	}
	return nil
}

// defineNVIndex defines an NV index of size octets that the owner reads and
// writes. It does not call tpm2.NVDefineSpace, which fixes SHA-1 as the name
// algorithm: tpm2_nvdefine and az-cvm-vtpm define this index with SHA-256.
func defineNVIndex(device io.ReadWriter, index tpmutil.Handle, size int) error {
	public := tpm2.NVPublic{
		NVIndex:    index,
		NameAlg:    tpm2.AlgSHA256,
		Attributes: tpm2.AttrOwnerWrite | tpm2.AttrOwnerRead,
		DataSize:   uint16(size), //nolint:gosec // bounded by writeNVIndex
	}
	owner := tpm2.AuthCommand{Session: tpm2.HandlePasswordSession, Attributes: tpm2.AttrContinueSession}
	if err := tpm2.NVDefineSpaceEx(device, tpm2.HandleOwner, "", public, owner); err != nil {
		return fmt.Errorf("azuretdx: defining NV index %#x for %d octets: %w", uint32(index), size, err)
	}
	return nil
}
