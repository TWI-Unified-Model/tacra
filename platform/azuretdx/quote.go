package azuretdx

import (
	"bytes"
	"encoding/binary"
	"fmt"

	tdxabi "github.com/google/go-tdx-guest/abi"

	"github.com/TWI-Unified-Model/tacra/platform"
)

// The parts of an Intel TDX quote, version 4 (Intel TDX DCAP Quoting Library
// API, "Quote Format"), that the back-end checks: a 48-octet header, then the
// 584-octet TD quote body, whose last 64 octets are REPORTDATA, then the
// signature data, which starts with its length. The version, the TEE type and
// the size of REPORTDATA are those that go-tdx-guest exports; it does not
// export the sizes of the header and of the body, which are those of the TDX
// back-end of the platform module.
const (
	quoteHeaderSize        = 48
	quoteBodySize          = 584
	quoteSignatureSizeSize = 4
	quoteMinSize           = quoteHeaderSize + quoteBodySize + quoteSignatureSizeSize
	quoteVersionOffset     = 0
	quoteTEETypeOffset     = 4
	quoteReportDataStart   = quoteHeaderSize + quoteBodySize - tdxabi.ReportDataSize
	quoteReportDataEnd     = quoteReportDataStart + tdxabi.ReportDataSize
)

// checkQuote checks that IMDS answered with a version 4 TDX quote that
// carries reportData as its REPORTDATA, that is, a quote of the TD report it
// was given.
func checkQuote(quote, reportData []byte) error {
	if len(quote) < quoteMinSize ||
		binary.LittleEndian.Uint16(quote[quoteVersionOffset:]) != tdxabi.QuoteVersion ||
		binary.LittleEndian.Uint32(quote[quoteTEETypeOffset:]) != tdxabi.TeeTDX {
		return fmt.Errorf("azuretdx: IMDS answered with %d octets that are not a version 4 TDX quote", len(quote))
	}
	if !bytes.Equal(quote[quoteReportDataStart:quoteReportDataEnd], reportData) {
		return fmt.Errorf("azuretdx: the TDX quote does not carry SHA-256 of the HCL variable data: %w", platform.ErrReportDataMismatch)
	}
	return nil
}
