package azuretdx

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// imdsTDQuoteURL is the endpoint of the Azure Instance Metadata Service
// (IMDS) that turns a TD report into a TDX quote. It is link-local plain HTTP.
const imdsTDQuoteURL = "http://169.254.169.254/acc/tdquote"

const (
	imdsTimeout          = 30 * time.Second
	imdsMaxResponseBytes = 1 << 20
)

// imds posts TD reports to IMDS.
type imds struct {
	endpoint string
	client   *http.Client
}

// newIMDS returns a client of IMDS that does not use a proxy: a metadata
// endpoint is never reached through HTTP_PROXY, which would hand the TD report
// to whoever sets the environment of the Workload.
func newIMDS() *imds {
	return &imds{
		endpoint: imdsTDQuoteURL,
		client:   &http.Client{Transport: &http.Transport{Proxy: nil}},
	}
}

// TDQuote exchanges a TD report for a TDX quote. Both travel as unpadded
// base64url.
func (m *imds) TDQuote(ctx context.Context, tdReport []byte) ([]byte, error) {
	body, err := json.Marshal(struct {
		Report string `json:"report"`
	}{Report: base64.RawURLEncoding.EncodeToString(tdReport)})
	if err != nil {
		return nil, fmt.Errorf("azuretdx: IMDS request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, imdsTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("azuretdx: IMDS request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := m.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("azuretdx: IMDS TD quote: %w", err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, imdsMaxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("azuretdx: IMDS TD quote response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("azuretdx: IMDS answered the TD quote request with HTTP %s: %s", response.Status, strings.TrimSpace(string(payload)))
	}
	var decoded struct {
		Quote string `json:"quote"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return nil, fmt.Errorf("azuretdx: the IMDS TD quote response is not JSON: %w", err)
	}
	if decoded.Quote == "" {
		return nil, errors.New("azuretdx: the IMDS answer does not carry a quote")
	}
	// Padding is trimmed, so that a padded answer decodes as well.
	quote, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(decoded.Quote, "="))
	if err != nil {
		return nil, fmt.Errorf("azuretdx: the IMDS quote is not base64url: %w", err)
	}
	if len(quote) == 0 {
		return nil, errors.New("azuretdx: IMDS answered with an empty quote")
	}
	return quote, nil
}
