package azuretdx

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIMDSTDQuote(t *testing.T) {
	tdReport := []byte("a TD report")
	quote := []byte("a TDX quote, signed")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		var request struct {
			Report string `json:"report"`
		}
		if r.Method != http.MethodPost || json.Unmarshal(body, &request) != nil || request.Report != base64.RawURLEncoding.EncodeToString(tdReport) {
			// A quote in the body as well: the status alone must refuse it.
			w.WriteHeader(http.StatusBadRequest)
			if err := json.NewEncoder(w).Encode(map[string]string{"quote": base64.RawURLEncoding.EncodeToString(quote)}); err != nil {
				t.Error(err)
			}
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]string{"quote": base64.RawURLEncoding.EncodeToString(quote)}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()

	client := &imds{endpoint: server.URL, client: server.Client()}
	got, err := client.TDQuote(context.Background(), tdReport)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, quote) {
		t.Errorf("quote %q, expected %q", got, quote)
	}
	if _, err := client.TDQuote(context.Background(), []byte("another TD report")); err == nil {
		t.Error("an HTTP 400 answer was accepted")
	}
}
