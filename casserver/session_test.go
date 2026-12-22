package casserver

import (
	"testing"
	"time"

	"github.com/TWI-Unified-Model/tacra/constants"
	"github.com/stretchr/testify/require"
)

func TestSessionsMintAndConsume(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	s := newSessions(clock)

	ss := session{kind: constants.FreshnessKindPresentNonce, target: "spiffe://example.org", credentialType: "x509", hint: "internal",
		workloadID: "workload-1", clientID: "client-1", expires: now.Add(5 * time.Minute)}
	handle, err := s.mint(ss)
	require.NoError(t, err)
	require.Len(t, handle, constants.PresentNonceHandleIssuedOctets)

	t.Run("a Handle never issued is unknown", func(t *testing.T) {
		_, err := s.consume(make([]byte, constants.PresentNonceHandleIssuedOctets), constants.FreshnessKindPresentNonce, ss.target, "x509", "internal", "workload-1", ss.clientID)
		require.ErrorIs(t, err, ErrUnknownHandle)
	})
	t.Run("another Target is not correlated", func(t *testing.T) {
		_, err := s.consume(handle, constants.FreshnessKindPresentNonce, "https://other.example", "x509", "internal", "workload-1", ss.clientID)
		require.ErrorIs(t, err, ErrNotCorrelated)
	})
	t.Run("another Freshness Kind is not correlated", func(t *testing.T) {
		_, err := s.consume(handle, constants.FreshnessKindPresentEpoch, ss.target, "x509", "internal", "workload-1", ss.clientID)
		require.ErrorIs(t, err, ErrNotCorrelated)
	})
	t.Run("another Workload is not correlated", func(t *testing.T) {
		_, err := s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "x509", "internal", "workload-2", ss.clientID)
		require.ErrorIs(t, err, ErrNotCorrelated)
	})
	t.Run("another Client is not correlated", func(t *testing.T) {
		_, err := s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "x509", "internal", "workload-1", "client-2")
		require.ErrorIs(t, err, ErrNotCorrelated)
	})
	t.Run("a Credential Type named at initiation must be repeated", func(t *testing.T) {
		_, err := s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "wic", "internal", "workload-1", ss.clientID)
		require.ErrorIs(t, err, ErrNotCorrelated)
		_, err = s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "", "internal", "workload-1", ss.clientID)
		require.ErrorIs(t, err, ErrNotCorrelated)
	})
	t.Run("a Credential Hint named at initiation must be repeated", func(t *testing.T) {
		_, err := s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "x509", "external", "workload-1", ss.clientID)
		require.ErrorIs(t, err, ErrNotCorrelated)
	})
	t.Run("the matching second call consumes the Handle once", func(t *testing.T) {
		got, err := s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "x509", "internal", "workload-1", ss.clientID)
		require.NoError(t, err)
		require.Equal(t, ss, got)
		_, err = s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "x509", "internal", "workload-1", ss.clientID)
		require.ErrorIs(t, err, ErrUnknownHandle, "a present-nonce Handle is single use")
	})
}

func TestSessionsOmittedTypeAndHintMayBeNamed(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	s := newSessions(func() time.Time { return now })
	ss := session{kind: constants.FreshnessKindPresentNonce, target: "spiffe://example.org",
		workloadID: "workload-1", clientID: "client-1", expires: now.Add(time.Minute)}
	handle, err := s.mint(ss)
	require.NoError(t, err)

	got, err := s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "x509", "internal", "workload-1", ss.clientID)
	require.NoError(t, err)
	require.Equal(t, ss, got)
}

func TestSessionsExpire(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	s := newSessions(func() time.Time { return now })
	ss := session{kind: constants.FreshnessKindPresentNonce, target: "spiffe://example.org",
		workloadID: "workload-1", clientID: "client-1", expires: now.Add(time.Minute)}
	handle, err := s.mint(ss)
	require.NoError(t, err)

	now = now.Add(time.Minute + time.Second)
	_, err = s.consume(handle, constants.FreshnessKindPresentNonce, ss.target, "", "", "workload-1", ss.clientID)
	require.ErrorIs(t, err, ErrUnknownHandle)

	// a new initiation sweeps the expired session
	_, err = s.mint(ss)
	require.NoError(t, err)
	require.Len(t, s.byID, 1)
}

func TestSessionsRememberReplacesTheSameInitiation(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	s := newSessions(func() time.Time { return now })
	handle := []byte("0123456789abcdef0123456789abcdef")
	ss := session{kind: constants.FreshnessKindPresentNonce, target: "https://vault.example",
		workloadID: "workload-1", clientID: "client-1", expires: now.Add(time.Minute)}
	s.remember(handle, ss)
	s.remember(handle, ss)
	require.Len(t, s.byID[string(hexKey(handle))], 1)
}
