package casserver

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// The vectors of the TACRA Binding (Binding Credential Keys to Evidence).
// Two programs that do not share any code, with each other or with this
// package, computed each binding input and each binding value from the text
// of TACRA.
var bindingVectors = []struct {
	// name says which case the vector covers.
	name string
	// The four values that the binding covers: the freshness element, in
	// hexadecimal (empty for the Freshness Kind absent-none); the Target; a
	// placeholder for the CSR (Enrollment) or CEKpub (Retrieval); and the
	// list of acceptable algorithms.
	freshnessHex string
	target       string
	subject      string
	ciphers      []string
	// What the binding produces from them, in hexadecimal: the binding
	// input, and the binding value, which is the SHA-512 of that input.
	inputHex string
	valueHex string
}{
	{
		name:         "Enrollment, two algorithms",
		freshnessHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		target:       "https://db-nonce.tacra.example",
		subject:      "csr-der",
		ciphers:      []string{"ecdsa-p384-sha384", "ecdsa-p256-sha256"},
		inputHex:     "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000001e68747470733a2f2f64622d6e6f6e63652e74616372612e6578616d706c65000000076373722d6465720000002a0000001165636473612d703338342d7368613338340000001165636473612d703235362d736861323536",
		valueHex:     "8603756f13b8e86451bfbbe49198df871e7695f6f83cf94fffc8f3c13abdd851db8d5591816cc9412a2ea921f3354209ffec88d720980f5f6a727a8885086a1d",
	},
	{
		name:         "Enrollment, the same algorithms in the other order",
		freshnessHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		target:       "https://db-nonce.tacra.example",
		subject:      "csr-der",
		ciphers:      []string{"ecdsa-p256-sha256", "ecdsa-p384-sha384"},
		inputHex:     "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000001e68747470733a2f2f64622d6e6f6e63652e74616372612e6578616d706c65000000076373722d6465720000002a0000001165636473612d703235362d7368613235360000001165636473612d703338342d736861333834",
		valueHex:     "e5604c63e62a4b2beb8695f6cdf52516bc0477d9ea1f84efa9a0c9714c6b4d6b42a673bc021fd60feaf715838463ef8eaedb49c82df415e1dbc98aed2ced8a5d",
	},
	{
		name:         "Enrollment, one algorithm",
		freshnessHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		target:       "https://db-nonce.tacra.example",
		subject:      "csr-der",
		ciphers:      []string{"ecdsa-p256-sha256"},
		inputHex:     "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000001e68747470733a2f2f64622d6e6f6e63652e74616372612e6578616d706c65000000076373722d646572000000150000001165636473612d703235362d736861323536",
		valueHex:     "c01a8efd0bde98c054c6799050f6a718ac1403dff2e100ae80ff5484f9977c9f296c2d9c50572eee357bbf3ea261cdce8e0e70eb98b7f778945c6ee3467a7b72",
	},
	{
		name:         "Retrieval, two algorithms",
		freshnessHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		target:       "https://ledger-nonce.tacra.example",
		subject:      "cek-pub",
		ciphers:      []string{"MLKEM768-P256+HKDF-SHA256+AES-256-GCM", "DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"},
		inputHex:     "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000002268747470733a2f2f6c65646765722d6e6f6e63652e74616372612e6578616d706c650000000763656b2d7075620000005e000000254d4c4b454d3736382d503235362b484b44462d5348413235362b4145532d3235362d47434d0000003144484b454d28502d3235362c20484b44462d534841323536292b484b44462d5348413235362b4145532d3235362d47434d",
		valueHex:     "04a8b68b7feeaef175c263ffb935911570180badd1098dff414934a2567dd8e044aff6309c62277cda5d424378a792475f19b4ce36b94f5eac2efefacbdf8e4f",
	},
	{
		name:         "Retrieval, one algorithm, the Freshness Kind absent-none",
		freshnessHex: "",
		target:       "https://ledger-nonce.tacra.example",
		subject:      "cek-pub",
		ciphers:      []string{"DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"},
		inputHex:     "000000000000002268747470733a2f2f6c65646765722d6e6f6e63652e74616372612e6578616d706c650000000763656b2d707562000000350000003144484b454d28502d3235362c20484b44462d534841323536292b484b44462d5348413235362b4145532d3235362d47434d",
		valueHex:     "d3c4ff9a50db4a2fa2d7b534e3cb99527061b563c980a062a40eefec991c9f6dacd6b702ec02da6f506d543a7b6351103710e6c41cae6bcc7212c027cdff6b33",
	},
}

func TestBindingMatchesTheVectors(t *testing.T) {
	for _, v := range bindingVectors {
		t.Run(v.name, func(t *testing.T) {
			freshness, err := hex.DecodeString(v.freshnessHex)
			require.NoError(t, err)
			require.Equal(t, v.inputHex, hex.EncodeToString(BindingInput(freshness, v.target, []byte(v.subject), v.ciphers)))
			require.Equal(t, v.valueHex, hex.EncodeToString(BindingValue(freshness, v.target, []byte(v.subject), v.ciphers)))
		})
	}
}

func TestBindingInputEmptyValues(t *testing.T) {
	// absent-none and an empty list: an empty freshness element and an empty
	// list of acceptable algorithms, each framed with a zero length
	input := BindingInput(nil, "t", []byte("s"), nil)
	require.Equal(t, "00000000"+"00000001"+"74"+"00000001"+"73"+"00000000", hex.EncodeToString(input))
}
