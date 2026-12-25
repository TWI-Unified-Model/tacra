package platform

import (
	"encoding/hex"
	"testing"
)

// The vectors of the TACRA Binding. Two programs that do not share any code, with each other or with this package,
// computed each binding input and each binding value from the text of TACRA.
var bindingVectors = []struct {
	// name says which case the vector covers.
	name string
	// The four values that the binding covers: the freshness element, in hexadecimal (empty for the Freshness Kind
	// absent-none); the Target; a placeholder for the CSR (Enrollment) or CEKpub (Retrieval); and the list of
	// acceptable algorithms.
	freshnessHex string
	target       string
	subject      string
	ciphers      []string
	// What the binding produces from them, in hexadecimal: the binding input, and the binding value, which is the
	// SHA-512 of that input.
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
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(BindingInput(freshness, v.target, []byte(v.subject), v.ciphers)); got != v.inputHex {
				t.Fatalf("binding input %s, expected %s", got, v.inputHex)
			}
			value := BindingValue(freshness, v.target, []byte(v.subject), v.ciphers)
			if got := hex.EncodeToString(value[:]); got != v.valueHex {
				t.Fatalf("binding value %s, expected %s", got, v.valueHex)
			}
		})
	}
}

// The hardware vector of the TACRA Binding: the present-nonce Enrollment of a run on an AMD SEV-SNP guest on Google
// Cloud (20261223T211451Z), whose REPORT_DATA equals SHA-512(binding_input). The report was verified to the AMD root.
const (
	hardwareHandleHex     = "cb1ec84e9bd927c0f7e77d9925b5f91219a7255912c8dc38e65cbdd19e7668a1"
	hardwareTarget        = "https://vault.example/secrets/db"
	hardwareSubjectHex    = "3081d130780201003016311430120603550403130b706c6174666f726d72756e3059301306072a8648ce3d020106082a8648ce3d030107034200047d34f0b408ec4ffa7d88e32aabbd35f67ab0e3ef2255e956725e9431e8ac7b49f028340dcd5a891c759854ef12416b4516c8f60c051202cfe0c41686fe291550a000300a06082a8648ce3d0403020349003046022100b13194eba720dc4dd0233674a3e4005c02800fcd21832a8469429a577927183c022100a855d7f0dfe6e9f46d2c533a9768f4abf6768d5f14519a2ce7186fddfd4ca307"
	hardwareReportDataHex = "5df3e398092d68ea2e733c7408f445bb3e9ec47c2f0ff90c9604fb8fe461b9a3f71fcf488cb03bebae0d9447b28fdeb5cae0fa9c9493ae78a17c3ad6cffdd873"
)

var hardwareCiphers = []string{"ecdsa-p384-sha384", "ecdsa-p256-sha256"}

func TestBindingValueMatchesHardwareVector(t *testing.T) {
	handle, err := hex.DecodeString(hardwareHandleHex)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := hex.DecodeString(hardwareSubjectHex)
	if err != nil {
		t.Fatal(err)
	}
	bv := BindingValue(handle, hardwareTarget, subject, hardwareCiphers)
	if got := hex.EncodeToString(bv[:]); got != hardwareReportDataHex {
		t.Fatalf("binding value %s, expected REPORT_DATA of the report %s", got, hardwareReportDataHex)
	}
}

// The binding covers the list of acceptable algorithms name by name and in its order.
func TestBindingCoversTheListNameByName(t *testing.T) {
	reference := BindingValue(nil, "t", []byte("s"), []string{"ab", "c"})
	for name, ciphers := range map[string][]string{
		"the boundary between the two names moved": {"a", "bc"},
		"the two names joined":                     {"abc"},
		"the two names in the other order":         {"c", "ab"},
		"the list without its first name":          {"c"},
		"an empty list":                            nil,
	} {
		if BindingValue(nil, "t", []byte("s"), ciphers) == reference {
			t.Fatalf("%s: the binding value is the same", name)
		}
	}
}
