package casserver

import "time"

// attestationResults is what the Server keeps from verified Attestation
// Results, including the Verifier that issued them, the platform family they
// describe, when they were issued, the launch measurement, the claims of the
// family, and the Attestation Results as received, for the record. The type
// is the same for every kind of Verifier and for every platform family.
type attestationResults struct {
	Verifier    string
	Family      string
	IssuedAt    time.Time
	Measurement []byte // the launch measurement, as the claims of the family report it
	Raw         string // the Attestation Results as received, for the record
	// Claims holds the claims of the family, as the module for the family read
	// them, or nil with ClaimsErr saying why. Their type belongs to the module.
	Claims    familyClaims
	ClaimsErr error
	waived    []string // the platform rule waivers applied to admit the results
}

// familyClaims are the claims of one platform family in verified Attestation
// Results. The module for the family defines their type, reads them and
// applies its rule to them; the rest of the Server asks them only for the
// launch measurement.
type familyClaims interface {
	// launchMeasurement is the launch measurement the claims report, or nil
	// when they do not report one.
	launchMeasurement() []byte
}

// claimsWithoutRule are the claims of a family that refuses some guests
// whether a platform rule is configured or not: an SEV-SNP guest whose policy
// allows debugging, for example.
type claimsWithoutRule interface {
	familyClaims
	// refusedWithoutRule returns the reason for which the claims are refused
	// when a platform rule is not configured, or nil.
	refusedWithoutRule() error
}
