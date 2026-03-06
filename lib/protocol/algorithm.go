package protocol

// Algorithm represents a cryptographic signing algorithm supported by DBSC.
// See W3C DBSC spec §9.1.
type Algorithm string

const (
	// AlgorithmES256 is ECDSA using P-256 and SHA-256.
	AlgorithmES256 Algorithm = "ES256"

	// AlgorithmRS256 is RSASSA-PKCS1-v1_5 using SHA-256.
	AlgorithmRS256 Algorithm = "RS256"

	// AlgorithmNone indicates no signing algorithm (no key binding).
	AlgorithmNone Algorithm = "none"
)

// String returns the string representation of the algorithm.
func (a Algorithm) String() string {
	return string(a)
}

// IsValid checks if the algorithm is one of the supported values.
func (a Algorithm) IsValid() bool {
	switch a {
	case AlgorithmES256, AlgorithmRS256, AlgorithmNone:
		return true
	default:
		return false
	}
}
