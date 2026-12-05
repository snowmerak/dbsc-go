package protocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// ProofHeader represents the header of a DBSC Proof JWT (§9.10).
//
// Example:
//
//	{
//	  "alg": "ES256",
//	  "typ": "dbsc+jwt",
//	  "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }
//	}
type ProofHeader struct {
	// Algorithm is the signing algorithm ("ES256", "RS256", or "none").
	Algorithm string `json:"alg"`

	// Type must be "dbsc+jwt".
	Type string `json:"typ"`

	// JWK is the JSON Web Key (RFC 7517).
	// Present on registration requests if algorithm is ES256 or RS256.
	// Must not be present on refresh requests or when algorithm is "none".
	JWK json.RawMessage `json:"jwk,omitempty"`
}

// ProofPayload represents the payload of a DBSC Proof JWT (§9.10).
//
// Example:
//
//	{
//	  "jti": "challenge_value",
//	  "authorization": "ac"
//	}
type ProofPayload struct {
	// Challenge is a copy of the challenge value from the server.
	// Mapped to the "jti" JWT claim.
	Challenge string `json:"jti"`

	// Authorization is a copy of the authorization string from the
	// Secure-Session-Registration header, if present.
	// Optional.
	Authorization string `json:"authorization,omitempty"`
}

// ProofJWT represents a complete unsigned DBSC proof JWT (header + payload).
type ProofJWT struct {
	Header  ProofHeader
	Payload ProofPayload
}

// EncodeUnsigned encodes the JWT header and payload into the unsigned
// JWT format: base64url(header).base64url(payload)
// The signature part is not included; the caller is responsible for signing.
func (p *ProofJWT) EncodeUnsigned() (string, error) {
	headerJSON, err := json.Marshal(p.Header)
	if err != nil {
		return "", fmt.Errorf("failed to marshal proof header: %w", err)
	}

	payloadJSON, err := json.Marshal(p.Payload)
	if err != nil {
		return "", fmt.Errorf("failed to marshal proof payload: %w", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)

	return headerB64 + "." + payloadB64, nil
}

// DecodeProofJWT decodes a JWT string (header.payload.signature) into a ProofJWT.
// It parses only the header and payload; the signature is returned separately.
func DecodeProofJWT(token string) (*ProofJWT, string, error) {
	return decodeProofJWT(token, false)
}

func decodeProofJWT(token string, verify bool) (*ProofJWT, string, error) {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) < 2 {
		return nil, "", fmt.Errorf("invalid JWT format: expected at least 2 parts, got %d", len(parts))
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", fmt.Errorf("failed to decode header: %w", err)
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, "", fmt.Errorf("failed to decode payload: %w", err)
	}

	var header ProofHeader
	var payload ProofPayload
	if verify {
		if err := decodeVerificationClaims(headerJSON, payloadJSON, &header, &payload); err != nil {
			return nil, "", err
		}
	} else {
		if err := json.Unmarshal(headerJSON, &header); err != nil {
			return nil, "", fmt.Errorf("failed to unmarshal header: %w", err)
		}
		if err := json.Unmarshal(payloadJSON, &payload); err != nil {
			return nil, "", fmt.Errorf("failed to unmarshal payload: %w", err)
		}
	}

	var signature string
	if len(parts) == 3 {
		signature = parts[2]
	}

	return &ProofJWT{
		Header:  header,
		Payload: payload,
	}, signature, nil
}

func decodeVerificationClaims(headerJSON, payloadJSON []byte, header *ProofHeader, payload *ProofPayload) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &fields); err != nil {
		return errInvalidProof
	}
	// DBSC uses the standard compact JWS signing input and requires no extensions.
	if fields["crit"] != nil || fields["b64"] != nil {
		return errInvalidProof
	}
	if err := json.Unmarshal(fields["alg"], &header.Algorithm); err != nil {
		return errInvalidProof
	}
	if err := json.Unmarshal(fields["typ"], &header.Type); err != nil {
		return errInvalidProof
	}
	header.JWK = fields["jwk"]

	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return errInvalidProof
	}
	if err := json.Unmarshal(claims["jti"], &payload.Challenge); err != nil {
		return errInvalidProof
	}
	return nil
}
