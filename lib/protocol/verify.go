package protocol

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

var errInvalidProof = errors.New("invalid DBSC proof")

// VerifyRegistrationProof verifies possession of the private key before its JWK is stored.
func VerifyRegistrationProof(token, challenge string) (*ProofHeader, error) {
	proof, err := decodeSignedProof(token, challenge)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(proof.Header.JWK, &fields); err != nil {
		return nil, errInvalidProof
	}
	for name := range fields {
		switch strings.ToLower(name) {
		case "d", "p", "q", "dp", "dq", "qi", "oth", "k":
			return nil, errInvalidProof
		}
	}

	key, err := verifySignature(token, proof.Header.JWK, Algorithm(proof.Header.Algorithm))
	if err != nil {
		return nil, err
	}
	proof.Header.JWK, err = json.Marshal(key)
	if err != nil {
		return nil, err
	}
	return &proof.Header, nil
}

// VerifyRefreshProof verifies a challenge against the previously registered key and algorithm.
func VerifyRefreshProof(token, challenge string, jwk json.RawMessage, algorithm string) error {
	_, err := verifyRefreshKey(token, challenge, jwk, algorithm)
	return err
}

// VerifyRefreshProofKey returns the verified public parameters to replace a previously stored JWK.
func VerifyRefreshProofKey(token, challenge string, jwk json.RawMessage, algorithm string) (json.RawMessage, error) {
	key, err := verifyRefreshKey(token, challenge, jwk, algorithm)
	if err != nil {
		return nil, err
	}
	return json.Marshal(key)
}

func verifyRefreshKey(token, challenge string, jwk json.RawMessage, algorithm string) (publicJWK, error) {
	proof, err := decodeSignedProof(token, challenge)
	if err != nil {
		return publicJWK{}, err
	}
	if proof.Header.Algorithm != algorithm || len(proof.Header.JWK) != 0 {
		return publicJWK{}, errInvalidProof
	}
	return verifySignature(token, jwk, Algorithm(algorithm))
}

func decodeSignedProof(token, challenge string) (*ProofJWT, error) {
	const maxProofSize = 16 * 1024
	if len(token) > maxProofSize || strings.Count(token, ".") != 2 || !validRequestValue(token) {
		return nil, errInvalidProof
	}
	proof, signature, err := decodeProofJWT(token, true)
	if err != nil || signature == "" || proof.Header.Type != "dbsc+jwt" ||
		challenge == "" || proof.Payload.Challenge != challenge {
		return nil, errInvalidProof
	}
	return proof, nil
}

type publicJWK struct {
	KeyType  string `json:"kty"`
	Curve    string `json:"crv,omitempty"`
	X        string `json:"x,omitempty"`
	Y        string `json:"y,omitempty"`
	Modulus  string `json:"n,omitempty"`
	Exponent string `json:"e,omitempty"`
}

func verifySignature(token string, rawKey json.RawMessage, algorithm Algorithm) (publicJWK, error) {
	var key publicJWK
	if err := json.Unmarshal(rawKey, &key); err != nil {
		return publicJWK{}, errInvalidProof
	}

	// Verify the original compact JWS input. Re-encoding JSON can change its bytes.
	signatureStart := strings.LastIndexByte(token, '.')
	signature, err := base64.RawURLEncoding.Strict().DecodeString(token[signatureStart+1:])
	if err != nil {
		return publicJWK{}, errInvalidProof
	}
	digest := sha256.Sum256([]byte(token[:signatureStart]))

	switch algorithm {
	case AlgorithmES256:
		x, errX := base64.RawURLEncoding.Strict().DecodeString(key.X)
		y, errY := base64.RawURLEncoding.Strict().DecodeString(key.Y)
		if key.KeyType != "EC" || key.Curve != "P-256" || errX != nil || errY != nil ||
			len(x) != 32 || len(y) != 32 || len(signature) != 64 {
			return publicJWK{}, errInvalidProof
		}
		var point [65]byte
		point[0] = 4 // SEC 1 uncompressed point
		copy(point[1:33], x)
		copy(point[33:], y)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point[:])
		if err == nil && ecdsa.Verify(pub, digest[:],
			new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			return publicJWK{KeyType: key.KeyType, Curve: key.Curve, X: key.X, Y: key.Y}, nil
		}
	case AlgorithmRS256:
		n, errN := base64.RawURLEncoding.Strict().DecodeString(key.Modulus)
		e, errE := base64.RawURLEncoding.Strict().DecodeString(key.Exponent)
		if key.KeyType != "RSA" || errN != nil || errE != nil || len(n) == 0 || len(n) > 1024 ||
			len(e) == 0 || len(e) > 4 || n[0] == 0 || e[0] == 0 {
			return publicJWK{}, errInvalidProof
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := new(big.Int).SetBytes(e).Int64()
		if modulus.BitLen() < 2048 || modulus.Bit(0) == 0 ||
			exponent < 3 || exponent > 1<<31-1 || exponent%2 == 0 {
			return publicJWK{}, errInvalidProof
		}
		pub := rsa.PublicKey{N: modulus, E: int(exponent)}
		if rsa.VerifyPKCS1v15(&pub, crypto.SHA256, digest[:], signature) == nil {
			return publicJWK{KeyType: key.KeyType, Modulus: key.Modulus, Exponent: key.Exponent}, nil
		}
	}
	return publicJWK{}, errInvalidProof
}
