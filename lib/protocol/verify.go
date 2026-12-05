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
	if err := verifySignature(token, proof.Header.JWK, Algorithm(proof.Header.Algorithm)); err != nil {
		return nil, err
	}
	return &proof.Header, nil
}

// VerifyRefreshProof verifies a challenge against the previously registered key and algorithm.
func VerifyRefreshProof(token, challenge string, jwk json.RawMessage, algorithm string) error {
	proof, err := decodeSignedProof(token, challenge)
	if err != nil {
		return err
	}
	if proof.Header.Algorithm != algorithm || len(proof.Header.JWK) != 0 {
		return errInvalidProof
	}
	return verifySignature(token, jwk, Algorithm(algorithm))
}

func decodeSignedProof(token, challenge string) (*ProofJWT, error) {
	const maxProofSize = 16 * 1024
	if len(token) > maxProofSize || strings.Count(token, ".") != 2 {
		return nil, errInvalidProof
	}
	proof, signature, err := DecodeProofJWT(token)
	if err != nil || signature == "" || proof.Header.Type != "dbsc+jwt" ||
		challenge == "" || proof.Payload.Challenge != challenge {
		return nil, errInvalidProof
	}
	return proof, nil
}

type publicJWK struct {
	KeyType  string `json:"kty"`
	Curve    string `json:"crv"`
	X        string `json:"x"`
	Y        string `json:"y"`
	Modulus  string `json:"n"`
	Exponent string `json:"e"`
}

func verifySignature(token string, rawKey json.RawMessage, algorithm Algorithm) error {
	var key publicJWK
	if err := json.Unmarshal(rawKey, &key); err != nil {
		return errInvalidProof
	}

	// Verify the original compact JWS input. Re-encoding JSON can change its bytes.
	signatureStart := strings.LastIndexByte(token, '.')
	signature, err := base64.RawURLEncoding.Strict().DecodeString(token[signatureStart+1:])
	if err != nil {
		return errInvalidProof
	}
	digest := sha256.Sum256([]byte(token[:signatureStart]))

	switch algorithm {
	case AlgorithmES256:
		x, errX := base64.RawURLEncoding.Strict().DecodeString(key.X)
		y, errY := base64.RawURLEncoding.Strict().DecodeString(key.Y)
		if key.KeyType != "EC" || key.Curve != "P-256" || errX != nil || errY != nil ||
			len(x) != 32 || len(y) != 32 || len(signature) != 64 {
			return errInvalidProof
		}
		var point [65]byte
		point[0] = 4 // SEC 1 uncompressed point
		copy(point[1:33], x)
		copy(point[33:], y)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point[:])
		if err == nil && ecdsa.Verify(pub, digest[:],
			new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			return nil
		}
	case AlgorithmRS256:
		n, errN := base64.RawURLEncoding.Strict().DecodeString(key.Modulus)
		e, errE := base64.RawURLEncoding.Strict().DecodeString(key.Exponent)
		if key.KeyType != "RSA" || errN != nil || errE != nil || len(n) == 0 || len(n) > 1024 ||
			len(e) == 0 || len(e) > 4 || n[0] == 0 || e[0] == 0 {
			return errInvalidProof
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := new(big.Int).SetBytes(e).Int64()
		if modulus.BitLen() < 2048 || modulus.Bit(0) == 0 ||
			exponent < 3 || exponent > 1<<31-1 || exponent%2 == 0 {
			return errInvalidProof
		}
		pub := rsa.PublicKey{N: modulus, E: int(exponent)}
		if rsa.VerifyPKCS1v15(&pub, crypto.SHA256, digest[:], signature) == nil {
			return nil
		}
	}
	return errInvalidProof
}
