package protocol

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
)

func TestRS256Proof(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyFields := map[string]string{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		"kid": "test metadata",
	}
	jwk, err := json.Marshal(keyFields)
	if err != nil {
		t.Fatal(err)
	}
	proof := ProofJWT{
		Header:  ProofHeader{Type: "dbsc+jwt", Algorithm: "RS256", JWK: jwk},
		Payload: ProofPayload{Challenge: "fresh challenge"},
	}
	sign := func(proof ProofJWT) (string, string) {
		unsigned, err := proof.EncodeUnsigned()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(unsigned))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return unsigned, base64.RawURLEncoding.EncodeToString(signature)
	}

	unsigned, signature := sign(proof)
	header, err := VerifyRegistrationProof(unsigned+"."+signature, proof.Payload.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	var registered map[string]string
	if err := json.Unmarshal(header.JWK, &registered); err != nil {
		t.Fatal(err)
	}
	if len(registered) != 3 || registered["kty"] != keyFields["kty"] ||
		registered["n"] != keyFields["n"] || registered["e"] != keyFields["e"] {
		t.Fatal("registered JWK contains fields other than the RSA public key")
	}

	keyFields["d"] = "test private field"
	legacyJWK, err := json.Marshal(keyFields)
	if err != nil {
		t.Fatal(err)
	}
	proof.Header.JWK = legacyJWK
	privateUnsigned, privateSignature := sign(proof)
	if _, err := VerifyRegistrationProof(privateUnsigned+"."+privateSignature, proof.Payload.Challenge); err == nil {
		t.Fatal("registration accepted a private JWK field")
	}

	proof.Header.JWK = nil
	refresh, refreshSignature := sign(proof)
	if err := VerifyRefreshProof(refresh+"."+refreshSignature, proof.Payload.Challenge, header.JWK, header.Algorithm); err != nil {
		t.Fatal(err)
	}
	cleaned, err := VerifyRefreshProofKey(refresh+"."+refreshSignature, proof.Payload.Challenge, legacyJWK, header.Algorithm)
	if err != nil {
		t.Fatal(err)
	}
	if string(cleaned) != string(header.JWK) {
		t.Fatal("verified refresh did not reduce the legacy JWK to the public key")
	}
	if err := VerifyRefreshProof(refresh+"."+signature, proof.Payload.Challenge, header.JWK, header.Algorithm); err == nil {
		t.Fatal("valid signature accepted over different signed bytes")
	}
}

func TestDecodeStructuredProofParameters(t *testing.T) {
	for _, value := range []string{
		"header.payload.signature",
		`"header.payload.signature"`,
		`"header.payload.signature";extra=token;version=1`,
	} {
		if got := DecodeRequestHeader(value); got != "header.payload.signature" {
			t.Fatalf("DecodeRequestHeader(%q) = %q", value, got)
		}
	}
	if got := DecodeRequestHeader(`"header.payload.signature";extra=`); got != "" {
		t.Fatalf("malformed structured field decoded to %q", got)
	}
}

func TestVerificationClaimsRejectCriticalExtensions(t *testing.T) {
	for _, metadata := range []string{
		`"crit":["extension"],"extension":true`,
		`"b64":false`,
	} {
		header := []byte(`{"alg":"ES256","typ":"dbsc+jwt",` + metadata + `}`)
		if err := decodeVerificationClaims(header, []byte(`{"jti":"example"}`), &ProofHeader{}, &ProofPayload{}); err == nil {
			t.Fatal("unsupported JWS metadata was accepted")
		}
	}
}
