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
	jwk, err := json.Marshal(map[string]string{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	})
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
	proof.Header.JWK = nil
	refresh, refreshSignature := sign(proof)
	if err := VerifyRefreshProof(refresh+"."+refreshSignature, proof.Payload.Challenge, header.JWK, header.Algorithm); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRefreshProof(refresh+"."+signature, proof.Payload.Challenge, header.JWK, header.Algorithm); err == nil {
		t.Fatal("valid signature accepted over different signed bytes")
	}
}
