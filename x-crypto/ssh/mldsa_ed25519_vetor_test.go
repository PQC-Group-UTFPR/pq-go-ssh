package ssh

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

const (
	vetorSemente = "2f0fd808e03d87f54b8c1e0ea2e69e91f6d1314d33e0d242d10be430217b5eda" +
		"5411f8c34d986692b54cda494da722e14376165fb449e0fe91300664883c6f68"
	// SHA-256 do blob da chave pública (o mesmo valor do registro SSHFP do draft).
	vetorSHA256Blob = "2eb99bdc32f68032042d5e9865fac1b6a90496ffe7f5f1099c46822fa2287928"
)

func TestMLDSA44Ed25519VetorDraft(t *testing.T) {
	semente, err := hex.DecodeString(vetorSemente)
	if err != nil {
		t.Fatalf("semente: %v", err)
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), semente[:32])
	if err != nil {
		t.Fatalf("mldsa.NewPrivateKey: %v", err)
	}
	ed := ed25519.NewKeyFromSeed(semente[32:])
	signer := &mldsa44Ed25519Signer{pq: pq, ed: ed}
	blob := signer.PublicKey().Marshal()

	// string nome (4 + 19) || string chave (4 + 1312 + 32) = 1371 B.
	if len(blob) != 1371 {
		t.Errorf("blob tem %d B, esperado 1371", len(blob))
	}
	soma := sha256.Sum256(blob)
	if got := hex.EncodeToString(soma[:]); got != vetorSHA256Blob {
		t.Fatalf("SHA-256 do blob = %s\nesperado %s", got, vetorSHA256Blob)
	}
	pub, err := ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("ParsePublicKey do blob do vetor: %v", err)
	}
	if pub.Type() != "ssh-mldsa44-ed25519" {
		t.Errorf("Type() = %q, esperado %q", pub.Type(), "ssh-mldsa44-ed25519")
	}
}
