package ssh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// Vetor do apêndice "Example key" do draft-ietf-sshm-composite-sigs-01 (ssh-mldsa87-p384).
// A semente tem 80 B: 32 B de semente do ML-DSA-87 e 48 B do escalar d do P-384, big-endian.
const (
	vetor87Semente = "6892e5d6802b31b0f8e2f1ff554184aa0f2c54688da7596c12c555617e7c8e54" +
		"95374a69aad621a53534d711fc4c394ba4303529982091bfd21ac46a4892a2e3" +
		"4da5e4378a0c3851da644e19be64e6d2"
	// SHA-256 do blob da chave pública (SSHFP da seção 6).
	vetor87SHA256Blob = "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd"
)

func TestMLDSA87P384VetorDraft(t *testing.T) {
	semente, err := hex.DecodeString(vetor87Semente)
	if err != nil {
		t.Fatalf("semente: %v", err)
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), semente[:32]) // MLDSA87, não 44
	if err != nil {
		t.Fatalf("mldsa.NewPrivateKey: %v", err)
	}
	ec, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), semente[32:]) // os 48 B do d
	if err != nil {
		t.Fatalf("ecdsa.ParseRawPrivateKey: %v", err)
	}

	// Ainda não existe Signer (passo 1b): monta a chave pública direto.
	pub := &mldsa87P384PublicKey{pq: pq.PublicKey(), ec: &ec.PublicKey}
	blob := pub.Marshal()

	// No fio: string nome (4 + 16) || string chave (4 + 2592 + 4 + 97) = 2717 B.
	if len(blob) != 2717 {
		t.Errorf("blob tem %d B, esperado 2717", len(blob))
	}
	soma := sha256.Sum256(blob)
	if got := hex.EncodeToString(soma[:]); got != vetor87SHA256Blob {
		t.Fatalf("SHA-256 do blob = %s\n                       esperado %s", got, vetor87SHA256Blob)
	}

	volta, err := ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("ParsePublicKey do blob do vetor: %v", err)
	}
	if volta.Type() != "ssh-mldsa87-p384" {
		t.Errorf("Type() = %q, esperado %q", volta.Type(), "ssh-mldsa87-p384")
	}
}
