package ssh

import (
	"crypto/rand"
	"testing"
)

// TestHostKeyMLDSA87P384 testa a autenticação do servidor com o
// ML-DSA-87 + ECDSA P-384 num handshake real.
func TestHostKeyMLDSA87P384(t *testing.T) {
	hostKey, err := NewMLDSA87P384Signer(rand.Reader)
	if err != nil {
		t.Fatalf("NewMLDSA87P384Signer: %v", err)
	}
	soP384 := []string{KeyAlgoMLDSA87P384}

	t.Run("cliente aceita ssh-mldsa87-p384", func(t *testing.T) {
		if err := handshakeHostKey(t, hostKey, hostKey.PublicKey(), soP384); err != nil {
			t.Fatalf("handshake falhou: %v", err)
		}
	})

	t.Run("cliente com lista padrão recusa", func(t *testing.T) {
		if err := handshakeHostKey(t, hostKey, hostKey.PublicKey(), nil); err == nil {
			t.Fatal("cliente com a lista padrão negociou ssh-mldsa87-p384")
		}
	})

	t.Run("chave de host diferente é recusada", func(t *testing.T) {
		outra, err := NewMLDSA87P384Signer(rand.Reader)
		if err != nil {
			t.Fatalf("NewMLDSA87P384Signer: %v", err)
		}
		if err := handshakeHostKey(t, hostKey, outra.PublicKey(), soP384); err == nil {
			t.Fatal("cliente aceitou uma chave de host diferente da esperada")
		}
	})
}
