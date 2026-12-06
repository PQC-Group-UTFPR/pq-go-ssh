package ssh

import (
	"crypto/rand"
	"testing"
)

func TestMLDSA44Ed25519(t *testing.T) {
	signer, err := NewMLDSA44Ed25519Signer(rand.Reader)
	if err != nil {
		t.Fatalf("NewMLDSA44Ed25519Signer: %v", err)
	}
	dados := []byte("hash do handshake")

	sig, err := signer.Sign(rand.Reader, dados)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig.Blob) != mldsa44Ed25519SigSize {
		t.Fatalf("tamanho da assinatura = %d, esperado %d", len(sig.Blob), mldsa44Ed25519SigSize)
	}

	pub, err := ParsePublicKey(signer.PublicKey().Marshal())
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if err := pub.Verify(dados, sig); err != nil {
		t.Fatalf("assinatura válida foi rejeitada: %v", err)
	}

	// adulterar estraga um byte da assinatura na posição pos e espera rejeição
	adulterar := func(t *testing.T, pos int) {
		ruim := *sig
		ruim.Blob = append([]byte(nil), sig.Blob...)
		ruim.Blob[pos] ^= 0xff
		if err := pub.Verify(dados, &ruim); err == nil {
			t.Fatal("assinatura adulterada foi aceita")
		}
	}
	t.Run("componente ML-DSA adulterado", func(t *testing.T) { adulterar(t, 0) })
	t.Run("componente Ed25519 adulterado", func(t *testing.T) { adulterar(t, len(sig.Blob)-1) })

	t.Run("handshake com host key híbrida", func(t *testing.T) {
		if err := handshakeHostKey(t, signer, signer.PublicKey(), []string{KeyAlgoMLDSA44Ed25519}); err != nil {
			t.Fatalf("handshake falhou: %v", err)
		}
	})
}
