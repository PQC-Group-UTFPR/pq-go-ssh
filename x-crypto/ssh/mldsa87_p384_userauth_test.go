package ssh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"testing"
)

// TestLoginUsuarioMLDSA87P384: login de usuário com a chave composta ML-DSA-87 + ECDSA P-384,
// num handshake real (issue #4). Reaproveita o loginMLDSA44Ed25519, que aceita qualquer Signer.
// A chave certa entra; a intrusa, a lista padrão e as duas metades isoladas (só P-384,
// só ML-DSA-87) são recusadas.
func TestLoginUsuarioMLDSA87P384(t *testing.T) {
	joao, err := NewMLDSA87P384Signer(rand.Reader)
	if err != nil {
		t.Fatalf("geração da chave do joao: %v", err)
	}
	intrusa, err := NewMLDSA87P384Signer(rand.Reader)
	if err != nil {
		t.Fatalf("geração da chave intrusa: %v", err)
	}
	soMLDSA87P384 := []string{KeyAlgoMLDSA87P384}

	t.Run("chave autorizada", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, joao, joao, soMLDSA87P384); err != nil {
			t.Fatalf("login falhou: %v", err)
		}
	})

	t.Run("chave nao autorizada", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, intrusa, joao, soMLDSA87P384); err == nil {
			t.Fatal("login com chave não autorizada foi aceito")
		}
	})

	t.Run("lista default", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, joao, joao, nil); err == nil {
			t.Fatal("servidor com a lista default aceitou ML-DSA-87+P384")
		}
	})

	// Só a metade clássica: ECDSA P-384 (ecdsa-sha2-nistp384).
	chavePrivadaEC, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("geração da chave P-384: %v", err)
	}
	signerEC, err := NewSignerFromKey(chavePrivadaEC)
	if err != nil {
		t.Fatalf("signer P-384: %v", err)
	}

	t.Run("login só com P-384", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, signerEC, signerEC, soMLDSA87P384); err == nil {
			t.Fatal("servidor só-híbrido aceitou login só com ECDSA P-384")
		}
	})

	// Só a metade pós-quântica: ML-DSA-87 puro.
	chavePrivadaML, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("geração da chave ML-DSA-87: %v", err)
	}
	signerML, err := NewSignerFromKey(chavePrivadaML)
	if err != nil {
		t.Fatalf("signer ML-DSA-87: %v", err)
	}

	t.Run("login só com MLDSA87", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, signerML, signerML, soMLDSA87P384); err == nil {
			t.Fatal("servidor só-híbrido aceitou login só com ML-DSA-87")
		}
	})
}
