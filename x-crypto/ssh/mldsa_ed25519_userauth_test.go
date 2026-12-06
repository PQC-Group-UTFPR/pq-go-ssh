package ssh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"testing"
)

// loginMLDSA44Ed25519 sobe um servidor e um cliente ssh ligados por netPipe e tenta
// logar como "joao" com clientKey. O servidor só autoriza a chave pública de
// authorizedKey e aceita os algoritmos de serverAlgos (nil = defaultPubKeyAuthAlgos).
// Retorna nil se o login deu certo.
func loginMLDSA44Ed25519(t *testing.T, clientKey, authorizedKey Signer, serverAlgos []string) error {
	t.Helper()

	c1, c2, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer c1.Close()
	defer c2.Close()

	autorizada := authorizedKey.PublicKey()

	serverConfig := &ServerConfig{
		PublicKeyAuthAlgorithms: serverAlgos,
		PublicKeyCallback: func(conn ConnMetadata, key PublicKey) (*Permissions, error) {
			if conn.User() == "joao" && bytes.Equal(key.Marshal(), autorizada.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("chave de %q não autorizada", conn.User())
		},
	}
	serverConfig.AddHostKey(testSigners["ed25519"])
	go NewServerConn(c1, serverConfig)

	clientConfig := &ClientConfig{
		User:            "joao",
		Auth:            []AuthMethod{PublicKeys(clientKey)},
		HostKeyCallback: FixedHostKey(testSigners["ed25519"].PublicKey()),
	}
	_, _, _, err = NewClientConn(c2, "", clientConfig)
	return err
}

// TestLoginUsuarioMLDSA44Ed25519: login de usuário com a chave composta
// ML-DSA-44 + Ed25519. A chave certa entra; a intrusa, a lista padrão e as duas
// metades isoladas (só Ed25519, só ML-DSA-44) são recusadas.
func TestLoginUsuarioMLDSA44Ed25519(t *testing.T) {
	joao, err := NewMLDSA44Ed25519Signer(rand.Reader)
	if err != nil {
		t.Fatalf("geração da chave do joao: %v", err)
	}
	intrusa, err := NewMLDSA44Ed25519Signer(rand.Reader)
	if err != nil {
		t.Fatalf("geração da chave intrusa: %v", err)
	}
	soMLDSA44Ed25519 := []string{KeyAlgoMLDSA44Ed25519}

	t.Run("chave autorizada", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, joao, joao, soMLDSA44Ed25519); err != nil {
			t.Fatalf("login falhou: %v", err)
		}
	})

	t.Run("chave nao autorizada", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, intrusa, joao, soMLDSA44Ed25519); err == nil {
			t.Fatal("login com chave não autorizada foi aceito")
		}
	})

	t.Run("lista default", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, joao, joao, nil); err == nil {
			t.Fatal("servidor com a lista default aceitou ML-DSA-44+Ed25519")
		}
	})

	// Só a metade clássica: Ed25519.
	_, chavePrivadaEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("geração da chave Ed25519: %v", err)
	}
	signerEd, err := NewSignerFromKey(chavePrivadaEd)
	if err != nil {
		t.Fatalf("signer Ed25519: %v", err)
	}

	t.Run("login só com Ed25519", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, signerEd, signerEd, soMLDSA44Ed25519); err == nil {
			t.Fatal("servidor só-híbrido aceitou login só com Ed25519")
		}
	})

	// Só a metade pós-quântica: ML-DSA-44 puro.
	chavePrivadaML, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("geração da chave ML-DSA-44: %v", err)
	}
	signerML, err := NewSignerFromKey(chavePrivadaML)
	if err != nil {
		t.Fatalf("signer ML-DSA-44: %v", err)
	}

	t.Run("login só com MLDSA44", func(t *testing.T) {
		if err := loginMLDSA44Ed25519(t, signerML, signerML, soMLDSA44Ed25519); err == nil {
			t.Fatal("servidor só-híbrido aceitou login só com ML-DSA-44")
		}
	})
}
