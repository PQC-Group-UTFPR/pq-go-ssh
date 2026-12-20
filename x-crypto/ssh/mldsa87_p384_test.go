package ssh

import (
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"crypto/mldsa"
)

// TestMLDSA87P384AssinaEVerifica: assinar e verificar com o nosso código, e recusar
// quando qualquer uma das duas metades é adulterada (seção 4.2.2.4 do draft).
func TestMLDSA87P384AssinaEVerifica(t *testing.T) {
	signer, err := NewMLDSA87P384Signer(rand.Reader)
	if err != nil {
		t.Fatalf("NewMLDSA87P384Signer: %v", err)
	}
	pub := signer.PublicKey()
	msg := []byte("hash H do handshake, por exemplo")

	sig, err := signer.Sign(rand.Reader, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := pub.Verify(msg, sig); err != nil {
		t.Fatalf("Verify da assinatura válida: %v", err)
	}
	t.Logf("assinatura composta: %d B (4627 de ML-DSA-87 + %d dos dois mpint)",
		len(sig.Blob), len(sig.Blob)-mldsa.MLDSA87SignatureSize)

	adulterar := func(nome string, i int) {
		t.Run(nome, func(t *testing.T) {
			blob := append([]byte(nil), sig.Blob...)
			blob[i] ^= 0x01
			if err := pub.Verify(msg, &Signature{Format: sig.Format, Blob: blob}); err == nil {
				t.Fatalf("assinatura adulterada (byte %d) foi aceita", i)
			} else {
				t.Logf("recusada: %v", err)
			}
		})
	}
	adulterar("metade ML-DSA", 100)
	adulterar("metade P-384 (último byte do s)", len(sig.Blob)-1)

	t.Run("mensagem diferente", func(t *testing.T) {
		if err := pub.Verify([]byte("outra mensagem"), sig); err == nil {
			t.Fatal("assinatura aceita para outra mensagem")
		}
	})
	t.Run("byte sobrando depois do s", func(t *testing.T) {
		blob := append(append([]byte(nil), sig.Blob...), 0x00)
		if err := pub.Verify(msg, &Signature{Format: sig.Format, Blob: blob}); err == nil {
			t.Fatal("assinatura com lixo no fim foi aceita")
		}
	})
}

// TestMLDSA87P384VetorLAMPS verifica, com o nosso Verify, uma assinatura feita por outra
// implementação: o vetor id-MLDSA87-ECDSA-P384-SHA512 do LAMPS (draft-ietf-lamps-pq-composite-sigs),
// que é o esquema em que o draft SSH se baseia. O LAMPS usa formatos de X.509, então o teste converte:
//   - chave: o LAMPS guarda 2592 B || Q cru; o SSH quer 2592 B || string Q;
//   - assinatura: o LAMPS guarda 4627 B || r,s em DER; o SSH quer 4627 B || mpint r || mpint s.
func TestMLDSA87P384VetorLAMPS(t *testing.T) {
	raw, err := os.ReadFile("testdata/lamps_mldsa87_p384.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ M, Pk, S string }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	m, _ := base64.StdEncoding.DecodeString(v.M)
	pk, _ := base64.StdEncoding.DecodeString(v.Pk)
	s, _ := base64.StdEncoding.DecodeString(v.S)

	// Chave: põe o Q dentro de uma string SSH e monta o blob.
	n := mldsa.MLDSA87PublicKeySize
	composite := append(append([]byte(nil), pk[:n]...), Marshal(&struct{ Q []byte }{pk[n:]})...)
	blob := Marshal(&struct {
		Name     string
		KeyBytes []byte
	}{KeyAlgoMLDSA87P384, composite})
	pub, err := ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}

	// Assinatura: r,s de DER (ASN.1 SEQUENCE { INTEGER r, INTEGER s }) para dois mpint.
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(s[mldsa.MLDSA87SignatureSize:], &rs); err != nil {
		t.Fatalf("DER do r,s: %v", err)
	}
	sshSig := append(append([]byte(nil), s[:mldsa.MLDSA87SignatureSize]...), Marshal(&rs)...)

	if err := pub.Verify(m, &Signature{Format: KeyAlgoMLDSA87P384, Blob: sshSig}); err != nil {
		t.Fatalf("o nosso Verify recusou a assinatura do LAMPS: %v", err)
	}
}
