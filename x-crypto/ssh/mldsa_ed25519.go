package ssh

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
)

// KeyAlgoMLDSA44Ed25519 é o algoritmo composto ML-DSA-44 + Ed25519,
const KeyAlgoMLDSA44Ed25519 = "ssh-mldsa44-ed25519@openssh.com"

const (
	compositePrefix       = "CompositeAlgorithmSignatures2025"
	mldsa44Ed25519Label   = "COMPSIG-MLDSA44-Ed25519-SHA512"
	mldsa44Ed25519PubSize = mldsa.MLDSA44PublicKeySize + ed25519.PublicKeySize // 1312 + 32 = 1344
	mldsa44Ed25519SigSize = mldsa.MLDSA44SignatureSize + ed25519.SignatureSize // 2420 + 64 = 2484
)

// mldsa44Ed25519Representative monta M' = Prefix || Label || len(ctx) || ctx || SHA512(M),
// com contexto vazio (len(ctx) = 0).
func mldsa44Ed25519Representative(m []byte) []byte {
	digest := sha512.Sum512(m)
	mp := make([]byte, 0, len(compositePrefix)+len(mldsa44Ed25519Label)+1+len(digest))
	mp = append(mp, compositePrefix...)
	mp = append(mp, mldsa44Ed25519Label...)
	mp = append(mp, 0) // len(ctx) = 0
	mp = append(mp, digest[:]...)
	return mp
}

// ----- Chave Publica

// mldsa44Ed25519PublicKey guarda as duas metades da chave pública composta.
type mldsa44Ed25519PublicKey struct {
	pq *mldsa.PublicKey  // metade pós-quântica
	ed ed25519.PublicKey // metade clássica
}

func (k *mldsa44Ed25519PublicKey) Type() string {
	return KeyAlgoMLDSA44Ed25519
}

// Marshal transforma a chave em bytes no formato SSH: string nome || string (ml-dsa || ed25519).
func (k *mldsa44Ed25519PublicKey) Marshal() []byte {
	composite := make([]byte, 0, mldsa44Ed25519PubSize)
	composite = append(composite, k.pq.Bytes()...)
	composite = append(composite, k.ed...)
	w := struct {
		Name     string
		KeyBytes []byte
	}{
		KeyAlgoMLDSA44Ed25519,
		composite,
	}
	return Marshal(&w)
}

// parseMLDSA44Ed25519 faz o caminho inverso: lê os bytes da rede e reconstrói a chave.
func parseMLDSA44Ed25519(in []byte) (out PublicKey, rest []byte, err error) {
	var w struct {
		KeyBytes []byte
		Rest     []byte `ssh:"rest"`
	}
	if err := Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}
	if l := len(w.KeyBytes); l != mldsa44Ed25519PubSize {
		return nil, nil, fmt.Errorf("ssh: tamanho inválido %d para chave pública ML-DSA-44+Ed25519", l)
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA44(), w.KeyBytes[:mldsa.MLDSA44PublicKeySize])
	if err != nil {
		return nil, nil, err
	}
	ed := ed25519.PublicKey(append([]byte(nil), w.KeyBytes[mldsa.MLDSA44PublicKeySize:]...))
	return &mldsa44Ed25519PublicKey{pq: pq, ed: ed}, w.Rest, nil
}

// Verify confere a assinatura composta: as duas metades precisam ser válidas.
func (k *mldsa44Ed25519PublicKey) Verify(data []byte, sig *Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: assinatura do tipo %s para chave do tipo %s", sig.Format, k.Type())
	}
	if l := len(sig.Blob); l != mldsa44Ed25519SigSize {
		return fmt.Errorf("ssh: tamanho inválido %d para assinatura ML-DSA-44+Ed25519", l)
	}

	mp := mldsa44Ed25519Representative(data)
	pqSig := sig.Blob[:mldsa.MLDSA44SignatureSize] // primeiros 2420 bytes
	edSig := sig.Blob[mldsa.MLDSA44SignatureSize:] // últimos 64 bytes

	if err := mldsa.Verify(k.pq, mp, pqSig, &mldsa.Options{Context: mldsa44Ed25519Label}); err != nil {
		return errors.New("ssh: componente ML-DSA-44 da assinatura não confere")
	}
	if !ed25519.Verify(k.ed, mp, edSig) {
		return errors.New("ssh: componente Ed25519 da assinatura não confere")
	}
	return nil
}

// ----- Chave Privada

// mldsa44Ed25519Signer guarda as duas chaves privadas e assina com as duas.
type mldsa44Ed25519Signer struct {
	pq *mldsa.PrivateKey
	ed ed25519.PrivateKey
}

// NewMLDSA44Ed25519Signer gera um par de chaves composto ML-DSA-44 + Ed25519.
func NewMLDSA44Ed25519Signer(rand io.Reader) (Signer, error) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	_, ed, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	return &mldsa44Ed25519Signer{pq: pq, ed: ed}, nil
}

// PublicKey devolve a chave pública composta correspondente.
func (s *mldsa44Ed25519Signer) PublicKey() PublicKey {
	return &mldsa44Ed25519PublicKey{
		pq: s.pq.PublicKey(),
		ed: s.ed.Public().(ed25519.PublicKey),
	}
}

// Sign assina com o único algoritmo que esta chave suporta.
func (s *mldsa44Ed25519Signer) Sign(rand io.Reader, data []byte) (*Signature, error) {
	return s.SignWithAlgorithm(rand, data, KeyAlgoMLDSA44Ed25519)
}

// SignWithAlgorithm monta M', assina com ML-DSA-44 (contexto = Label) e com Ed25519,
// e concatena as duas assinaturas.
func (s *mldsa44Ed25519Signer) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*Signature, error) {
	if algorithm != "" && algorithm != KeyAlgoMLDSA44Ed25519 {
		return nil, fmt.Errorf("ssh: algoritmo %q não suportado pela chave %s", algorithm, KeyAlgoMLDSA44Ed25519)
	}
	mp := mldsa44Ed25519Representative(data)

	pqSig, err := s.pq.Sign(rand, mp, &mldsa.Options{Context: mldsa44Ed25519Label})
	if err != nil {
		return nil, err
	}
	edSig := ed25519.Sign(s.ed, mp)

	blob := make([]byte, 0, mldsa44Ed25519SigSize)
	blob = append(blob, pqSig...)
	blob = append(blob, edSig...)
	return &Signature{Format: KeyAlgoMLDSA44Ed25519, Blob: blob}, nil
}
