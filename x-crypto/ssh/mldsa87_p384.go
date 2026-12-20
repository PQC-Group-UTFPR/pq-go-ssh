package ssh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// KeyAlgoMLDSA87P384 é o algoritmo composto ML-DSA-87 + ECDSA P-384,
// conforme o draft-ietf-sshm-composite-sigs-01 (seções 4.1.2 e 4.2.2.2).
const KeyAlgoMLDSA87P384 = "ssh-mldsa87-p384"

const (
	mldsa87P384Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	// p384PointSize é o tamanho do ponto Q não comprimido: 04 || X (48 B) || Y (48 B).
	p384PointSize = 1 + 2*48
	// Chave composta: byte[2592] mldsa_pk || string Q (4 B de tamanho + 97 B) = 2693 B.
	mldsa87P384PubSize = mldsa.MLDSA87PublicKeySize + 4 + p384PointSize
)

// mldsa87P384Representative monta M' = Prefix || Label || len(ctx) || ctx || SHA512(M),
// com contexto vazio (len(ctx) = 0), como no nível 1, só trocando o Label.
func mldsa87P384Representative(m []byte) []byte {
	digest := sha512.Sum512(m)
	mp := make([]byte, 0, len(compositePrefix)+len(mldsa87P384Label)+1+len(digest))
	mp = append(mp, compositePrefix...)
	mp = append(mp, mldsa87P384Label...)
	mp = append(mp, 0) // len(ctx) = 0
	mp = append(mp, digest[:]...)
	return mp
}

// ----- Chave pública

// mldsa87P384PublicKey guarda as duas metades da chave pública composta.
type mldsa87P384PublicKey struct {
	pq *mldsa.PublicKey // metade pós-quântica
	ec *ecdsa.PublicKey // metade clássica (P-384)
}

func (k *mldsa87P384PublicKey) Type() string {
	return KeyAlgoMLDSA87P384
}

// Marshal monta o blob SSH: string nome || string (mldsa_pk || string Q).
func (k *mldsa87P384PublicKey) Marshal() []byte {
	q, err := k.ec.Bytes()
	if err != nil {
		// Só acontece com uma chave inválida, que o parse e o gerador nunca produzem.
		panic("ssh: chave P-384 inválida: " + err.Error())
	}
	composite := make([]byte, 0, mldsa87P384PubSize)
	composite = append(composite, k.pq.Bytes()...)
	composite = append(composite, Marshal(&struct{ Q []byte }{q})...) // string Q
	w := struct {
		Name     string
		KeyBytes []byte
	}{
		KeyAlgoMLDSA87P384,
		composite,
	}
	return Marshal(&w)
}

// parseMLDSA87P384 faz o caminho inverso, em dois níveis: abre a string composta e,
// dentro dela, depois dos 2592 B do ML-DSA, abre a string Q.
func parseMLDSA87P384(in []byte) (out PublicKey, rest []byte, err error) {
	var w struct {
		KeyBytes []byte
		Rest     []byte `ssh:"rest"`
	}
	if err := Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}
	if l := len(w.KeyBytes); l != mldsa87P384PubSize {
		return nil, nil, fmt.Errorf("ssh: tamanho inválido %d para chave pública ML-DSA-87+P384", l)
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA87(), w.KeyBytes[:mldsa.MLDSA87PublicKeySize])
	if err != nil {
		return nil, nil, err
	}
	// O resto é uma string SSH: 4 B de tamanho + Q. O Unmarshal recusa bytes sobrando.
	var q struct {
		Q []byte
	}
	if err := Unmarshal(w.KeyBytes[mldsa.MLDSA87PublicKeySize:], &q); err != nil {
		return nil, nil, err
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), q.Q)
	if err != nil {
		return nil, nil, err
	}
	return &mldsa87P384PublicKey{pq: pq, ec: ec}, w.Rest, nil
}

// Verify confere a assinatura composta: as duas metades precisam ser válidas.
func (k *mldsa87P384PublicKey) Verify(data []byte, sig *Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: assinatura do tipo %s para chave do tipo %s", sig.Format, k.Type())
	}
	// Tamanho variável: 4627 B de ML-DSA-87 + mpint r + mpint s.
	if l := len(sig.Blob); l < mldsa.MLDSA87SignatureSize {
		return fmt.Errorf("ssh: assinatura ML-DSA-87+P384 curta demais (%d B)", l)
	}

	mp := mldsa87P384Representative(data)
	pqSig := sig.Blob[:mldsa.MLDSA87SignatureSize] // primeiros 4627 bytes

	// O resto são dois mpint. O Unmarshal recusa bytes sobrando depois do s.
	var ecSig struct {
		R, S *big.Int
	}
	if err := Unmarshal(sig.Blob[mldsa.MLDSA87SignatureSize:], &ecSig); err != nil {
		return fmt.Errorf("ssh: componente P-384 da assinatura mal formado: %v", err)
	}

	if err := mldsa.Verify(k.pq, mp, pqSig, &mldsa.Options{Context: mldsa87P384Label}); err != nil {
		return errors.New("ssh: componente ML-DSA-87 da assinatura não confere")
	}
	// O draft SSH não diz o hash do ECDSA; o LAMPS diz (ecdsa-with-SHA384): SHA-384(M').
	h := sha512.Sum384(mp)
	if !ecdsa.Verify(k.ec, h[:], ecSig.R, ecSig.S) {
		return errors.New("ssh: componente P-384 da assinatura não confere")
	}
	return nil
}

// ----- Chave privada

// mldsa87P384Signer guarda as duas chaves privadas e assina com as duas.
type mldsa87P384Signer struct {
	pq *mldsa.PrivateKey
	ec *ecdsa.PrivateKey
}

// NewMLDSA87P384Signer gera um par de chaves composto ML-DSA-87 + ECDSA P-384.
func NewMLDSA87P384Signer(rand io.Reader) (Signer, error) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand)
	if err != nil {
		return nil, err
	}
	return &mldsa87P384Signer{pq: pq, ec: ec}, nil
}

// PublicKey devolve a chave pública composta correspondente.
func (s *mldsa87P384Signer) PublicKey() PublicKey {
	return &mldsa87P384PublicKey{pq: s.pq.PublicKey(), ec: &s.ec.PublicKey}
}

// Sign assina com o único algoritmo que esta chave suporta.
func (s *mldsa87P384Signer) Sign(rand io.Reader, data []byte) (*Signature, error) {
	return s.SignWithAlgorithm(rand, data, KeyAlgoMLDSA87P384)
}

// SignWithAlgorithm monta M', assina com ML-DSA-87 (contexto = Label) e com ECDSA P-384
// sobre SHA-384(M'), e concatena mldsa_sig || mpint r || mpint s.
func (s *mldsa87P384Signer) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*Signature, error) {
	if algorithm != "" && algorithm != KeyAlgoMLDSA87P384 {
		return nil, fmt.Errorf("ssh: algoritmo %q não suportado pela chave %s", algorithm, KeyAlgoMLDSA87P384)
	}
	mp := mldsa87P384Representative(data)

	pqSig, err := s.pq.Sign(rand, mp, &mldsa.Options{Context: mldsa87P384Label})
	if err != nil {
		return nil, err
	}
	h := sha512.Sum384(mp)
	r, ss, err := ecdsa.Sign(rand, s.ec, h[:])
	if err != nil {
		return nil, err
	}
	ecSig := Marshal(&struct{ R, S *big.Int }{r, ss}) // mpint r || mpint s

	blob := make([]byte, 0, len(pqSig)+len(ecSig))
	blob = append(blob, pqSig...)
	blob = append(blob, ecSig...)
	return &Signature{Format: KeyAlgoMLDSA87P384, Blob: blob}, nil
}
