
package ssh

import (
	"crypto"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"io"
	"math/big"
)

const msgKexPSKInit = 35

type kexPSKInitMsg struct {
	ClientNonce []byte `sshtype:"35"`
}

const msgKexPSKReply = 36

type kexPSKReplyMsg struct {
	ServerNonce []byte `sshtype:"36"`
}

func initPSKRoot(K, H []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, K, H, "ssh-pq-psk-init-v1", 32)
}

func ratchetPSK(currentPSK, clientNonce, serverNonce []byte) (newK []byte, nextPSK []byte, err error) {
	salt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)

	derived, err := hkdf.Key(sha256.New, currentPSK, salt, "ssh-pq-psk-ratchet-v1", 64)
	if err != nil {
		return nil, nil, err
	}

	for i := range currentPSK {
		currentPSK[i] = 0
	}

	rawSecret := derived[:32]
	nextPSK = make([]byte, 32)
	copy(nextPSK, derived[32:])

	ki := new(big.Int).SetBytes(rawSecret)
	newK = make([]byte, intLength(ki))
	marshalInt(newK, ki)

	return newK, nextPSK, nil
}

func (t *handshakeTransport) clientPSKRatchet(magics *handshakeMagics) (*kexResult, error) {
	clientNonce := make([]byte, 32)
	if _, err := io.ReadFull(t.config.Rand, clientNonce); err != nil {
		return nil, err
	}

	if err := t.conn.writePacket(Marshal(&kexPSKInitMsg{ClientNonce: clientNonce})); err != nil {
		return nil, err
	}

	packet, err := t.conn.readPacket()
	if err != nil {
		return nil, err
	}

	var reply kexPSKReplyMsg
	if err := Unmarshal(packet, &reply); err != nil {
		return nil, err
	}
	if len(reply.ServerNonce) != 32 {
		return nil, errors.New("ssh: invalid server PSK nonce length")
	}

	newK, nextPSK, err := ratchetPSK(t.pskState, clientNonce, reply.ServerNonce)
	if err != nil {
		return nil, err
	}
	t.pskState = nextPSK

	h := sha256.New()
	magics.write(h)
	writeString(h, clientNonce)
	writeString(h, reply.ServerNonce)
	h.Write(newK)

	return &kexResult{
		H:    h.Sum(nil),
		K:    newK,
		Hash: crypto.SHA256,
	}, nil
}

func (t *handshakeTransport) serverPSKRatchet(magics *handshakeMagics) (*kexResult, error) {
	packet, err := t.conn.readPacket()
	if err != nil {
		return nil, err
	}

	var initMsg kexPSKInitMsg
	if err := Unmarshal(packet, &initMsg); err != nil {
		return nil, err
	}
	if len(initMsg.ClientNonce) != 32 {
		return nil, errors.New("ssh: invalid client PSK nonce length")
	}

	serverNonce := make([]byte, 32)
	if _, err := io.ReadFull(t.config.Rand, serverNonce); err != nil {
		return nil, err
	}

	if err := t.conn.writePacket(Marshal(&kexPSKReplyMsg{ServerNonce: serverNonce})); err != nil {
		return nil, err
	}

	newK, nextPSK, err := ratchetPSK(t.pskState, initMsg.ClientNonce, serverNonce)
	if err != nil {
		return nil, err
	}
	t.pskState = nextPSK

	h := sha256.New()
	magics.write(h)
	writeString(h, initMsg.ClientNonce)
	writeString(h, serverNonce)
	h.Write(newK)

	return &kexResult{
		H:    h.Sum(nil),
		K:    newK,
		Hash: crypto.SHA256,
	}, nil
}
