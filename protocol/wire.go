package protocol

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
)

type Header struct {
	Magic     uint32
	Version   uint16
	Type      uint8
	Flags     uint8
	SessionID uint64
	Seq       uint32
	Ack       uint32
	AckBits   uint32
	PayloadLen uint16
}

func SealPacket(hdr Header, payload []byte, key []byte) ([]byte, error) {
	if len(payload) > MaxPayloadBytes {
		return nil, errors.New("payload exceeds MTU")
	}
	hdr.Magic = ProtoMagic
	hdr.Version = ProtoVersion
	hdr.PayloadLen = uint16(len(payload))

	out := make([]byte, HeaderBytes+len(payload)+HMACTagBytes)
	binary.BigEndian.PutUint32(out[0:4], hdr.Magic)
	binary.BigEndian.PutUint16(out[4:6], hdr.Version)
	out[6] = hdr.Type
	out[7] = hdr.Flags
	binary.BigEndian.PutUint64(out[8:16], hdr.SessionID)
	binary.BigEndian.PutUint32(out[16:20], hdr.Seq)
	binary.BigEndian.PutUint32(out[20:24], hdr.Ack)
	binary.BigEndian.PutUint32(out[24:28], hdr.AckBits)
	binary.BigEndian.PutUint16(out[28:30], hdr.PayloadLen)
	copy(out[HeaderBytes:HeaderBytes+len(payload)], payload)

	if len(key) > 0 {
		mac := hmac.New(sha256.New, key)
		mac.Write(out[:HeaderBytes+len(payload)])
		sum := mac.Sum(nil)
		copy(out[HeaderBytes+len(payload):], sum[:HMACTagBytes])
	}
	return out, nil
}

func OpenPacket(datagram []byte, key []byte) (Header, []byte, error) {
	var hdr Header
	if len(datagram) < HeaderBytes+HMACTagBytes || len(datagram) > MaxDatagramBytes {
		return hdr, nil, errors.New("invalid datagram size")
	}
	hdr.Magic = binary.BigEndian.Uint32(datagram[0:4])
	hdr.Version = binary.BigEndian.Uint16(datagram[4:6])
	hdr.Type = datagram[6]
	hdr.Flags = datagram[7]
	hdr.SessionID = binary.BigEndian.Uint64(datagram[8:16])
	hdr.Seq = binary.BigEndian.Uint32(datagram[16:20])
	hdr.Ack = binary.BigEndian.Uint32(datagram[20:24])
	hdr.AckBits = binary.BigEndian.Uint32(datagram[24:28])
	hdr.PayloadLen = binary.BigEndian.Uint16(datagram[28:30])

	if hdr.Magic != ProtoMagic || hdr.Version != ProtoVersion {
		return hdr, nil, errors.New("bad magic or version")
	}
	if int(hdr.PayloadLen) != len(datagram)-HeaderBytes-HMACTagBytes {
		return hdr, nil, errors.New("payload length mismatch")
	}
	if len(key) > 0 {
		mac := hmac.New(sha256.New, key)
		mac.Write(datagram[:HeaderBytes+int(hdr.PayloadLen)])
		expected := mac.Sum(nil)[:HMACTagBytes]
		actual := datagram[HeaderBytes+int(hdr.PayloadLen):]
		if !hmac.Equal(expected, actual) {
			return hdr, nil, errors.New("hmac verification failed")
		}
	}
	payload := datagram[HeaderBytes : HeaderBytes+int(hdr.PayloadLen)]
	return hdr, payload, nil
}

func DeriveSessionKey(serverPriv *ecdh.PrivateKey, clientPubBytes, clientNonce, serverNonce []byte) ([]byte, error) {
	clientPub, err := ecdh.X25519().NewPublicKey(clientPubBytes)
	if err != nil {
		return nil, err
	}
	shared, err := serverPriv.ECDH(clientPub)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)

	prkMac := hmac.New(sha256.New, salt)
	prkMac.Write(shared)
	prk := prkMac.Sum(nil)

	t1Mac := hmac.New(sha256.New, prk)
	t1Mac.Write([]byte(HKDFInfo))
	t1Mac.Write([]byte{0x01})
	return t1Mac.Sum(nil), nil
}

func RandomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, b)
	return b
}

func WriteStr(buf []byte, s string) []byte {
	b := []byte(s)
	if len(b) > MaxStringBytes {
		b = b[:MaxStringBytes]
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(b)))
	buf = append(buf, lenBuf[:]...)
	return append(buf, b...)
}

func ReadStr(b []byte) (string, []byte, error) {
	if len(b) < 2 {
		return "", nil, errors.New("short string length")
	}
	l := int(binary.BigEndian.Uint16(b[:2]))
	if len(b) < 2+l {
		return "", nil, errors.New("short string body")
	}
	return string(b[2 : 2+l]), b[2+l:], nil
}

func ReadFloat32(b []byte) float32 {
	return math.Float32frombits(binary.BigEndian.Uint32(b))
}
