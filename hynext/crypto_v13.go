package hynext

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"

	utls "github.com/refraction-networking/utls"
)

const (
	// tlsExporterLabel binds the inner HyNext session keys to the outer TLS 1.3
	// session per RFC 8446 §7.5, preventing relay/MITM forwarding attacks.
	tlsExporterLabel = "EXPORTER-HyNext-v1"
	tlsExporterLen   = 32

	// Default in-session AES-256-GCM rekey thresholds.
	defaultRekeyBytes uint64 = 1 << 30 // 1 GiB
)

var (
	// ErrInvalidRekeyEpoch indicates an unexpected or out-of-order rekey epoch.
	ErrInvalidRekeyEpoch = errors.New("hynext: invalid rekey epoch")
)

type keyingMaterialExporter interface {
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
}

// ExportTLSChannelBinding extracts 32 bytes of RFC 8446 §7.5 keying material
// from an outer TLS 1.3 / uTLS / QUIC connection. Returns (nil, nil) if conn
// is a plain non-TLS net.Conn.
func ExportTLSChannelBinding(conn net.Conn) ([]byte, error) {
	switch c := conn.(type) {
	case *tls.Conn:
		st := c.ConnectionState()
		return st.ExportKeyingMaterial(tlsExporterLabel, nil, tlsExporterLen)
	case *utls.UConn:
		st := c.ConnectionState()
		return st.ExportKeyingMaterial(tlsExporterLabel, nil, tlsExporterLen)
	case *quicStreamConn:
		if c.conn == nil {
			return nil, nil
		}
		st := c.conn.ConnectionState().TLS
		return st.ExportKeyingMaterial(tlsExporterLabel, nil, tlsExporterLen)
	case keyingMaterialExporter:
		return c.ExportKeyingMaterial(tlsExporterLabel, nil, tlsExporterLen)
	default:
		return nil, nil
	}
}

// DeriveSessionKeysWithBinding mixes optional TLS channel binding material into
// directional AES-256-GCM session keys. Empty binding equals DeriveSessionKeys.
func DeriveSessionKeysWithBinding(psk []byte, clientNonce, serverNonce [NonceSize]byte, binding []byte) *SessionKeys {
	base := DeriveSessionKeys(psk, clientNonce, serverNonce)
	if len(binding) == 0 {
		return base
	}
	return BindSessionKeys(base, binding)
}

// BindSessionKeys deterministically mixes TLS Exporter channel binding into
// existing SessionKeys using HMAC-SHA256.
func BindSessionKeys(keys *SessionKeys, binding []byte) *SessionKeys {
	if keys == nil || len(binding) == 0 {
		return keys
	}
	mix := func(key [AES256KeySize]byte, label string) [AES256KeySize]byte {
		mac := hmac.New(sha256.New, key[:])
		mac.Write([]byte(label))
		mac.Write(binding)
		var out [AES256KeySize]byte
		copy(out[:], mac.Sum(nil))
		return out
	}
	mixNonce := func(base [GCMNonceSize]byte, label string) [GCMNonceSize]byte {
		mac := hmac.New(sha256.New, base[:])
		mac.Write([]byte(label))
		mac.Write(binding)
		var out [GCMNonceSize]byte
		copy(out[:], mac.Sum(nil))
		return out
	}
	return &SessionKeys{
		C2SKey:       mix(keys.C2SKey, "hynext-tlsbind-c2s-key"),
		S2CKey:       mix(keys.S2CKey, "hynext-tlsbind-s2c-key"),
		C2SNonceBase: mixNonce(keys.C2SNonceBase, "hynext-tlsbind-c2s-nonce"),
		S2CNonceBase: mixNonce(keys.S2CNonceBase, "hynext-tlsbind-s2c-nonce"),
	}
}

func deriveNextEpoch(curKey [AES256KeySize]byte, epoch uint32) ([AES256KeySize]byte, [GCMNonceSize]byte) {
	var epBuf [4]byte
	binary.BigEndian.PutUint32(epBuf[:], epoch)

	mac := hmac.New(sha256.New, curKey[:])
	mac.Write([]byte("hynext-rekey-v1-key"))
	mac.Write(epBuf[:])
	var nextKey [AES256KeySize]byte
	copy(nextKey[:], mac.Sum(nil))

	nmac := hmac.New(sha256.New, curKey[:])
	nmac.Write([]byte("hynext-rekey-v1-nonce"))
	nmac.Write(epBuf[:])
	var nextNonce [GCMNonceSize]byte
	copy(nextNonce[:], nmac.Sum(nil))
	return nextKey, nextNonce
}

func deriveDatagramKey(key [AES256KeySize]byte, label string) [AES256KeySize]byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(label))
	var out [AES256KeySize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func deriveDatagramNonce(base [GCMNonceSize]byte, label string) [GCMNonceSize]byte {
	mac := hmac.New(sha256.New, base[:])
	mac.Write([]byte(label))
	var out [GCMNonceSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}
