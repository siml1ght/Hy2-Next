package hynext

import (
	"crypto/hmac"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

const (
	// ProtocolVersion is the HyNext inner framing version negotiated via FrameTypeHello.
	ProtocolVersion uint16 = 2

	CapStreamReset uint32 = 1 << 0
	CapUDPAssoc    uint32 = 1 << 1
	CapProfileHop  uint32 = 1 << 2
	CapBurstSmear  uint32 = 1 << 3
	CapBulkRotate  uint32 = 1 << 4
	CapDatagram      uint32 = 1 << 5
	CapRekey         uint32 = 1 << 6
	CapTLSBind       uint32 = 1 << 7
	CapDatagramRekey uint32 = 1 << 8
	CapUDPFrag       uint32 = 1 << 9

	DefaultCaps = CapStreamReset | CapUDPAssoc | CapProfileHop | CapBurstSmear | CapBulkRotate | CapDatagram | CapRekey | CapTLSBind | CapDatagramRekey | CapUDPFrag

	helloPayloadSize = 6
)

// EncodeHello serializes protocol version and capability bitmask for FrameTypeHello.
func EncodeHello(version uint16, caps uint32) []byte {
	buf := make([]byte, helloPayloadSize)
	binary.BigEndian.PutUint16(buf[0:2], version)
	binary.BigEndian.PutUint32(buf[2:6], caps)
	return buf
}

// DecodeHello parses a FrameTypeHello payload.
func DecodeHello(payload []byte) (version uint16, caps uint32, err error) {
	if len(payload) != helloPayloadSize {
		return 0, 0, ErrInvalidFrame
	}
	return binary.BigEndian.Uint16(payload[0:2]), binary.BigEndian.Uint32(payload[2:6]), nil
}

// UserStore manages multiple named PSKs for Zero-Signature multi-user auth
// (foundation for 2s-ui panel integration).
type UserStore struct {
	mu    sync.RWMutex
	users map[string][]byte
}

// NewUserStore constructs an empty UserStore.
func NewUserStore() *UserStore {
	return &UserStore{users: make(map[string][]byte)}
}

// Set adds or replaces a user's PSK.
func (s *UserStore) Set(userID string, psk []byte) error {
	id := strings.TrimSpace(userID)
	if id == "" {
		return errors.New("hynext: empty user id")
	}
	if len(psk) == 0 {
		return fmt.Errorf("hynext: empty PSK for user %q", id)
	}
	cp := make([]byte, len(psk))
	copy(cp, psk)
	s.mu.Lock()
	s.users[id] = cp
	s.mu.Unlock()
	return nil
}

// Delete removes a user from the store.
func (s *UserStore) Delete(userID string) {
	s.mu.Lock()
	delete(s.users, strings.TrimSpace(userID))
	s.mu.Unlock()
}

// Count returns the number of registered users.
func (s *UserStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users)
}

// Match verifies a client handshake tag against all registered users without
// early-exit timing leaks. Returns a copy of the matched user's PSK and
// the unmasked client padding length.
func (s *UserStore) Match(ts int64, nonce [NonceSize]byte, maskedPadLen [2]byte, tag []byte) (string, []byte, uint16, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var matchedID string
	var matchedPSK []byte
	var matchedPad uint16
	found := false
	for id, psk := range s.users {
		derived := deriveHandshakeKey(psk)
		padLen := unmaskClientPadLen(derived, ts, nonce, maskedPadLen)
		expected := computeClientTag(derived, ts, nonce, padLen)
		if hmac.Equal(tag, expected) && !found {
			found = true
			matchedID = id
			matchedPad = padLen
			matchedPSK = make([]byte, len(psk))
			copy(matchedPSK, psk)
		}
	}
	return matchedID, matchedPSK, matchedPad, found
}

// ReplaceFromFile atomically reloads all users from a JSON file without
// disconnecting active sessions.
func (s *UserStore) ReplaceFromFile(path string, defaultPSK []byte) error {
	loaded, err := LoadUsersFile(path)
	if err != nil {
		return err
	}
	if len(defaultPSK) > 0 {
		if err := loaded.Set("default", defaultPSK); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.users = loaded.users
	s.mu.Unlock()
	return nil
}

// LoadUsersFile loads a JSON map of {"userID": "psk", ...} into a UserStore.
func LoadUsersFile(path string) (*UserStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("hynext: parse users file: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("hynext: users file is empty")
	}
	store := NewUserStore()
	for id, psk := range raw {
		if err := store.Set(id, []byte(psk)); err != nil {
			return nil, err
		}
	}
	return store, nil
}
