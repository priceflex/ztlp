package ztlp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/flynn/noise"
)

// NodeID is a 128-bit (16-byte) random identifier for a ZTLP node.
// NodeIDs are NOT derived from public keys — they are randomly generated
// at enrollment time.
type NodeID [NodeIDSize]byte

// GenerateNodeID creates a new random 128-bit NodeID.
func GenerateNodeID() (NodeID, error) {
	var id NodeID
	if _, err := rand.Read(id[:]); err != nil {
		return id, fmt.Errorf("ztlp: generate NodeID: %w", err)
	}
	return id, nil
}

// NodeIDFromBytes creates a NodeID from a raw byte slice.
// Returns an error if the slice is not exactly 16 bytes.
func NodeIDFromBytes(b []byte) (NodeID, error) {
	var id NodeID
	if len(b) != NodeIDSize {
		return id, fmt.Errorf("ztlp: NodeID must be %d bytes, got %d", NodeIDSize, len(b))
	}
	copy(id[:], b)
	return id, nil
}

// NodeIDFromHex parses a hex-encoded NodeID string.
func NodeIDFromHex(s string) (NodeID, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return NodeID{}, fmt.Errorf("ztlp: invalid NodeID hex: %w", err)
	}
	return NodeIDFromBytes(b)
}

// IsZero returns true if the NodeID is all zeros.
func (n NodeID) IsZero() bool {
	return n == NodeID{}
}

// String returns the hex representation of the NodeID.
func (n NodeID) String() string {
	return hex.EncodeToString(n[:])
}

// Bytes returns the raw byte slice.
func (n NodeID) Bytes() []byte {
	return n[:]
}

// MarshalJSON implements json.Marshaler, encoding as a hex string.
func (n NodeID) MarshalJSON() ([]byte, error) {
	return json.Marshal(n.String())
}

// UnmarshalJSON implements json.Unmarshaler, decoding from a hex string.
func (n *NodeID) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := NodeIDFromHex(s)
	if err != nil {
		return err
	}
	*n = parsed
	return nil
}

// Identity represents a ZTLP node identity with cryptographic keys.
// This mirrors the Rust NodeIdentity struct.
type Identity struct {
	// NodeID is the stable 128-bit node identifier.
	NodeID NodeID `json:"node_id"`

	// StaticPrivateKey is the X25519 private key (32 bytes) for Noise_XX.
	StaticPrivateKey []byte `json:"static_private_key"`

	// StaticPublicKey is the X25519 public key (32 bytes).
	StaticPublicKey []byte `json:"static_public_key"`
}

// GenerateIdentity creates a new identity with a random NodeID and X25519 keypair.
// The keypair is generated using the flynn/noise library for compatibility
// with the Noise_XX handshake.
func GenerateIdentity() (*Identity, error) {
	nodeID, err := GenerateNodeID()
	if err != nil {
		return nil, err
	}

	// Generate X25519 keypair using the noise library (same approach as the Rust
	// implementation which uses snow's key generation).
	dh := noise.DH25519
	kp, err := dh.GenerateKeypair(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ztlp: generate keypair: %w", err)
	}

	return &Identity{
		NodeID:           nodeID,
		StaticPrivateKey: kp.Private,
		StaticPublicKey:  kp.Public,
	}, nil
}

// LoadIdentity reads an identity from a JSON file.
// The format is compatible with the Rust implementation's identity files.
func LoadIdentity(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("ztlp: load identity: %w", err)
	}

	// Parse the JSON using hex-encoded bytes (matching Rust's serde format)
	var raw struct {
		NodeID           string `json:"node_id"`
		StaticPrivateKey string `json:"static_private_key"`
		StaticPublicKey  string `json:"static_public_key"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("ztlp: parse identity JSON: %w", err)
	}

	nodeID, err := NodeIDFromHex(raw.NodeID)
	if err != nil {
		return nil, err
	}

	privKey, err := hex.DecodeString(raw.StaticPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("ztlp: decode private key: %w", err)
	}

	pubKey, err := hex.DecodeString(raw.StaticPublicKey)
	if err != nil {
		return nil, fmt.Errorf("ztlp: decode public key: %w", err)
	}

	return &Identity{
		NodeID:           nodeID,
		StaticPrivateKey: privKey,
		StaticPublicKey:  pubKey,
	}, nil
}

// Save writes the identity to a JSON file in the same format as the Rust
// implementation (hex-encoded byte fields).
// It writes to a temporary file first, then atomically renames it to the
// destination path. The temporary file is created with 0600 permissions
// (owner read/write only), ensuring private keys are never readable by
// other local users even if the destination already exists with weaker perms.
func (id *Identity) Save(path string) error {
	raw := struct {
		NodeID           string `json:"node_id"`
		StaticPrivateKey string `json:"static_private_key"`
		StaticPublicKey  string `json:"static_public_key"`
	}{
		NodeID:           id.NodeID.String(),
		StaticPrivateKey: hex.EncodeToString(id.StaticPrivateKey),
		StaticPublicKey:  hex.EncodeToString(id.StaticPublicKey),
	}

	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return fmt.Errorf("ztlp: marshal identity: %w", err)
	}

	// Ensure parent directory exists with 0700 perms (if it doesn't already).
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("ztlp: create identity directory: %w", err)
	}

	// Create temp file in the same directory so rename is atomic.
	tmp, err := os.CreateTemp(dir, "identity.json.*")
	if err != nil {
		return fmt.Errorf("ztlp: create temp identity: %w", err)
	}
	tmpName := tmp.Name()

	// Ensure cleanup on any error.
	defer func() {
		if tmp != nil {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	// Write bytes, sync, and close BEFORE rename.
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("ztlp: write identity data: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("ztlp: sync identity: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("ztlp: close identity file: %w", err)
	}

	// Set strict permissions BEFORE the rename so that no intermediate state
	// exposes the private key.
	if err := os.Chmod(tmpName, 0600); err != nil {
		return fmt.Errorf("ztlp: set identity permissions: %w", err)
	}

	// Atomically replace destination. On Unix this is safe even if dest exists
	// with different permissions/owner (as long as we own it or have write access).
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("ztlp: rename identity: %w", err)
	}

	// Rename succeeded: prevent deferred cleanup from removing the real file.
	tmp = nil
	return nil
}
