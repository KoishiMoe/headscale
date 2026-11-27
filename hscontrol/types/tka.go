package types

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"tailscale.com/types/key"
)

// ErrInvalidNLPublicKey is returned when a Tailnet Lock public key string is
// malformed or represents an all-zero key.
var ErrInvalidNLPublicKey = errors.New("invalid tailnet lock public key")

// ParseNLPublicString parses a Tailnet Lock public key in either CLI format
// ("tlpub:<64-hex>") or text-marshaled format ("nlpub:<64-hex>").
func ParseNLPublicString(raw string) (key.NLPublic, error) {
	trimmed := strings.TrimSpace(raw)

	var hexPart string
	switch {
	case strings.HasPrefix(trimmed, "tlpub:"):
		hexPart = strings.TrimPrefix(trimmed, "tlpub:")
	case strings.HasPrefix(trimmed, "nlpub:"):
		hexPart = strings.TrimPrefix(trimmed, "nlpub:")
	default:
		return key.NLPublic{}, fmt.Errorf("%w %q: expected tlpub: or nlpub: prefix", ErrInvalidNLPublicKey, raw)
	}

	pubBytes, err := hex.DecodeString(hexPart)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return key.NLPublic{}, fmt.Errorf("%w %q: expected %d hex-encoded bytes", ErrInvalidNLPublicKey, raw, ed25519.PublicKeySize)
	}

	allZero := true
	for _, b := range pubBytes {
		if b != 0 {
			allZero = false
			break
		}
	}

	if allZero {
		return key.NLPublic{}, fmt.Errorf("%w %q: key is all zeros", ErrInvalidNLPublicKey, raw)
	}

	pub := key.NLPublicFromEd25519Unsafe(pubBytes)
	if pub.IsZero() {
		return key.NLPublic{}, fmt.Errorf("%w %q", ErrInvalidNLPublicKey, raw)
	}

	return pub, nil
}

// TKAState records the persistent Tailnet Key Authority (TKA) state for the tailnet.
type TKAState struct {
	ID                uint   `gorm:"primary_key"`
	Enabled           bool   `gorm:"column:enabled;default:false"`
	Head              string `gorm:"column:head"`
	DisablementSecret []byte `gorm:"column:disablement_secret"`
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

func (TKAState) TableName() string {
	return "tka_states"
}

// TKAAUM records an Authority Update Message (AUM) in the TKA hash chain.
type TKAAUM struct {
	Hash       string `gorm:"column:hash;primary_key"`
	ParentHash string `gorm:"column:parent_hash;index:idx_tka_aums_parent_hash"`
	Data       []byte `gorm:"column:data"`
	CreatedAt  time.Time
}

func (TKAAUM) TableName() string {
	return "tka_aums"
}

// TKADebugInfo describes the Tailnet Key Authority (TKA) state exposed on /debug/tka.
type TKADebugInfo struct {
	ConfigEnabled        bool                 `json:"config_enabled"`
	Enabled              bool                 `json:"enabled"`
	Head                 string               `json:"head,omitempty"`
	HasDisablementSecret bool                 `json:"has_disablement_secret"`
	DisablementHashes    int                  `json:"disablement_hashes"`
	AUMCount             int                  `json:"aum_count"`
	TrustedKeys          []TKATrustedKeyDebug `json:"trusted_keys"`
	Summary              TKADebugSummary      `json:"summary"`
	Nodes                []TKANodeDebugInfo   `json:"nodes"`
}

// TKATrustedKeyDebug describes a trusted signing key in the TKA.
type TKATrustedKeyDebug struct {
	KeyID     string            `json:"key_id"`
	PublicKey string            `json:"public_key"`
	Votes     uint              `json:"votes"`
	Kind      string            `json:"kind"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// TKADebugSummary provides high-level node counts relative to Tailnet Lock.
type TKADebugSummary struct {
	TotalNodes      int `json:"total_nodes"`
	SignedNodes     int `json:"signed_nodes"`
	AuthorizedNodes int `json:"authorized_nodes"`
	UnsignedNodes   int `json:"unsigned_nodes"`
}

// TKANodeDebugInfo describes the Tailnet Lock status of an individual node.
type TKANodeDebugInfo struct {
	ID           NodeID `json:"id"`
	Hostname     string `json:"hostname"`
	GivenName    string `json:"given_name"`
	NodeKey      string `json:"node_key"`
	NLKey        string `json:"nl_key,omitempty"`
	Signed       bool   `json:"signed"`
	Authorized   bool   `json:"authorized"`
	SigningKeyID string `json:"signing_key_id,omitempty"`
}
