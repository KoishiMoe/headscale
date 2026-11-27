package state

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

const pendingTKAInitTTL = 5 * time.Minute

var (
	// ErrTKAConfigDisabled is returned when Tailnet Lock RPCs are called while
	// tailnet_lock.enabled is false in server configuration.
	ErrTKAConfigDisabled = errors.New("tailnet lock is disabled in server configuration")

	// ErrTKANotInitialized is returned when an operation requires an active TKA
	// authority, but Tailnet Lock has not been initialized.
	ErrTKANotInitialized = errors.New("tailnet lock is not initialized")

	// ErrTKAAlreadyInitialized is returned when attempting to initialize Tailnet
	// Lock while an authority is already active.
	ErrTKAAlreadyInitialized = errors.New("tailnet lock is already initialized")

	// ErrTKAPendingInitConflict is returned when another node already holds an
	// unexpired pending initialization reservation.
	ErrTKAPendingInitConflict = errors.New("tailnet lock initialization is already in progress by another node")

	// ErrTKAPendingInitMissing is returned when TKAInitFinish is called without a
	// matching unexpired TKAInitBegin reservation.
	ErrTKAPendingInitMissing = errors.New("no matching pending tailnet lock initialization")

	// ErrTKASupportDisablementRejected is returned when a client submits a
	// Tailscale support disablement secret (--gen-disablement-for-support).
	ErrTKASupportDisablementRejected = errors.New("support disablement secrets are rejected by Headscale policy")

	// ErrTKAForbidden is returned when a caller lacks authorization for a
	// privileged Tailnet Lock operation (such as init or affected-sigs).
	ErrTKAForbidden = errors.New("operation not permitted under tailnet lock policy")

	// ErrTKAInvalidSignature is returned when a NodeKeySignature is malformed or
	// binds a different NodeKey than expected.
	ErrTKAInvalidSignature = errors.New("invalid node key signature")

	// ErrTKASignatureUnauthorized is returned when a NodeKeySignature is rejected
	// by the active TKA authority.
	ErrTKASignatureUnauthorized = errors.New("node key signature is not authorized by tailnet lock")

	// ErrTKAInvalidDisablement is returned when a disablement secret does not
	// match any disablement value in the active TKA authority.
	ErrTKAInvalidDisablement = errors.New("invalid tailnet lock disablement secret")

	// ErrTKAInvalidAUM is returned when an AUM cannot be unserialized or fails
	// TKA verification.
	ErrTKAInvalidAUM = errors.New("invalid tailnet lock AUM")

	// ErrTKAInvalidOffer is returned when a TKA sync offer or head hash is malformed.
	ErrTKAInvalidOffer = errors.New("invalid tailnet lock sync offer")

	// ErrTKANoBootstrapData is returned when neither an active genesis AUM nor a
	// disablement secret is available to bootstrap a node.
	ErrTKANoBootstrapData = errors.New("no tailnet lock bootstrap data available")
)

type pendingTKAInit struct {
	genesisAUM tka.AUM
	rawAUM     tkatype.MarshaledAUM
	nodeID     types.NodeID
	machineKey key.MachinePublic
	expiresAt  time.Time
}

// dbChonk wraps an in-memory [tka.Mem] alongside the ordered list of verified
// AUMs so staging clones can validate and compute new heads before committing
// to SQLite/PostgreSQL.
type dbChonk struct {
	mem  *tka.Mem
	aums []tka.AUM
}

func newDBChonk(genesis tka.AUM, allAUMs []tka.AUM) (*dbChonk, error) {
	mem := tka.ChonkMem()
	if err := mem.SetLastActiveAncestor(genesis.Hash()); err != nil {
		return nil, fmt.Errorf("setting last active ancestor: %w", err)
	}

	if err := mem.CommitVerifiedAUMs(allAUMs); err != nil {
		return nil, fmt.Errorf("committing AUMs to memory chonk: %w", err)
	}

	return &dbChonk{
		mem:  mem,
		aums: slices.Clone(allAUMs),
	}, nil
}

// capturingChonk stages verified AUMs on an isolated [tka.Mem] clone during
// [tka.Authority.InformIdempotent] so database persistence and in-memory state
// swap happen atomically.
type capturingChonk struct {
	*tka.Mem
	captured []tka.AUM
}

func (c *capturingChonk) CommitVerifiedAUMs(updates []tka.AUM) error {
	if err := c.Mem.CommitVerifiedAUMs(updates); err != nil {
		return err
	}

	c.captured = append(c.captured, updates...)

	return nil
}

func (d *dbChonk) newCapturingClone() (*capturingChonk, error) {
	clone := tka.ChonkMem()

	anc, err := d.mem.LastActiveAncestor()
	if err != nil {
		return nil, err
	}

	if anc != nil {
		if err := clone.SetLastActiveAncestor(*anc); err != nil {
			return nil, err
		}
	}

	if err := clone.CommitVerifiedAUMs(d.aums); err != nil {
		return nil, err
	}

	return &capturingChonk{Mem: clone}, nil
}

func persistAUMsTx(tx *gorm.DB, updates []tka.AUM, now time.Time) error {
	for i := range updates {
		hashBytes, err := updates[i].Hash().MarshalText()
		if err != nil {
			return fmt.Errorf("marshaling AUM hash: %w", err)
		}

		var parentStr string
		if parentHash, hasParent := updates[i].Parent(); hasParent {
			parentBytes, err := parentHash.MarshalText()
			if err != nil {
				return fmt.Errorf("marshaling parent AUM hash: %w", err)
			}

			parentStr = string(parentBytes)
		}

		row := types.TKAAUM{
			Hash:       string(hashBytes),
			ParentHash: parentStr,
			Data:       slices.Clone(updates[i].Serialize()),
			CreatedAt:  now,
		}

		err = tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error
		if err != nil {
			return fmt.Errorf("inserting AUM %s: %w", row.Hash, err)
		}
	}

	return nil
}

func upsertTKAStateTx(tx *gorm.DB, enabled bool, head string, disablementSecret []byte, now time.Time) error {
	var existing types.TKAState

	err := tx.Order("id ASC").First(&existing).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		row := types.TKAState{
			Enabled:           enabled,
			Head:              head,
			DisablementSecret: slices.Clone(disablementSecret),
			CreatedAt:         now,
			UpdatedAt:         now,
		}

		return tx.Create(&row).Error
	}

	if err != nil {
		return fmt.Errorf("querying tka_states: %w", err)
	}

	return tx.Model(&types.TKAState{}).
		Where("id = ?", existing.ID).
		Select("Enabled", "Head", "DisablementSecret", "UpdatedAt").
		Updates(types.TKAState{
			Enabled:           enabled,
			Head:              head,
			DisablementSecret: slices.Clone(disablementSecret),
			UpdatedAt:         now,
		}).Error
}

// initTKA loads persisted Tailnet Lock state at server startup and enforces
// configuration/database invariants.
func (s *State) initTKA() error {
	var stateRow types.TKAState

	err := s.db.DB.Order("id ASC").First(&stateRow).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("loading tka_states: %w", err)
	}

	if stateRow.Enabled && !s.cfg.TailnetLock.Enabled {
		return errors.New(
			"tailnet lock is active in the database, but tailnet_lock.enabled is false in config; " +
				"re-enable tailnet_lock.enabled and run `tailscale lock disable` before turning it off",
		)
	}

	if !stateRow.Enabled {
		if len(stateRow.DisablementSecret) > 0 {
			s.tkaDisablementSecret = slices.Clone(stateRow.DisablementSecret)
		}

		return nil
	}

	var aumRows []types.TKAAUM
	if err := s.db.DB.Order("created_at ASC").Find(&aumRows).Error; err != nil {
		return fmt.Errorf("loading tka_aums: %w", err)
	}

	if len(aumRows) == 0 {
		return errors.New("tka_states marks tailnet lock enabled, but tka_aums is empty")
	}

	parsedAUMs := make([]tka.AUM, 0, len(aumRows))

	var (
		genesis    tka.AUM
		rawGenesis tkatype.MarshaledAUM
		hasGenesis bool
	)

	for _, row := range aumRows {
		var aum tka.AUM
		if err := aum.Unserialize(row.Data); err != nil {
			return fmt.Errorf("unserializing stored AUM %s: %w", row.Hash, err)
		}

		computedHash, err := aum.Hash().MarshalText()
		if err != nil {
			return fmt.Errorf("marshaling stored AUM hash: %w", err)
		}

		if string(computedHash) != row.Hash {
			return fmt.Errorf("stored AUM hash mismatch: row=%q computed=%q", row.Hash, string(computedHash))
		}

		if _, hasParent := aum.Parent(); !hasParent && row.ParentHash == "" && !hasGenesis {
			genesis = aum
			rawGenesis = slices.Clone(aum.Serialize())
			hasGenesis = true
		}

		parsedAUMs = append(parsedAUMs, aum)
	}

	if !hasGenesis {
		return errors.New("tka_aums contains no genesis AUM")
	}

	storage, err := newDBChonk(genesis, parsedAUMs)
	if err != nil {
		return fmt.Errorf("rebuilding TKA storage: %w", err)
	}

	auth, err := tka.Open(storage.mem)
	if err != nil {
		return fmt.Errorf("opening TKA authority: %w", err)
	}

	headBytes, err := auth.Head().MarshalText()
	if err != nil {
		return fmt.Errorf("marshaling restored TKA head: %w", err)
	}

	if string(headBytes) != stateRow.Head {
		return fmt.Errorf("restored TKA head %q does not match tka_states.head %q", string(headBytes), stateRow.Head)
	}

	s.tkaStorage = storage
	s.tkaAuthority = auth
	s.tkaGenesisAUM = rawGenesis
	s.tkaDisablementSecret = nil
	s.tkaGen = 1
	s.tkaEnabled.Store(true)

	log.Info().
		Str(zf.TKAHead, string(headBytes)).
		Int(zf.TKAAUMCount, len(parsedAUMs)).
		Msg("Tailnet Lock authority restored from database")

	return nil
}

// TKAEnabled reports whether a Tailnet Key Authority is currently active.
// Backed by an atomic boolean so callers never block on tkaMu.
func (s *State) TKAEnabled() bool {
	return s.tkaEnabled.Load()
}

// TKADisabledWithSecret reports whether Tailnet Lock is currently disabled with
// a persisted disablement secret so offline straggler nodes can still unlock
// via /machine/tka/bootstrap upon reconnecting.
func (s *State) TKADisabledWithSecret() bool {
	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	return !s.tkaEnabled.Load() && len(s.tkaDisablementSecret) > 0
}

// TKAInfo builds the [tailcfg.TKAInfo] carried in [tailcfg.MapResponse].
//
// When Tailnet Lock was previously disabled via `tailscale lock disable`,
// Disabled: true is still emitted even if tailnet_lock.enabled was later turned
// off in config.yaml, matching Tailscale client expectations so offline nodes
// with local tka-profiles fetch the disablement secret and unlock cleanly.
func (s *State) TKAInfo() *tailcfg.TKAInfo {
	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	if s.tkaEnabled.Load() && s.tkaAuthority != nil {
		headBytes, err := s.tkaAuthority.Head().MarshalText()
		if err != nil {
			log.Error().Caller().Err(err).Msg("failed to marshal TKA head hash")
			return nil
		}

		return &tailcfg.TKAInfo{
			Head: string(headBytes),
		}
	}

	if len(s.tkaDisablementSecret) > 0 {
		return &tailcfg.TKAInfo{
			Disabled: true,
		}
	}

	return nil
}

// UpdateNodeNLKey backfills and persists an existing node's Network Lock public
// key when an upgraded node (with zero NLKey) reconnects on the wake-up path.
// Existing non-zero NLKeys are never overwritten on wake-up.
func (s *State) UpdateNodeNLKey(nodeID types.NodeID, nlKey key.NLPublic) (types.NodeView, error) {
	if nlKey.IsZero() {
		nv, ok := s.GetNodeByID(nodeID)
		if !ok {
			return types.NodeView{}, ErrNodeNotFound
		}

		return nv, nil
	}

	var didBackfill bool

	updated, ok := s.nodeStore.UpdateNode(nodeID, func(node *types.Node) {
		if node.NLKey.IsZero() {
			node.NLKey = nlKey
			didBackfill = true
		}
	})
	if !ok {
		return types.NodeView{}, ErrNodeNotFound
	}

	if !didBackfill {
		return updated, nil
	}

	return s.persistNode(updated)
}

func extractSignatureNodeKey(sig tka.NodeKeySignature) (key.NodePublic, error) {
	if len(sig.Pubkey) == 0 {
		return key.NodePublic{}, errors.New("signature has empty pubkey")
	}

	var nk key.NodePublic
	if err := nk.UnmarshalBinary(sig.Pubkey); err != nil {
		return key.NodePublic{}, fmt.Errorf("unmarshaling signature pubkey: %w", err)
	}

	if nk.IsZero() {
		return key.NodePublic{}, errors.New("signature has zero node key")
	}

	return nk, nil
}

// ValidateRegistrationSignature verifies a client-supplied NodeKeySignature
// during /machine/register or deferred browser authentication.
// Empty signatures are permitted so unsigned nodes can join and wait in
// peer quarantine until signed via `tailscale lock sign`.
func (s *State) ValidateRegistrationSignature(
	nodeKey key.NodePublic,
	sigBytes tkatype.MarshaledSignature,
) error {
	if len(sigBytes) == 0 {
		return nil
	}

	var sig tka.NodeKeySignature
	if err := sig.Unserialize(sigBytes); err != nil {
		return fmt.Errorf("%w: %w", ErrTKAInvalidSignature, err)
	}

	sigNodeKey, err := extractSignatureNodeKey(sig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTKAInvalidSignature, err)
	}

	if sigNodeKey != nodeKey {
		return fmt.Errorf("%w: signature pubkey does not match node key", ErrTKAInvalidSignature)
	}

	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	if s.tkaEnabled.Load() && s.tkaAuthority != nil {
		if err := s.tkaAuthority.NodeKeyAuthorized(nodeKey, sigBytes); err != nil {
			return fmt.Errorf("%w: %w", ErrTKASignatureUnauthorized, err)
		}
	}

	return nil
}

// TKARotationChallenge checks whether an incoming RegisterRequest is an
// in-place key rotation of an already-signed node on the same machine with a
// matching NLKey. When true, it returns the existing authorized signature so
// control can reply with RegisterResponse{NodeKeySignature: oldSig}, prompting
// the client to wrap it via [tka.ResignNKS] and retry registration.
func (s *State) TKARotationChallenge(
	req tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) (tkatype.MarshaledSignature, bool) {
	if len(req.NodeKeySignature) > 0 ||
		req.OldNodeKey.IsZero() ||
		req.OldNodeKey == req.NodeKey ||
		req.NLKey.IsZero() {
		return nil, false
	}

	oldNode, ok := s.GetNodeByNodeKey(req.OldNodeKey)
	if !ok ||
		oldNode.MachineKey() != machineKey ||
		oldNode.NLKey().IsZero() ||
		oldNode.NLKey() != req.NLKey ||
		oldNode.KeySignature().Len() == 0 {
		return nil, false
	}

	// For PreAuthKey registrations, only issue a rotation challenge if the key
	// will re-authenticate oldNode in place rather than creating a sibling node
	// for a different user on the same machine (which would collide in
	// client-side rotationTracker).
	if req.Auth != nil && req.Auth.AuthKey != "" {
		pak, err := s.GetPreAuthKey(req.Auth.AuthKey)
		if err != nil {
			return nil, false
		}

		target, exists, findErr := s.findExistingNodeForPAK(machineKey, pak, req.NodeKey)
		if findErr != nil || !exists || target.ID() != oldNode.ID() {
			return nil, false
		}
	}

	oldSig := slices.Clone(oldNode.KeySignature().AsSlice())

	var parsed tka.NodeKeySignature
	if err := parsed.Unserialize(oldSig); err != nil {
		return nil, false
	}

	wrapPub, hasWrap := parsed.UnverifiedWrappingPublic()
	if !hasWrap || !bytes.Equal(wrapPub, []byte(req.NLKey.Verifier())) {
		return nil, false
	}

	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	if !s.tkaEnabled.Load() || s.tkaAuthority == nil {
		return nil, false
	}

	if err := s.tkaAuthority.NodeKeyAuthorized(oldNode.NodeKey(), oldSig); err != nil {
		return nil, false
	}

	return oldSig, true
}

// isSiblingRotationCollision reports whether sigBytes is a SigRotation chaining
// off a NodeKey or SigDirect WrappingPubkey still claimed by another live
// sibling node on machineKey (excluding excludeNodeID when updating in place).
// Dropping such a signature prevents peer rotationTracker instances from
// evicting live sibling nodes on multi-user shared machines.
func (s *State) isSiblingRotationCollision(
	machineKey key.MachinePublic,
	excludeNodeID types.NodeID,
	sigBytes tkatype.MarshaledSignature,
) bool {
	if len(sigBytes) == 0 {
		return false
	}

	siblings := s.nodeStore.GetNodesByMachineKeyAllUsers(machineKey)
	if len(siblings) == 0 {
		return false
	}

	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	if !s.tkaEnabled.Load() || s.tkaAuthority == nil {
		return false
	}

	var sig tka.NodeKeySignature
	if err := sig.Unserialize(sigBytes); err != nil || sig.SigKind != tka.SigRotation {
		return false
	}

	sigNodeKey, err := extractSignatureNodeKey(sig)
	if err != nil {
		return false
	}

	details, err := s.tkaAuthority.NodeKeyAuthorizedWithDetails(sigNodeKey, sigBytes)
	if err != nil || details == nil || len(details.PrevNodeKeys) == 0 {
		return false
	}

	var directWrap []byte
	if details.InitialSig.SigKind == tka.SigDirect && len(details.InitialSig.WrappingPubkey) > 0 {
		directWrap = details.InitialSig.WrappingPubkey
	}

	for _, sib := range siblings {
		if excludeNodeID != 0 && sib.ID() == excludeNodeID {
			continue
		}

		if slices.Contains(details.PrevNodeKeys, sib.NodeKey()) {
			return true
		}

		if len(directWrap) == 0 || sib.KeySignature().Len() == 0 {
			continue
		}

		sibSigBytes := sib.KeySignature().AsSlice()

		var sibSig tka.NodeKeySignature
		if err := sibSig.Unserialize(sibSigBytes); err != nil || sibSig.SigKind != tka.SigRotation {
			continue
		}

		sibDetails, sibErr := s.tkaAuthority.NodeKeyAuthorizedWithDetails(sib.NodeKey(), sibSigBytes)
		if sibErr == nil && sibDetails != nil &&
			sibDetails.InitialSig.SigKind == tka.SigDirect &&
			bytes.Equal(sibDetails.InitialSig.WrappingPubkey, directWrap) {
			return true
		}
	}

	return false
}

// authorizeTKAInitCaller enforces caller requirements for /machine/tka/init/*:
// the caller must have registered a non-zero NLKey, and if
// tailnet_lock.allowed_init_keys is configured, the caller's NLKey must match
// one of the operator-approved keys.
func (s *State) authorizeTKAInitCaller(caller types.NodeView) error {
	if caller.NLKey().IsZero() {
		return fmt.Errorf("%w: caller node has no tailnet lock key", ErrTKAForbidden)
	}

	if len(s.cfg.TailnetLock.AllowedInitKeys) == 0 {
		return nil
	}

	for _, raw := range s.cfg.TailnetLock.AllowedInitKeys {
		allowedPub, err := types.ParseNLPublicString(raw)
		if err != nil {
			return fmt.Errorf("%w: invalid tailnet_lock.allowed_init_keys entry: %w", ErrTKAForbidden, err)
		}

		if allowedPub == caller.NLKey() {
			return nil
		}
	}

	return fmt.Errorf(
		"%w: caller tailnet lock key %s is not in tailnet_lock.allowed_init_keys",
		ErrTKAForbidden,
		caller.NLKey().CLIString(),
	)
}

// genesisSignedByCaller checks that a verified genesis AUM lists callerNL as a
// trusted Key25519 entry and carries a verified signature from callerNL,
// proving private-key possession during /machine/tka/init/*.
func genesisSignedByCaller(genesis tka.AUM, callerNL key.NLPublic) bool {
	if callerNL.IsZero() || genesis.State == nil {
		return false
	}

	callerKeyID := callerNL.KeyID()
	callerPub := callerNL.Verifier()

	hasMatchingKey := slices.ContainsFunc(genesis.State.Keys, func(k tka.Key) bool {
		id, err := k.ID()
		return err == nil &&
			k.Kind == tka.Key25519 &&
			bytes.Equal(id, callerKeyID) &&
			bytes.Equal(k.Public, callerPub)
	})
	if !hasMatchingKey {
		return false
	}

	return slices.ContainsFunc(genesis.Signatures, func(sig tkatype.Signature) bool {
		return bytes.Equal(sig.KeyID, callerKeyID)
	})
}

// callerAuthorizedAsTrustedSigner verifies that caller holds a trusted signing
// key AND an active SigDirect (or SigRotation rooted at SigDirect) signature
// binding WrappingPubkey to caller.NLKey(), preventing unprivileged or
// SigCredential nodes from spoofing a trusted NLKey.
func callerAuthorizedAsTrustedSigner(auth *tka.Authority, caller types.NodeView) bool {
	if auth == nil || !caller.Valid() || caller.NLKey().IsZero() {
		return false
	}

	if !auth.KeyTrusted(caller.NLKey().KeyID()) {
		return false
	}

	sigBytes := caller.KeySignature().AsSlice()
	if len(sigBytes) == 0 {
		return false
	}

	var parsed tka.NodeKeySignature
	if err := parsed.Unserialize(sigBytes); err != nil {
		return false
	}

	callerPub := caller.NLKey().Verifier()

	switch parsed.SigKind {
	case tka.SigDirect:
		if err := auth.NodeKeyAuthorized(caller.NodeKey(), sigBytes); err != nil {
			return false
		}

		return len(parsed.WrappingPubkey) > 0 && bytes.Equal(parsed.WrappingPubkey, callerPub)
	case tka.SigRotation:
		details, err := auth.NodeKeyAuthorizedWithDetails(caller.NodeKey(), sigBytes)
		if err != nil || details == nil || details.InitialSig.SigKind != tka.SigDirect {
			return false
		}

		return len(details.InitialSig.WrappingPubkey) > 0 &&
			bytes.Equal(details.InitialSig.WrappingPubkey, callerPub)
	default:
		return false
	}
}

// TKAInitBegin validates a genesis AUM and stages a short-lived in-memory
// initialization reservation, returning all existing nodes that need initial
// signatures.
func (s *State) TKAInitBegin(
	caller types.NodeView,
	req tailcfg.TKAInitBeginRequest,
) (*tailcfg.TKAInitBeginResponse, error) {
	if !s.cfg.TailnetLock.Enabled {
		return nil, ErrTKAConfigDisabled
	}

	if err := s.authorizeTKAInitCaller(caller); err != nil {
		return nil, err
	}

	if len(req.GenesisAUM) == 0 {
		return nil, fmt.Errorf("%w: empty genesis AUM", ErrTKAInvalidAUM)
	}

	var genesis tka.AUM
	if err := genesis.Unserialize(req.GenesisAUM); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTKAInvalidAUM, err)
	}

	initAuth, err := tka.Bootstrap(tka.ChonkMem(), genesis)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTKAInvalidAUM, err)
	}

	// Require the initializing node's own NLKey to be trusted in genesis AND to
	// have cryptographically signed the genesis AUM (proving possession of an
	// allowed_init_keys private key rather than a spoofed RegisterRequest.NLKey).
	if !initAuth.KeyTrusted(caller.NLKey().KeyID()) || !genesisSignedByCaller(genesis, caller.NLKey()) {
		return nil, fmt.Errorf("%w: genesis AUM must trust and be signed by caller's tailnet lock key", ErrTKAForbidden)
	}

	now := time.Now()

	s.tkaMu.Lock()
	if s.tkaEnabled.Load() {
		s.tkaMu.Unlock()
		return nil, ErrTKAAlreadyInitialized
	}

	if s.pendingTKAInit != nil && now.Before(s.pendingTKAInit.expiresAt) &&
		(s.pendingTKAInit.nodeID != caller.ID() || s.pendingTKAInit.machineKey != caller.MachineKey()) {
		s.tkaMu.Unlock()
		return nil, ErrTKAPendingInitConflict
	}

	s.pendingTKAInit = &pendingTKAInit{
		genesisAUM: genesis,
		rawAUM:     slices.Clone(genesis.Serialize()),
		nodeID:     caller.ID(),
		machineKey: caller.MachineKey(),
		expiresAt:  now.Add(pendingTKAInitTTL),
	}
	s.tkaMu.Unlock()

	nodes := s.ListNodes()

	// Detect NLKeys claimed across multiple distinct machines before building
	// NeedSignatures so a rogue pre-init node spoofing another node's (e.g. a
	// co-signer's) NLKey cannot trick `tailscale lock init` into issuing a
	// SigDirect bound to that key. Same-machine multi-user siblings keep their
	// RotationPubkey unless they collide with caller.NLKey().
	nlKeyMachine := make(map[key.NLPublic]key.MachinePublic, nodes.Len())
	ambiguousNLKeys := make(map[key.NLPublic]bool)

	for _, n := range nodes.All() {
		if n.NodeKey().IsZero() || n.NLKey().IsZero() {
			continue
		}

		if prevMachine, seen := nlKeyMachine[n.NLKey()]; !seen {
			nlKeyMachine[n.NLKey()] = n.MachineKey()
		} else if prevMachine != n.MachineKey() {
			ambiguousNLKeys[n.NLKey()] = true
		}
	}

	needSigs := make([]tailcfg.TKASignInfo, 0, nodes.Len())

	for _, n := range nodes.All() {
		if n.NodeKey().IsZero() {
			continue
		}

		info := tailcfg.TKASignInfo{
			NodeID:     n.ID().NodeID(),
			NodePublic: n.NodeKey(),
		}
		if !n.NLKey().IsZero() {
			isCaller := n.ID() == caller.ID()
			spoofedCallerKey := !isCaller && n.NLKey() == caller.NLKey()
			crossMachineDuplicate := !isCaller && ambiguousNLKeys[n.NLKey()]

			if !spoofedCallerKey && !crossMachineDuplicate {
				info.RotationPubkey = slices.Clone([]byte(n.NLKey().Verifier()))
			} else {
				log.Warn().
					Uint64(zf.NodeID, n.ID().Uint64()).
					Msg("Omitting RotationPubkey during TKAInitBegin due to duplicate or conflicting NLKey")
			}
		}

		needSigs = append(needSigs, info)
	}

	slices.SortFunc(needSigs, func(a, b tailcfg.TKASignInfo) int {
		return cmp.Compare(a.NodeID, b.NodeID)
	})

	log.Info().
		Uint64(zf.NodeID, caller.ID().Uint64()).
		Int(zf.TKASignedNodes, len(needSigs)).
		Msg("Tailnet Lock initialization started")

	return &tailcfg.TKAInitBeginResponse{
		NeedSignatures: needSigs,
	}, nil
}

// TKAInitFinish verifies all submitted initial signatures against the staged
// genesis AUM and commits the authority + node signatures atomically under the
// global lock hierarchy (tkaMu -> persistMu -> NodeStore).
func (s *State) TKAInitFinish(
	caller types.NodeView,
	req tailcfg.TKAInitFinishRequest,
) (*tailcfg.TKAInitFinishResponse, change.Change, error) {
	if !s.cfg.TailnetLock.Enabled {
		return nil, change.Change{}, ErrTKAConfigDisabled
	}

	if len(req.SupportDisablement) > 0 {
		return nil, change.Change{}, ErrTKASupportDisablementRejected
	}

	if err := s.authorizeTKAInitCaller(caller); err != nil {
		return nil, change.Change{}, err
	}

	now := time.Now()

	s.tkaMu.Lock()
	defer s.tkaMu.Unlock()

	if s.tkaEnabled.Load() {
		return nil, change.Change{}, ErrTKAAlreadyInitialized
	}

	if s.pendingTKAInit == nil ||
		now.After(s.pendingTKAInit.expiresAt) ||
		s.pendingTKAInit.nodeID != caller.ID() ||
		s.pendingTKAInit.machineKey != caller.MachineKey() {
		return nil, change.Change{}, ErrTKAPendingInitMissing
	}

	genesis := s.pendingTKAInit.genesisAUM
	canonicalGenesis := slices.Clone(genesis.Serialize())

	storage, err := newDBChonk(genesis, []tka.AUM{genesis})
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("creating TKA storage: %w", err)
	}

	auth, err := tka.Open(storage.mem)
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("opening bootstrapped TKA authority: %w", err)
	}

	if !auth.KeyTrusted(caller.NLKey().KeyID()) || !genesisSignedByCaller(genesis, caller.NLKey()) {
		return nil, change.Change{}, fmt.Errorf("%w: genesis AUM must trust and be signed by caller's tailnet lock key", ErrTKAForbidden)
	}

	// Verify every submitted signature cryptographically against the new
	// authority before taking persistMu or opening the DB write transaction.
	type verifiedSig struct {
		nodeKey key.NodePublic
		sig     tkatype.MarshaledSignature
	}

	verified := make(map[types.NodeID]verifiedSig, len(req.Signatures))
	for tsNodeID, sigBytes := range req.Signatures {
		if tsNodeID <= 0 {
			return nil, change.Change{}, fmt.Errorf("%w: invalid node ID %d", ErrTKAInvalidSignature, tsNodeID)
		}

		if len(sigBytes) == 0 {
			continue
		}

		var parsed tka.NodeKeySignature
		if err := parsed.Unserialize(sigBytes); err != nil {
			return nil, change.Change{}, fmt.Errorf("%w for node %d: %w", ErrTKAInvalidSignature, tsNodeID, err)
		}

		sigNodeKey, err := extractSignatureNodeKey(parsed)
		if err != nil {
			return nil, change.Change{}, fmt.Errorf("%w for node %d: %w", ErrTKAInvalidSignature, tsNodeID, err)
		}

		if err := auth.NodeKeyAuthorized(sigNodeKey, sigBytes); err != nil {
			return nil, change.Change{}, fmt.Errorf("%w for node %d: %w", ErrTKASignatureUnauthorized, tsNodeID, err)
		}

		verified[types.NodeID(tsNodeID)] = verifiedSig{ //nolint:gosec // checked tsNodeID > 0
			nodeKey: sigNodeKey,
			sig:     slices.Clone(sigBytes),
		}
	}

	headBytes, err := auth.Head().MarshalText()
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("marshaling genesis head: %w", err)
	}

	headStr := string(headBytes)

	// Hold persistMu across the DB transaction and NodeStore.UpdateNodes (mirroring
	// State.DeleteNode) so concurrent MapRequest persistNode calls cannot clobber
	// initial signatures with pre-init NodeStore views.
	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	liveNodes := s.ListNodes()
	sigsToPersist := make(map[types.NodeID]verifiedSig, len(verified))

	for _, n := range liveNodes.All() {
		if vs, ok := verified[n.ID()]; ok && vs.nodeKey == n.NodeKey() {
			sigsToPersist[n.ID()] = vs
		}
	}

	// Refuse self-lockout: TKAInitFinish must include a valid initial signature
	// for the initializing node's current NodeKey.
	callerSig, hasCallerSig := sigsToPersist[caller.ID()]
	if !hasCallerSig || len(callerSig.sig) == 0 {
		return nil, change.Change{}, fmt.Errorf(
			"%w: missing valid initial signature for initializing node %d",
			ErrTKAInvalidSignature,
			caller.ID(),
		)
	}

	err = s.db.Write(func(tx *gorm.DB) error {
		if err := tx.Exec("DELETE FROM tka_aums").Error; err != nil {
			return fmt.Errorf("clearing old tka_aums: %w", err)
		}

		if err := persistAUMsTx(tx, []tka.AUM{genesis}, now); err != nil {
			return err
		}

		if err := upsertTKAStateTx(tx, true, headStr, nil, now); err != nil {
			return err
		}

		if err := tx.Exec("UPDATE nodes SET key_signature = NULL").Error; err != nil {
			return fmt.Errorf("clearing stale node signatures: %w", err)
		}

		for nodeID, vs := range sigsToPersist {
			err := tx.Model(&types.Node{}).
				Where("id = ? AND node_key = ?", nodeID, vs.nodeKey.String()).
				Update("key_signature", []byte(vs.sig)).Error
			if err != nil {
				return fmt.Errorf("saving signature for node %d: %w", nodeID, err)
			}
		}

		return nil
	})
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("committing tailnet lock initialization: %w", err)
	}

	s.tkaStorage = storage
	s.tkaAuthority = auth
	s.tkaGenesisAUM = canonicalGenesis
	s.tkaDisablementSecret = nil
	s.pendingTKAInit = nil
	s.tkaGen++
	s.tkaEnabled.Store(true)

	nodeUpdates := make(map[types.NodeID]UpdateNodeFunc, liveNodes.Len())
	for _, n := range liveNodes.All() {
		vs, hasSig := sigsToPersist[n.ID()]
		var sigCopy tkatype.MarshaledSignature
		if hasSig {
			sigCopy = slices.Clone(vs.sig)
		}

		expectedKey := n.NodeKey()
		nodeUpdates[n.ID()] = func(node *types.Node) {
			if hasSig && node.NodeKey == expectedKey {
				node.KeySignature = sigCopy
			} else {
				node.KeySignature = nil
			}
		}
	}

	if len(nodeUpdates) > 0 {
		s.nodeStore.UpdateNodes(nodeUpdates)
	}

	log.Info().
		Uint64(zf.NodeID, caller.ID().Uint64()).
		Str(zf.TKAHead, headStr).
		Int(zf.TKASignedNodes, len(sigsToPersist)).
		Msg("Tailnet Lock initialized")

	return &tailcfg.TKAInitFinishResponse{}, change.FullUpdate(), nil
}

// TKABootstrap returns either the genesis AUM (when Tailnet Lock is active) or
// the disablement secret (when Tailnet Lock was disabled).
func (s *State) TKABootstrap(
	req tailcfg.TKABootstrapRequest,
) (*tailcfg.TKABootstrapResponse, error) {
	if req.Head != "" {
		var h tka.AUMHash
		if err := h.UnmarshalText([]byte(req.Head)); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrTKAInvalidOffer, err)
		}
	}

	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	if s.tkaEnabled.Load() && len(s.tkaGenesisAUM) > 0 {
		if !s.cfg.TailnetLock.Enabled {
			return nil, ErrTKAConfigDisabled
		}

		return &tailcfg.TKABootstrapResponse{
			GenesisAUM: slices.Clone(s.tkaGenesisAUM),
		}, nil
	}

	if !s.tkaEnabled.Load() && len(s.tkaDisablementSecret) > 0 {
		return &tailcfg.TKABootstrapResponse{
			DisablementSecret: slices.Clone(s.tkaDisablementSecret),
		}, nil
	}

	return nil, ErrTKANoBootstrapData
}

// TKASyncOffer computes the AUMs missing on a remote client relative to the
// control plane's TKA chain.
func (s *State) TKASyncOffer(
	req tailcfg.TKASyncOfferRequest,
) (*tailcfg.TKASyncOfferResponse, error) {
	if !s.cfg.TailnetLock.Enabled {
		return nil, ErrTKAConfigDisabled
	}

	remoteOffer, err := tka.ToSyncOffer(req.Head, req.Ancestors)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTKAInvalidOffer, err)
	}

	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	if !s.tkaEnabled.Load() || s.tkaAuthority == nil || s.tkaStorage == nil {
		return nil, ErrTKANotInitialized
	}

	localOffer, err := s.tkaAuthority.SyncOffer(s.tkaStorage.mem)
	if err != nil {
		return nil, fmt.Errorf("building local sync offer: %w", err)
	}

	missing, err := s.tkaAuthority.MissingAUMs(s.tkaStorage.mem, remoteOffer)
	if err != nil {
		if errors.Is(err, tka.ErrNoIntersection) {
			return nil, fmt.Errorf("%w: %w", ErrTKAInvalidOffer, err)
		}

		return nil, fmt.Errorf("computing missing AUMs: %w", err)
	}

	headStr, ancestors, err := tka.FromSyncOffer(localOffer)
	if err != nil {
		return nil, fmt.Errorf("marshaling local sync offer: %w", err)
	}

	marshaled := make([]tkatype.MarshaledAUM, len(missing))
	for i := range missing {
		marshaled[i] = missing[i].Serialize()
	}

	return &tailcfg.TKASyncOfferResponse{
		Head:        headStr,
		Ancestors:   ancestors,
		MissingAUMs: marshaled,
	}, nil
}

// TKASyncSend applies client-submitted AUMs (including key additions, removals,
// and retroactive revocation fork AUMs) to the TKA chain and broadcasts
// [change.TKAOnly] only when the authority head actually changes.
func (s *State) TKASyncSend(
	req tailcfg.TKASyncSendRequest,
) (*tailcfg.TKASyncSendResponse, change.Change, error) {
	if !s.cfg.TailnetLock.Enabled {
		return nil, change.Change{}, ErrTKAConfigDisabled
	}

	if req.Head != "" {
		var h tka.AUMHash
		if err := h.UnmarshalText([]byte(req.Head)); err != nil {
			return nil, change.Change{}, fmt.Errorf("%w: %w", ErrTKAInvalidOffer, err)
		}
	}

	updates := make([]tka.AUM, 0, len(req.MissingAUMs))
	seenHashes := make(map[tka.AUMHash]struct{}, len(req.MissingAUMs))

	for i, raw := range req.MissingAUMs {
		var aum tka.AUM
		if err := aum.Unserialize(raw); err != nil {
			return nil, change.Change{}, fmt.Errorf("%w at index %d: %w", ErrTKAInvalidAUM, i, err)
		}

		h := aum.Hash()
		if _, dup := seenHashes[h]; dup {
			continue
		}

		seenHashes[h] = struct{}{}
		updates = append(updates, aum)
	}

	if len(updates) == 0 {
		s.tkaMu.RLock()
		defer s.tkaMu.RUnlock()

		if !s.tkaEnabled.Load() || s.tkaAuthority == nil {
			return nil, change.Change{}, ErrTKANotInitialized
		}

		headBytes, err := s.tkaAuthority.Head().MarshalText()
		if err != nil {
			return nil, change.Change{}, fmt.Errorf("marshaling TKA head: %w", err)
		}

		return &tailcfg.TKASyncSendResponse{
			Head: string(headBytes),
		}, change.Change{}, nil
	}

	s.tkaMu.Lock()
	defer s.tkaMu.Unlock()

	if !s.tkaEnabled.Load() || s.tkaAuthority == nil || s.tkaStorage == nil {
		return nil, change.Change{}, ErrTKANotInitialized
	}

	prevHead := s.tkaAuthority.Head()

	capChonk, err := s.tkaStorage.newCapturingClone()
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("staging TKA storage: %w", err)
	}

	newAuth, err := s.tkaAuthority.InformIdempotent(capChonk, updates)
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("%w: %w", ErrTKAInvalidAUM, err)
	}

	newHead := newAuth.Head()

	headBytes, err := newHead.MarshalText()
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("marshaling new TKA head: %w", err)
	}

	headStr := string(headBytes)
	now := time.Now()

	if len(capChonk.captured) > 0 || newHead != prevHead {
		err = s.db.Write(func(tx *gorm.DB) error {
			if err := persistAUMsTx(tx, capChonk.captured, now); err != nil {
				return err
			}

			return upsertTKAStateTx(tx, true, headStr, nil, now)
		})
		if err != nil {
			return nil, change.Change{}, fmt.Errorf("persisting TKA sync updates: %w", err)
		}

		s.tkaStorage.mem = capChonk.Mem
		s.tkaStorage.aums = append(s.tkaStorage.aums, capChonk.captured...)
		*s.tkaAuthority = newAuth
	}

	if newHead != prevHead {
		prevBytes, _ := prevHead.MarshalText()
		log.Info().
			Str(zf.TKAPrevHead, string(prevBytes)).
			Str(zf.TKAHead, headStr).
			Int(zf.TKAMissingCount, len(capChonk.captured)).
			Msg("Tailnet Lock authority head advanced")

		return &tailcfg.TKASyncSendResponse{
			Head: headStr,
		}, change.TKAOnly(), nil
	}

	return &tailcfg.TKASyncSendResponse{
		Head: headStr,
	}, change.Change{}, nil
}

// TKASign verifies a submitted NodeKeySignature against the active authority,
// updates NodeStore and persists under the strict tkaMu -> persistMu -> NodeStore
// lock order, then broadcasts a minimal [change.NodeAdded] update.
func (s *State) TKASign(
	req tailcfg.TKASubmitSignatureRequest,
) (*tailcfg.TKASubmitSignatureResponse, change.Change, error) {
	if !s.cfg.TailnetLock.Enabled {
		return nil, change.Change{}, ErrTKAConfigDisabled
	}

	if len(req.Signature) == 0 {
		return nil, change.Change{}, fmt.Errorf("%w: empty signature", ErrTKAInvalidSignature)
	}

	var sig tka.NodeKeySignature
	if err := sig.Unserialize(req.Signature); err != nil {
		return nil, change.Change{}, fmt.Errorf("%w: %w", ErrTKAInvalidSignature, err)
	}

	signedNodeKey, err := extractSignatureNodeKey(sig)
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("%w: %w", ErrTKAInvalidSignature, err)
	}

	s.tkaMu.RLock()
	if !s.tkaEnabled.Load() || s.tkaAuthority == nil {
		s.tkaMu.RUnlock()
		return nil, change.Change{}, ErrTKANotInitialized
	}

	if err := s.tkaAuthority.NodeKeyAuthorized(signedNodeKey, req.Signature); err != nil {
		s.tkaMu.RUnlock()
		return nil, change.Change{}, fmt.Errorf("%w: %w", ErrTKASignatureUnauthorized, err)
	}

	s.persistMu.Lock()

	target, ok := s.GetNodeByNodeKey(signedNodeKey)
	if !ok {
		s.persistMu.Unlock()
		s.tkaMu.RUnlock()

		return nil, change.Change{}, ErrNodeNotFound
	}

	prevSig := slices.Clone(target.KeySignature().AsSlice())
	sigCopy := slices.Clone(req.Signature)

	var keyMismatch bool

	updated, ok := s.nodeStore.UpdateNode(target.ID(), func(node *types.Node) {
		if node.NodeKey != signedNodeKey {
			keyMismatch = true
			return
		}

		node.KeySignature = sigCopy
	})

	s.tkaMu.RUnlock()

	if !ok || keyMismatch {
		s.persistMu.Unlock()
		return nil, change.Change{}, ErrNodeNotFound
	}

	err = s.db.DB.Select(nodeUpdateColumns).Omit("Expiry").Updates(updated.AsStruct()).Error
	if err != nil {
		s.nodeStore.UpdateNode(target.ID(), func(node *types.Node) {
			if node.NodeKey == signedNodeKey {
				node.KeySignature = prevSig
			}
		})
		s.persistMu.Unlock()

		return nil, change.Change{}, fmt.Errorf("persisting signed node: %w", err)
	}

	s.persistMu.Unlock()

	log.Info().
		Uint64(zf.NodeID, updated.ID().Uint64()).
		Str(zf.NodeKey, signedNodeKey.ShortString()).
		Msg("Node key signed under Tailnet Lock")

	return &tailcfg.TKASubmitSignatureResponse{}, change.NodeAdded(updated.ID()), nil
}

// TKADisable verifies a disablement secret outside tkaMu (serialized via
// tkaDisableMu to bound Argon2 CPU/memory) and then atomically purges TKA AUMs,
// clears all node key signatures, and stores the disablement secret under
// tkaMu -> persistMu -> NodeStore.
func (s *State) TKADisable(
	req tailcfg.TKADisableRequest,
) (*tailcfg.TKADisableResponse, change.Change, error) {
	if !s.cfg.TailnetLock.Enabled {
		return nil, change.Change{}, ErrTKAConfigDisabled
	}

	if req.Head != "" {
		var h tka.AUMHash
		if err := h.UnmarshalText([]byte(req.Head)); err != nil {
			return nil, change.Change{}, fmt.Errorf("%w: %w", ErrTKAInvalidOffer, err)
		}
	}

	if len(req.DisablementSecret) == 0 {
		return nil, change.Change{}, ErrTKAInvalidDisablement
	}

	// Bound concurrent Argon2 KDF evaluations (16 MiB, 4 threads per call) to 1
	// and run verification outside tkaMu so readers never stall.
	s.tkaDisableMu.Lock()
	defer s.tkaDisableMu.Unlock()

	s.tkaMu.RLock()
	if !s.tkaEnabled.Load() || s.tkaAuthority == nil {
		s.tkaMu.RUnlock()
		return nil, change.Change{}, ErrTKANotInitialized
	}

	authClone := s.tkaAuthority.Clone()
	gen := s.tkaGen
	s.tkaMu.RUnlock()

	if !authClone.ValidDisablement(req.DisablementSecret) {
		return nil, change.Change{}, ErrTKAInvalidDisablement
	}

	secret := slices.Clone(req.DisablementSecret)
	now := time.Now()

	s.tkaMu.Lock()
	defer s.tkaMu.Unlock()

	if !s.tkaEnabled.Load() || s.tkaAuthority == nil {
		return nil, change.Change{}, ErrTKANotInitialized
	}

	if s.tkaGen != gen {
		return nil, change.Change{}, ErrTKANotInitialized
	}

	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	err := s.db.Write(func(tx *gorm.DB) error {
		if err := tx.Exec("DELETE FROM tka_aums").Error; err != nil {
			return fmt.Errorf("deleting tka_aums: %w", err)
		}

		if err := tx.Exec("UPDATE nodes SET key_signature = NULL").Error; err != nil {
			return fmt.Errorf("clearing node key signatures: %w", err)
		}

		return upsertTKAStateTx(tx, false, "", secret, now)
	})
	if err != nil {
		return nil, change.Change{}, fmt.Errorf("committing tailnet lock disablement: %w", err)
	}

	s.tkaEnabled.Store(false)
	s.tkaAuthority = nil
	s.tkaStorage = nil
	s.tkaGenesisAUM = nil
	s.tkaDisablementSecret = secret
	s.pendingTKAInit = nil
	s.tkaGen++

	liveNodes := s.ListNodes()
	clearUpdates := make(map[types.NodeID]UpdateNodeFunc, liveNodes.Len())

	for _, n := range liveNodes.All() {
		if n.KeySignature().Len() > 0 {
			clearUpdates[n.ID()] = func(node *types.Node) {
				node.KeySignature = nil
			}
		}
	}

	if len(clearUpdates) > 0 {
		s.nodeStore.UpdateNodes(clearUpdates)
	}

	log.Info().Msg("Tailnet Lock disabled")

	return &tailcfg.TKADisableResponse{}, change.FullUpdate(), nil
}

// TKAAffectedSigs returns all currently valid node-key signatures authorized by
// req.KeyID (including SigDirect, SigRotation, and SigCredential chains) so a
// trusted signing node running `tailscale lock remove` can re-sign affected peers.
func (s *State) TKAAffectedSigs(
	caller types.NodeView,
	req tailcfg.TKASignaturesUsingKeyRequest,
) (*tailcfg.TKASignaturesUsingKeyResponse, error) {
	if !s.cfg.TailnetLock.Enabled {
		return nil, ErrTKAConfigDisabled
	}

	if len(req.KeyID) == 0 {
		return nil, fmt.Errorf("%w: empty key ID", ErrTKAInvalidSignature)
	}

	freshCaller, ok := s.GetNodeByID(caller.ID())
	if !ok ||
		freshCaller.NodeKey() != caller.NodeKey() ||
		freshCaller.MachineKey() != caller.MachineKey() {
		return nil, ErrNodeNotFound
	}

	caller = freshCaller

	nodes := s.ListNodes()

	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	if !s.tkaEnabled.Load() || s.tkaAuthority == nil {
		return nil, ErrTKANotInitialized
	}

	if !callerAuthorizedAsTrustedSigner(s.tkaAuthority, caller) {
		return nil, fmt.Errorf(
			"%w: caller does not hold an authorized signature bound to a trusted tailnet lock signing key",
			ErrTKAForbidden,
		)
	}

	var affected []tkatype.MarshaledSignature

	for _, n := range nodes.All() {
		if n.KeySignature().Len() == 0 {
			continue
		}

		sigBytes := slices.Clone(n.KeySignature().AsSlice())

		var sig tka.NodeKeySignature
		if err := sig.Unserialize(sigBytes); err != nil {
			continue
		}

		sigNodeKey, err := extractSignatureNodeKey(sig)
		if err != nil || sigNodeKey != n.NodeKey() {
			continue
		}

		authKeyID, err := sig.UnverifiedAuthorizingKeyID()
		if err != nil || !bytes.Equal(authKeyID, req.KeyID) {
			continue
		}

		// Tailscale clients abort `tailscale lock remove` if /affected-sigs
		// returns any signature that fails NodeKeyAuthorized under the current
		// authority, so filter out stale/unauthorized signatures.
		if err := s.tkaAuthority.NodeKeyAuthorized(n.NodeKey(), sigBytes); err != nil {
			continue
		}

		affected = append(affected, sigBytes)
	}

	return &tailcfg.TKASignaturesUsingKeyResponse{
		Signatures: affected,
	}, nil
}

// DebugTKAJSON returns structured Tailnet Lock diagnostic data for /debug/tka.
func (s *State) DebugTKAJSON() types.TKADebugInfo {
	nodes := s.ListNodes()

	s.tkaMu.RLock()
	defer s.tkaMu.RUnlock()

	info := types.TKADebugInfo{
		ConfigEnabled:        s.cfg.TailnetLock.Enabled,
		Enabled:              s.tkaEnabled.Load() && s.tkaAuthority != nil,
		HasDisablementSecret: len(s.tkaDisablementSecret) > 0,
		TrustedKeys:          []types.TKATrustedKeyDebug{},
		Nodes:                make([]types.TKANodeDebugInfo, 0, nodes.Len()),
	}

	if s.tkaStorage != nil {
		info.AUMCount = len(s.tkaStorage.aums)
	}

	if s.tkaEnabled.Load() && s.tkaAuthority != nil {
		if headBytes, err := s.tkaAuthority.Head().MarshalText(); err == nil {
			info.Head = string(headBytes)
		}

		if len(s.tkaGenesisAUM) > 0 {
			var genAUM tka.AUM
			if err := genAUM.Unserialize(s.tkaGenesisAUM); err == nil && genAUM.State != nil {
				info.DisablementHashes = len(genAUM.State.DisablementValues)
			}
		}

		keys := s.tkaAuthority.Keys()
		for _, k := range keys {
			var pubStr string
			if k.Kind == tka.Key25519 && len(k.Public) == ed25519.PublicKeySize {
				pubStr = key.NLPublicFromEd25519Unsafe(k.Public).CLIString()
			} else {
				pubStr = hex.EncodeToString(k.Public)
			}

			keyIDStr := hex.EncodeToString(k.Public)
			if id, err := k.ID(); err == nil {
				keyIDStr = hex.EncodeToString(id)
			}

			info.TrustedKeys = append(info.TrustedKeys, types.TKATrustedKeyDebug{
				KeyID:     keyIDStr,
				PublicKey: pubStr,
				Votes:     k.Votes,
				Kind:      k.Kind.String(),
				Metadata:  k.Meta,
			})
		}

		slices.SortFunc(info.TrustedKeys, func(a, b types.TKATrustedKeyDebug) int {
			return strings.Compare(a.KeyID, b.KeyID)
		})
	}

	for _, n := range nodes.All() {
		nd := types.TKANodeDebugInfo{
			ID:        n.ID(),
			Hostname:  n.Hostname(),
			GivenName: n.GivenName(),
			NodeKey:   n.NodeKey().ShortString(),
			Signed:    n.KeySignature().Len() > 0,
		}

		if !n.NLKey().IsZero() {
			nd.NLKey = n.NLKey().CLIString()
		}

		if nd.Signed {
			info.Summary.SignedNodes++

			sigBytes := n.KeySignature().AsSlice()

			var parsed tka.NodeKeySignature
			if err := parsed.Unserialize(sigBytes); err == nil {
				if keyID, err := parsed.UnverifiedAuthorizingKeyID(); err == nil {
					if len(keyID) == ed25519.PublicKeySize {
						nd.SigningKeyID = key.NLPublicFromEd25519Unsafe(ed25519.PublicKey(keyID)).CLIString()
					} else {
						nd.SigningKeyID = hex.EncodeToString(keyID)
					}
				}
			}

			if s.tkaEnabled.Load() && s.tkaAuthority != nil &&
				s.tkaAuthority.NodeKeyAuthorized(n.NodeKey(), sigBytes) == nil {
				nd.Authorized = true
				info.Summary.AuthorizedNodes++
			}
		} else {
			info.Summary.UnsignedNodes++
		}

		info.Summary.TotalNodes++
		info.Nodes = append(info.Nodes, nd)
	}

	slices.SortFunc(info.Nodes, func(a, b types.TKANodeDebugInfo) int {
		return cmp.Compare(a.ID, b.ID)
	})

	return info
}

// DebugTKA returns a human-readable summary of Tailnet Lock state for /debug/tka.
func (s *State) DebugTKA() string {
	info := s.DebugTKAJSON()

	var sb strings.Builder
	sb.WriteString("=== Tailnet Lock (TKA) ===\n\n")
	fmt.Fprintf(&sb, "Config enabled:         %v\n", info.ConfigEnabled)
	fmt.Fprintf(&sb, "Authority active:       %v\n", info.Enabled)
	if info.Head != "" {
		fmt.Fprintf(&sb, "Head AUM:               %s\n", info.Head)
	}
	fmt.Fprintf(&sb, "Stored AUMs:            %d\n", info.AUMCount)
	fmt.Fprintf(&sb, "Disablement hashes:     %d\n", info.DisablementHashes)
	fmt.Fprintf(&sb, "Has disablement secret: %v\n", info.HasDisablementSecret)
	fmt.Fprintf(
		&sb,
		"Nodes:                  %d total, %d signed, %d authorized, %d unsigned\n",
		info.Summary.TotalNodes,
		info.Summary.SignedNodes,
		info.Summary.AuthorizedNodes,
		info.Summary.UnsignedNodes,
	)

	if len(info.TrustedKeys) > 0 {
		sb.WriteString("\nTrusted Keys:\n")
		for _, k := range info.TrustedKeys {
			fmt.Fprintf(&sb, "  - %s (votes=%d, kind=%s)\n", k.PublicKey, k.Votes, k.Kind)
		}
	}

	if len(info.Nodes) > 0 {
		sb.WriteString("\nNodes:\n")
		for _, n := range info.Nodes {
			fmt.Fprintf(
				&sb,
				"  Node %d (%s): signed=%v authorized=%v key=%s nl=%s\n",
				n.ID,
				n.GivenName,
				n.Signed,
				n.Authorized,
				n.NodeKey,
				n.NLKey,
			)
		}
	}

	return sb.String()
}
