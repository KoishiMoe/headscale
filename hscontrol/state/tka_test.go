package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

func tkaTestConfig(dbPath string, enabled bool) *types.Config {
	cfg := persistTestConfig(dbPath)
	cfg.TailnetLock = types.TailnetLockConfig{Enabled: enabled}

	return cfg
}

func tkaTestSetup(t *testing.T) (string, *State, types.NodeView, key.NLPrivate, []byte) {
	t.Helper()

	dbPath := t.TempDir() + "/tka.db"
	cfg := tkaTestConfig(dbPath, true)

	database, err := db.NewHeadscaleDatabase(cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("tka-user")
	n1 := database.CreateRegisteredNodeForTest(user, "signer-node")
	require.NoError(t, database.Close())

	s, err := NewState(cfg)
	require.NoError(t, err)

	nlPriv := key.NewNLPrivate()
	updated, ok := s.nodeStore.UpdateNode(n1.ID, func(n *types.Node) {
		n.NLKey = nlPriv.Public()
	})
	require.True(t, ok)
	_, err = s.persistNode(updated)
	require.NoError(t, err)

	disableSecret := make([]byte, 32)
	_, err = rand.Read(disableSecret)
	require.NoError(t, err)

	return dbPath, s, updated, nlPriv, disableSecret
}

func createGenesisAUMForTest(t *testing.T, signers []key.NLPrivate, disableSecret []byte) (*tka.Authority, *tka.Mem, tka.AUM) {
	t.Helper()

	keys := make([]tka.Key, len(signers))
	for i, priv := range signers {
		keys[i] = tka.Key{
			Kind:   tka.Key25519,
			Public: priv.Public().Verifier(),
			Votes:  1,
		}
	}

	mem := tka.ChonkMem()
	auth, genesis, err := tka.Create(mem, tka.State{
		Keys:              keys,
		DisablementValues: [][]byte{tka.DisablementKDF(disableSecret)},
	}, signers[0])
	require.NoError(t, err)

	return auth, mem, genesis
}

func signNodeKeyDirectForTest(
	t *testing.T,
	signer key.NLPrivate,
	nodeKey key.NodePublic,
	wrapNL key.NLPublic,
) tkatype.MarshaledSignature {
	t.Helper()

	nkBytes, err := nodeKey.MarshalBinary()
	require.NoError(t, err)

	nks := tka.NodeKeySignature{
		SigKind: tka.SigDirect,
		KeyID:   signer.KeyID(),
		Pubkey:  nkBytes,
	}
	if !wrapNL.IsZero() {
		nks.WrappingPubkey = wrapNL.Verifier()
	}

	nks.Signature, err = signer.SignNKS(nks.SigHash())
	require.NoError(t, err)

	return nks.Serialize()
}

func TestTKAFullLifecycleAndRestartPersistence(t *testing.T) {
	dbPath, s, signerNode, nlPriv, disableSecret := tkaTestSetup(t)

	user, err := s.GetUserByName("tka-user")
	require.NoError(t, err)

	peerDB := s.CreateRegisteredNodeForTest(user, "peer-node")
	peerNL := key.NewNLPrivate()
	peerDB.NLKey = peerNL.Public()
	peerView := s.PutNodeInStoreForTest(*peerDB)
	_, err = s.persistNode(peerView)
	require.NoError(t, err)

	assert.False(t, s.TKAEnabled())
	assert.Nil(t, s.TKAInfo())

	_, _, genesis := createGenesisAUMForTest(t, []key.NLPrivate{nlPriv}, disableSecret)

	beginResp, err := s.TKAInitBegin(signerNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		GenesisAUM: genesis.Serialize(),
	})
	require.NoError(t, err)
	require.Len(t, beginResp.NeedSignatures, 2)

	sigs := make(map[tailcfg.NodeID]tkatype.MarshaledSignature, len(beginResp.NeedSignatures))
	for _, info := range beginResp.NeedSignatures {
		var wrapNL key.NLPublic
		if len(info.RotationPubkey) == ed25519.PublicKeySize {
			wrapNL = key.NLPublicFromEd25519Unsafe(info.RotationPubkey)
		}

		sigs[info.NodeID] = signNodeKeyDirectForTest(t, nlPriv, info.NodePublic, wrapNL)
	}

	_, finishChange, err := s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		Signatures: sigs,
	})
	require.NoError(t, err)
	assert.True(t, finishChange.IsFull())
	assert.True(t, s.TKAEnabled())

	genesisHashText, err := genesis.Hash().MarshalText()
	require.NoError(t, err)
	require.Equal(t, &tailcfg.TKAInfo{Head: string(genesisHashText)}, s.TKAInfo())

	// Verify /debug/tka reflects active authority and 2 authorized nodes.
	dbg := s.DebugTKAJSON()
	assert.True(t, dbg.ConfigEnabled)
	assert.True(t, dbg.Enabled)
	assert.Equal(t, string(genesisHashText), dbg.Head)
	assert.Equal(t, 1, dbg.AUMCount)
	assert.Equal(t, 2, dbg.Summary.AuthorizedNodes)
	assert.Contains(t, s.DebugTKA(), "Authority active:       true")

	// Restart server with tailnet_lock.enabled = true: authority and node signatures survive.
	require.NoError(t, s.Close())

	reopened, err := NewState(tkaTestConfig(dbPath, true))
	require.NoError(t, err)
	assert.True(t, reopened.TKAEnabled())
	assert.Equal(t, &tailcfg.TKAInfo{Head: string(genesisHashText)}, reopened.TKAInfo())

	reloadedPeer, ok := reopened.GetNodeByID(peerView.ID())
	require.True(t, ok)
	assert.Equal(t, sigs[peerView.ID().NodeID()], tkatype.MarshaledSignature(reloadedPeer.KeySignature().AsSlice()))
	assert.Equal(t, peerNL.Public(), reloadedPeer.NLKey())

	bootResp, err := reopened.TKABootstrap(tailcfg.TKABootstrapRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: reloadedPeer.NodeKey(),
	})
	require.NoError(t, err)
	assert.Equal(t, genesis.Serialize(), bootResp.GenesisAUM)
	assert.Empty(t, bootResp.DisablementSecret)

	// Refuses to boot if tailnet_lock.enabled is set to false while TKA is active in DB.
	require.NoError(t, reopened.Close())

	_, err = NewState(tkaTestConfig(dbPath, false))
	require.ErrorContains(t, err, "tailnet lock is active in the database")

	// Reopen with tailnet_lock.enabled = true and disable lock cleanly.
	s2, err := NewState(tkaTestConfig(dbPath, true))
	require.NoError(t, err)

	// Wrong secret is rejected.
	_, _, err = s2.TKADisable(tailcfg.TKADisableRequest{
		Version:           tailcfg.CurrentCapabilityVersion,
		NodeKey:           signerNode.NodeKey(),
		DisablementSecret: make([]byte, 32),
	})
	require.ErrorIs(t, err, ErrTKAInvalidDisablement)
	assert.True(t, s2.TKAEnabled())

	// Correct secret disables lock and clears signatures.
	_, disableChange, err := s2.TKADisable(tailcfg.TKADisableRequest{
		Version:           tailcfg.CurrentCapabilityVersion,
		NodeKey:           signerNode.NodeKey(),
		Head:              string(genesisHashText),
		DisablementSecret: disableSecret,
	})
	require.NoError(t, err)
	assert.True(t, disableChange.IsFull())
	assert.False(t, s2.TKAEnabled())
	assert.True(t, s2.TKADisabledWithSecret())
	assert.Equal(t, &tailcfg.TKAInfo{Disabled: true}, s2.TKAInfo())

	unlockedPeer, ok := s2.GetNodeByID(peerView.ID())
	require.True(t, ok)
	assert.Zero(t, unlockedPeer.KeySignature().Len())
	require.NoError(t, s2.Close())

	// Straggler offline node unlock: even if operator now sets tailnet_lock.enabled = false
	// in config.yaml, TKAInfo still reports Disabled: true and TKABootstrap still serves
	// DisablementSecret so previously-locked offline nodes can unlock on reconnect.
	sDisabledCfg, err := NewState(tkaTestConfig(dbPath, false))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sDisabledCfg.Close() })

	assert.True(t, sDisabledCfg.TKADisabledWithSecret())
	assert.Equal(t, &tailcfg.TKAInfo{Disabled: true}, sDisabledCfg.TKAInfo())

	stragglerBoot, err := sDisabledCfg.TKABootstrap(tailcfg.TKABootstrapRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: reloadedPeer.NodeKey(),
	})
	require.NoError(t, err)
	assert.Equal(t, disableSecret, stragglerBoot.DisablementSecret)
}

func TestTKAInitValidationAndConcurrentChurn(t *testing.T) {
	_, s, signerNode, nlPriv, disableSecret := tkaTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	user, err := s.GetUserByName("tka-user")
	require.NoError(t, err)

	deletedDB := s.CreateRegisteredNodeForTest(user, "deleted-mid-init")
	deletedView := s.PutNodeInStoreForTest(*deletedDB)

	rotatedDB := s.CreateRegisteredNodeForTest(user, "rotated-mid-init")
	rotatedView := s.PutNodeInStoreForTest(*rotatedDB)

	otherNL := key.NewNLPrivate()
	otherCallerDB := s.CreateRegisteredNodeForTest(user, "other-caller")
	otherCallerDB.NLKey = otherNL.Public()
	otherCallerView := s.PutNodeInStoreForTest(*otherCallerDB)

	_, _, genesis := createGenesisAUMForTest(t, []key.NLPrivate{nlPriv}, disableSecret)
	_, _, otherGenesis := createGenesisAUMForTest(t, []key.NLPrivate{otherNL}, disableSecret)

	beginResp, err := s.TKAInitBegin(signerNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		GenesisAUM: genesis.Serialize(),
	})
	require.NoError(t, err)

	// Another authorized node cannot clobber the active pending init reservation.
	_, err = s.TKAInitBegin(otherCallerView, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    otherCallerView.NodeKey(),
		GenesisAUM: otherGenesis.Serialize(),
	})
	require.ErrorIs(t, err, ErrTKAPendingInitConflict)

	// SupportDisablement is explicitly rejected without consuming pending init.
	_, _, err = s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version:            tailcfg.CurrentCapabilityVersion,
		NodeKey:            signerNode.NodeKey(),
		SupportDisablement: []byte{1, 2, 3, 4},
	})
	require.ErrorIs(t, err, ErrTKASupportDisablementRejected)

	// Signature signed by an untrusted key is rejected without enabling TKA.
	rogueNL := key.NewNLPrivate()
	badSigs := map[tailcfg.NodeID]tkatype.MarshaledSignature{
		signerNode.ID().NodeID(): signNodeKeyDirectForTest(t, rogueNL, signerNode.NodeKey(), signerNode.NLKey()),
	}
	_, _, err = s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		Signatures: badSigs,
	})
	require.ErrorIs(t, err, ErrTKASignatureUnauthorized)
	assert.False(t, s.TKAEnabled())

	// Build valid signatures for all nodes returned by Begin, then simulate
	// concurrent node deletion and node-key rotation before Finish arrives.
	validSigs := make(map[tailcfg.NodeID]tkatype.MarshaledSignature, len(beginResp.NeedSignatures))
	for _, info := range beginResp.NeedSignatures {
		validSigs[info.NodeID] = signNodeKeyDirectForTest(t, nlPriv, info.NodePublic, key.NLPublic{})
	}

	_, err = s.DeleteNode(deletedView)
	require.NoError(t, err)

	newRotatedKey := key.NewNode().Public()
	_, ok := s.nodeStore.UpdateNode(rotatedView.ID(), func(n *types.Node) {
		n.NodeKey = newRotatedKey
	})
	require.True(t, ok)

	_, c, err := s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		Signatures: validSigs,
	})
	require.NoError(t, err)
	assert.True(t, c.IsFull())
	assert.True(t, s.TKAEnabled())

	// Signer got its signature; rotated node did NOT get a mismatched signature;
	// deleted node stayed deleted.
	gotSigner, ok := s.GetNodeByID(signerNode.ID())
	require.True(t, ok)
	assert.NotZero(t, gotSigner.KeySignature().Len())

	gotRotated, ok := s.GetNodeByID(rotatedView.ID())
	require.True(t, ok)
	assert.Zero(t, gotRotated.KeySignature().Len(), "node that rotated mid-init must not receive stale signature")

	_, ok = s.GetNodeByID(deletedView.ID())
	assert.False(t, ok)
}

func TestTKASyncStormSuppressionRevocationAndAffectedSigs(t *testing.T) {
	_, s, signerNode, nlPriv1, disableSecret := tkaTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	nlPriv2 := key.NewNLPrivate()
	nlPriv3 := key.NewNLPrivate()
	clientAuth, clientMem, genesis := createGenesisAUMForTest(t, []key.NLPrivate{nlPriv1, nlPriv2, nlPriv3}, disableSecret)

	_, err := s.TKAInitBegin(signerNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		GenesisAUM: genesis.Serialize(),
	})
	require.NoError(t, err)

	_, _, err = s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: signerNode.NodeKey(),
		Signatures: map[tailcfg.NodeID]tkatype.MarshaledSignature{
			signerNode.ID().NodeID(): signNodeKeyDirectForTest(t, nlPriv1, signerNode.NodeKey(), signerNode.NLKey()),
		},
	})
	require.NoError(t, err)

	user, err := s.GetUserByName("tka-user")
	require.NoError(t, err)

	// Create 3 peer nodes signed via SigDirect, SigRotation, and SigCredential (wrapped authkey)
	// all authorized by nlPriv2, plus 1 unsigned node.
	directDB := s.CreateRegisteredNodeForTest(user, "direct-node")
	directView := s.PutNodeInStoreForTest(*directDB)
	directSig := signNodeKeyDirectForTest(t, nlPriv2, directView.NodeKey(), key.NLPublic{})
	_, signChange, err := s.TKASign(tailcfg.TKASubmitSignatureRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   signerNode.NodeKey(),
		Signature: directSig,
	})
	require.NoError(t, err)
	assert.Equal(t, change.NodeAdded(directView.ID()), signChange)

	rotNL := key.NewNLPrivate()
	oldNK := key.NewNode().Public()
	baseRotSig := signNodeKeyDirectForTest(t, nlPriv2, oldNK, rotNL.Public())
	rotDB := s.CreateRegisteredNodeForTest(user, "rotated-node")
	rotView := s.PutNodeInStoreForTest(*rotDB)
	rotSig, err := tka.ResignNKS(rotNL, rotView.NodeKey(), baseRotSig)
	require.NoError(t, err)
	_, _, err = s.TKASign(tailcfg.TKASubmitSignatureRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   signerNode.NodeKey(),
		Signature: rotSig,
	})
	require.NoError(t, err)

	credPub, credPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	credNKS := tka.NodeKeySignature{
		SigKind:        tka.SigCredential,
		KeyID:          nlPriv2.KeyID(),
		WrappingPubkey: credPub,
	}
	credNKS.Signature, err = nlPriv2.SignNKS(credNKS.SigHash())
	require.NoError(t, err)

	credDB := s.CreateRegisteredNodeForTest(user, "credential-node")
	credView := s.PutNodeInStoreForTest(*credDB)
	credWrappedSig, err := tka.SignByCredential(credPriv, &credNKS, credView.NodeKey())
	require.NoError(t, err)
	_, _, err = s.TKASign(tailcfg.TKASubmitSignatureRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   signerNode.NodeKey(),
		Signature: credWrappedSig,
	})
	require.NoError(t, err)

	// TKAAffectedSigs for nlPriv2 must return all 3 signatures (Direct, Rotation, Credential)
	// and NOT signerNode's signature (which was signed by nlPriv1).
	affResp, err := s.TKAAffectedSigs(signerNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: signerNode.NodeKey(),
		KeyID:   nlPriv2.KeyID(),
	})
	require.NoError(t, err)
	require.Len(t, affResp.Signatures, 3)

	// Trailing sync ack with empty MissingAUMs or already-known genesis AUM must NOT emit TKAOnly.
	genesisHead, err := genesis.Hash().MarshalText()
	require.NoError(t, err)

	sendAckResp, ackChange, err := s.TKASyncSend(tailcfg.TKASyncSendRequest{
		Version:     tailcfg.CurrentCapabilityVersion,
		NodeKey:     signerNode.NodeKey(),
		Head:        string(genesisHead),
		MissingAUMs: nil,
	})
	require.NoError(t, err)
	assert.Equal(t, string(genesisHead), sendAckResp.Head)
	assert.True(t, ackChange.IsEmpty(), "trailing empty TKASyncSend must not trigger broadcast storm")

	_, dupChange, err := s.TKASyncSend(tailcfg.TKASyncSendRequest{
		Version:     tailcfg.CurrentCapabilityVersion,
		NodeKey:     signerNode.NodeKey(),
		Head:        string(genesisHead),
		MissingAUMs: []tkatype.MarshaledAUM{genesis.Serialize()},
	})
	require.NoError(t, err)
	assert.True(t, dupChange.IsEmpty(), "duplicate AUM must not trigger broadcast storm")

	// Add a 4th key via Updater and send over TKASyncSend -> advances Head and emits TKAOnly.
	nlPriv4 := key.NewNLPrivate()
	updater := clientAuth.NewUpdater(nlPriv1)
	require.NoError(t, updater.AddKey(tka.Key{
		Kind:   tka.Key25519,
		Public: nlPriv4.Public().Verifier(),
		Votes:  1,
	}))
	addAUMs, err := updater.Finalize(clientMem)
	require.NoError(t, err)
	require.NoError(t, clientAuth.Inform(clientMem, addAUMs))

	marshaledAdd := make([]tkatype.MarshaledAUM, len(addAUMs))
	for i := range addAUMs {
		marshaledAdd[i] = addAUMs[i].Serialize()
	}

	addHeadText, err := clientAuth.Head().MarshalText()
	require.NoError(t, err)

	sendResp, addChange, err := s.TKASyncSend(tailcfg.TKASyncSendRequest{
		Version:     tailcfg.CurrentCapabilityVersion,
		NodeKey:     signerNode.NodeKey(),
		Head:        string(addHeadText),
		MissingAUMs: marshaledAdd,
	})
	require.NoError(t, err)
	assert.Equal(t, string(addHeadText), sendResp.Head)
	assert.Equal(t, change.TKAOnly(), addChange)

	// TKASyncOffer to a client still at genesis returns the missing addAUM.
	offerResp, err := s.TKASyncOffer(tailcfg.TKASyncOfferRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   signerNode.NodeKey(),
		Head:      string(genesisHead),
		Ancestors: []string{string(genesisHead)},
	})
	require.NoError(t, err)
	assert.Equal(t, string(addHeadText), offerResp.Head)
	require.Len(t, offerResp.MissingAUMs, 1)

	// Retroactive revocation (`tailscale lock revoke-keys`) fork resolution:
	// co-sign a recovery AUM with nlPriv1 + nlPriv3 revoking nlPriv2 from genesis.
	forkAUM, err := clientAuth.MakeRetroactiveRevocation(
		clientMem,
		[]tkatype.KeyID{nlPriv2.KeyID()},
		nlPriv1.KeyID(),
		tka.AUMHash{},
	)
	require.NoError(t, err)

	sig1, err := nlPriv1.SignAUM(forkAUM.SigHash())
	require.NoError(t, err)
	sig3, err := nlPriv3.SignAUM(forkAUM.SigHash())
	require.NoError(t, err)
	forkAUM.Signatures = slices.Concat(sig1, sig3)

	require.NoError(t, clientAuth.Inform(clientMem, []tka.AUM{*forkAUM}))
	forkHeadText, err := clientAuth.Head().MarshalText()
	require.NoError(t, err)

	forkResp, forkChange, err := s.TKASyncSend(tailcfg.TKASyncSendRequest{
		Version:     tailcfg.CurrentCapabilityVersion,
		NodeKey:     signerNode.NodeKey(),
		Head:        string(forkHeadText),
		MissingAUMs: []tkatype.MarshaledAUM{forkAUM.Serialize()},
	})
	require.NoError(t, err)
	assert.Equal(t, string(forkHeadText), forkResp.Head)
	assert.Equal(t, change.TKAOnly(), forkChange)

	// After nlPriv2 is revoked, TKAAffectedSigs for nlPriv2 must filter out all
	// now-unauthorized signatures (returning 0) rather than returning invalid sigs.
	affAfterRevoke, err := s.TKAAffectedSigs(signerNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: signerNode.NodeKey(),
		KeyID:   nlPriv2.KeyID(),
	})
	require.NoError(t, err)
	assert.Empty(t, affAfterRevoke.Signatures)
}

func TestInitTKACorruptedEmptyAUMsFailsClosed(t *testing.T) {
	dbPath := t.TempDir() + "/corrupt-tka.db"
	cfg := tkaTestConfig(dbPath, true)

	database, err := db.NewHeadscaleDatabase(cfg)
	require.NoError(t, err)
	require.NoError(t, database.DB.Create(&types.TKAState{
		Enabled: true,
		Head:    "deadbeef",
	}).Error)
	require.NoError(t, database.Close())

	_, err = NewState(cfg)
	require.ErrorContains(t, err, "tka_aums is empty")
}

func TestInitTKACorruptedHashOrHeadMismatchFailsClosed(t *testing.T) {
	dbPath, s, signerNode, nlPriv, disableSecret := tkaTestSetup(t)

	_, _, genesis := createGenesisAUMForTest(t, []key.NLPrivate{nlPriv}, disableSecret)

	_, err := s.TKAInitBegin(signerNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		GenesisAUM: genesis.Serialize(),
	})
	require.NoError(t, err)

	_, _, err = s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: signerNode.NodeKey(),
		Signatures: map[tailcfg.NodeID]tkatype.MarshaledSignature{
			signerNode.ID().NodeID(): signNodeKeyDirectForTest(t, nlPriv, signerNode.NodeKey(), signerNode.NLKey()),
		},
	})
	require.NoError(t, err)
	require.NoError(t, s.Close())

	// 1. Tamper with tka_states.head -> startup must fail closed.
	database, err := db.NewHeadscaleDatabase(tkaTestConfig(dbPath, true))
	require.NoError(t, err)

	var origState types.TKAState
	require.NoError(t, database.DB.First(&origState).Error)
	require.NoError(t, database.DB.Model(&types.TKAState{}).
		Where("id = ?", origState.ID).
		Update("head", "not-the-real-head").Error)
	require.NoError(t, database.Close())

	_, err = NewState(tkaTestConfig(dbPath, true))
	require.ErrorContains(t, err, "does not match tka_states.head")

	// 2. Restore head, tamper with tka_aums.hash -> startup must fail closed.
	database, err = db.NewHeadscaleDatabase(tkaTestConfig(dbPath, true))
	require.NoError(t, err)
	require.NoError(t, database.DB.Model(&types.TKAState{}).
		Where("id = ?", origState.ID).
		Update("head", origState.Head).Error)
	require.NoError(t, database.DB.Exec("UPDATE tka_aums SET hash = 'tampered-hash'").Error)
	require.NoError(t, database.Close())

	_, err = NewState(tkaTestConfig(dbPath, true))
	require.ErrorContains(t, err, "stored AUM hash mismatch")
}

func TestTKAInitAndAffectedSigsAuthorization(t *testing.T) {
	_, s, signerNode, nlPriv, disableSecret := tkaTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	user, err := s.GetUserByName("tka-user")
	require.NoError(t, err)

	untrustedNL := key.NewNLPrivate()
	peerDB := s.CreateRegisteredNodeForTest(user, "unprivileged-peer")
	peerDB.NLKey = untrustedNL.Public()
	peerNode := s.PutNodeInStoreForTest(*peerDB)
	_, err = s.persistNode(peerNode)
	require.NoError(t, err)

	noNLDB := s.CreateRegisteredNodeForTest(user, "no-nl-peer")
	noNLNode := s.PutNodeInStoreForTest(*noNLDB)

	// Configure allowed_init_keys to restrict init to signerNode's NLKey.
	s.cfg.TailnetLock.AllowedInitKeys = []string{nlPriv.Public().CLIString()}

	_, _, rogueGenesis := createGenesisAUMForTest(t, []key.NLPrivate{untrustedNL}, disableSecret)

	// 1. Node without NLKey or not in allowed_init_keys is rejected with ErrTKAForbidden
	// before any pendingTKAInit reservation is created.
	_, err = s.TKAInitBegin(noNLNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    noNLNode.NodeKey(),
		GenesisAUM: rogueGenesis.Serialize(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden)

	_, err = s.TKAInitBegin(peerNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    peerNode.NodeKey(),
		GenesisAUM: rogueGenesis.Serialize(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden)

	// 2. Even an allowed caller cannot submit a genesis AUM that omits its own NLKey.
	_, err = s.TKAInitBegin(signerNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		GenesisAUM: rogueGenesis.Serialize(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden)

	// 2b. Spoofed allowed_init_keys bypass attempt: an attacker claims NLKey == nlPriv.Public()
	// (an allowed init key) and crafts a genesis AUM listing [nlPriv, untrustedNL] in State.Keys,
	// signed ONLY by untrustedNL. Must be rejected because genesis is not signed by nlPriv!
	spoofInitDB := s.CreateRegisteredNodeForTest(user, "spoof-init-node")
	spoofInitDB.NLKey = nlPriv.Public()
	spoofInitNode := s.PutNodeInStoreForTest(*spoofInitDB)

	_, _, forgedGenesis, err := func() (*tka.Authority, *tka.Mem, tka.AUM, error) {
		mem := tka.ChonkMem()
		a, g, createErr := tka.Create(mem, tka.State{
			Keys: []tka.Key{
				{Kind: tka.Key25519, Public: nlPriv.Public().Verifier(), Votes: 1},
				{Kind: tka.Key25519, Public: untrustedNL.Public().Verifier(), Votes: 1},
			},
			DisablementValues: [][]byte{tka.DisablementKDF(disableSecret)},
		}, untrustedNL)
		return a, mem, g, createErr
	}()
	require.NoError(t, err)

	_, err = s.TKAInitBegin(spoofInitNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    spoofInitNode.NodeKey(),
		GenesisAUM: forgedGenesis.Serialize(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden, "genesis not signed by caller's allowed NLKey must be rejected")

	// Also register a co-signer node and a rogue node on another machine spoofing
	// the co-signer's NLKey to verify cross-machine duplicate NLKeys have
	// RotationPubkey omitted during TKAInitBegin.
	coSignerNL := key.NewNLPrivate()
	coSignerDB := s.CreateRegisteredNodeForTest(user, "cosigner-node")
	coSignerDB.NLKey = coSignerNL.Public()
	coSignerNode := s.PutNodeInStoreForTest(*coSignerDB)

	coSignerSpoofDB := s.CreateRegisteredNodeForTest(user, "cosigner-spoof-node")
	coSignerSpoofDB.NLKey = coSignerNL.Public()
	coSignerSpoofNode := s.PutNodeInStoreForTest(*coSignerSpoofDB)

	// 3. Valid TKAInitBegin succeeds; verify NeedSignatures includes RotationPubkey
	// for signerNode and unique peerNode, while omitting it for spoofInitNode (caller
	// NLKey collision) and both cross-machine co-signer claimants.
	_, _, validGenesis := createGenesisAUMForTest(t, []key.NLPrivate{nlPriv, coSignerNL}, disableSecret)
	beginResp, err := s.TKAInitBegin(signerNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		GenesisAUM: validGenesis.Serialize(),
	})
	require.NoError(t, err)

	rotPubByNode := make(map[tailcfg.NodeID][]byte, len(beginResp.NeedSignatures))
	for _, info := range beginResp.NeedSignatures {
		rotPubByNode[info.NodeID] = info.RotationPubkey
	}

	assert.Equal(t, []byte(nlPriv.Public().Verifier()), rotPubByNode[signerNode.ID().NodeID()], "initializing caller keeps its RotationPubkey despite spoofInitNode")
	assert.Equal(t, []byte(untrustedNL.Public().Verifier()), rotPubByNode[peerNode.ID().NodeID()], "unique peer keeps its RotationPubkey")
	assert.Empty(t, rotPubByNode[spoofInitNode.ID().NodeID()], "node spoofing caller NLKey must not receive RotationPubkey")
	assert.Empty(t, rotPubByNode[coSignerNode.ID().NodeID()], "cross-machine duplicate NLKey must omit RotationPubkey")
	assert.Empty(t, rotPubByNode[coSignerSpoofNode.ID().NodeID()], "node spoofing co-signer NLKey must not receive RotationPubkey")
	assert.Empty(t, rotPubByNode[noNLNode.ID().NodeID()])

	_, _, err = s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		Signatures: map[tailcfg.NodeID]tkatype.MarshaledSignature{},
	})
	require.ErrorIs(t, err, ErrTKAInvalidSignature)
	assert.False(t, s.TKAEnabled(), "empty finish signatures must not lock out tailnet")

	// 4. Mirror real TailnetLockInit: sign EVERY entry returned in beginResp.NeedSignatures
	// using its returned RotationPubkey, then commit via TKAInitFinish.
	initSigs := make(map[tailcfg.NodeID]tkatype.MarshaledSignature, len(beginResp.NeedSignatures))
	for _, info := range beginResp.NeedSignatures {
		var wrapNL key.NLPublic
		if len(info.RotationPubkey) == ed25519.PublicKeySize {
			wrapNL = key.NLPublicFromEd25519Unsafe(info.RotationPubkey)
		}

		initSigs[info.NodeID] = signNodeKeyDirectForTest(t, nlPriv, info.NodePublic, wrapNL)
	}

	_, _, err = s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		Signatures: initSigs,
	})
	require.NoError(t, err)
	assert.True(t, s.TKAEnabled())

	// 5. TKAAffectedSigs rejects nodes whose NLKey is not a trusted signing key.
	_, err = s.TKAAffectedSigs(peerNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: peerNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden)

	_, err = s.TKAAffectedSigs(noNLNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: noNLNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden)

	affOK, err := s.TKAAffectedSigs(signerNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: signerNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.NoError(t, err)
	assert.Len(t, affOK.Signatures, len(beginResp.NeedSignatures))

	// 6. Spoofed NLKey attempts against TKAAffectedSigs must all fail with ErrTKAForbidden:
	// (a) Pre-init spoof nodes (now holding real SigDirect signatures from TKAInitFinish,
	// but without WrappingPubkey because TKAInitBegin stripped their spoofed RotationPubkey).
	_, err = s.TKAAffectedSigs(spoofInitNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: spoofInitNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden, "pre-init caller-NLKey spoofer signed by init must still be rejected")

	_, err = s.TKAAffectedSigs(coSignerSpoofNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: coSignerSpoofNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden, "pre-init co-signer-NLKey spoofer signed by init must still be rejected")

	// (a2) Post-init newly registered unsigned node claiming NLKey == nlPriv.Public().
	unsignedSpoofDB := s.CreateRegisteredNodeForTest(user, "unsigned-spoof-node")
	unsignedSpoofDB.NLKey = nlPriv.Public()
	unsignedSpoofNode := s.PutNodeInStoreForTest(*unsignedSpoofDB)
	_, err = s.TKAAffectedSigs(unsignedSpoofNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: unsignedSpoofNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden)

	// (b) Node signed via SigDirect WITHOUT WrappingPubkey (or wrong WrappingPubkey) claiming NLKey == nlPriv.Public().
	noWrapSpoofDB := s.CreateRegisteredNodeForTest(user, "nowrap-spoof-node")
	noWrapSpoofDB.NLKey = nlPriv.Public()
	noWrapSpoofNode := s.PutNodeInStoreForTest(*noWrapSpoofDB)
	_, _, err = s.TKASign(tailcfg.TKASubmitSignatureRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   signerNode.NodeKey(),
		Signature: signNodeKeyDirectForTest(t, nlPriv, noWrapSpoofNode.NodeKey(), key.NLPublic{}),
	})
	require.NoError(t, err)

	_, err = s.TKAAffectedSigs(noWrapSpoofNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: noWrapSpoofNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden, "SigDirect without WrappingPubkey binding NLKey must not pass TKAAffectedSigs")

	// (c) Node authorized via reusable SigCredential wrapped pre-auth key spoofing NLKey == nlPriv.Public().
	credPub, credPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	credNKS := tka.NodeKeySignature{
		SigKind:        tka.SigCredential,
		KeyID:          nlPriv.KeyID(),
		WrappingPubkey: credPub,
	}
	credNKS.Signature, err = nlPriv.SignNKS(credNKS.SigHash())
	require.NoError(t, err)

	credSpoofDB := s.CreateRegisteredNodeForTest(user, "cred-spoof-node")
	credSpoofDB.NLKey = nlPriv.Public()
	credSpoofNode := s.PutNodeInStoreForTest(*credSpoofDB)
	credSig, err := tka.SignByCredential(credPriv, &credNKS, credSpoofNode.NodeKey())
	require.NoError(t, err)
	_, _, err = s.TKASign(tailcfg.TKASubmitSignatureRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   signerNode.NodeKey(),
		Signature: credSig,
	})
	require.NoError(t, err)

	_, err = s.TKAAffectedSigs(credSpoofNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: credSpoofNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrTKAForbidden, "SigCredential node spoofing trusted NLKey must not pass TKAAffectedSigs")

	// (d) Legitimate rotated signing node (SigRotation rooted at SigDirect with WrappingPubkey == nlPriv) succeeds.
	rotatedSignerNK := key.NewNode().Public()
	liveSigner, ok := s.GetNodeByID(signerNode.ID())
	require.True(t, ok)
	rotSignerSig, err := tka.ResignNKS(nlPriv, rotatedSignerNK, liveSigner.KeySignature().AsSlice())
	require.NoError(t, err)
	rotatedSignerView, ok := s.nodeStore.UpdateNode(signerNode.ID(), func(n *types.Node) {
		n.NodeKey = rotatedSignerNK
		n.KeySignature = rotSignerSig
	})
	require.True(t, ok)

	affRotatedOK, err := s.TKAAffectedSigs(rotatedSignerView, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: rotatedSignerView.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.NoError(t, err)
	assert.NotEmpty(t, affRotatedOK.Signatures)

	// (e) Stale caller view (pre-rotation NodeKey) and deleted caller both fail closed with ErrNodeNotFound.
	_, err = s.TKAAffectedSigs(signerNode, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: signerNode.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrNodeNotFound, "stale caller NodeKey view must fail closed")

	_, err = s.DeleteNode(rotatedSignerView)
	require.NoError(t, err)
	_, err = s.TKAAffectedSigs(rotatedSignerView, tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: rotatedSignerView.NodeKey(),
		KeyID:   nlPriv.KeyID(),
	})
	require.ErrorIs(t, err, ErrNodeNotFound, "deleted caller must fail closed")

	// 7. Interactive same-key re-auth (applyAuthNodeUpdate with !keyRotated) must not
	// overwrite an already-recorded non-zero NLKey, while rotating NodeKey updates it.
	sameKeyAuthID := types.MustAuthID()
	peerBeforeReauth, ok := s.GetNodeByID(peerNode.ID())
	require.True(t, ok)
	replacementNL := key.NewNLPrivate()
	require.NoError(t, s.SetAuthCacheEntry(sameKeyAuthID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: peerBeforeReauth.MachineKey(),
		NodeKey:    peerBeforeReauth.NodeKey(),
		NLKey:      replacementNL.Public(),
		Hostname:   peerBeforeReauth.Hostname(),
	})))
	peerAfterSameKey, _, err := s.HandleNodeFromAuthPath(sameKeyAuthID, peerBeforeReauth.TypedUserID(), nil, "oidc")
	require.NoError(t, err)
	assert.Equal(t, untrustedNL.Public(), peerAfterSameKey.NLKey(), "same-key interactive re-auth must not overwrite existing NLKey")

	rotateAuthID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(rotateAuthID, types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: peerBeforeReauth.MachineKey(),
		NodeKey:    key.NewNode().Public(),
		NLKey:      replacementNL.Public(),
		Hostname:   peerBeforeReauth.Hostname(),
	})))
	peerAfterRotate, _, err := s.HandleNodeFromAuthPath(rotateAuthID, peerBeforeReauth.TypedUserID(), nil, "oidc")
	require.NoError(t, err)
	assert.Equal(t, replacementNL.Public(), peerAfterRotate.NLKey(), "key-rotating interactive re-auth must update NLKey")
}

func TestTKASyncSendDeduplicatesIdenticalAUMsInSingleBatch(t *testing.T) {
	_, s, signerNode, nlPriv1, disableSecret := tkaTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	clientAuth, clientMem, genesis := createGenesisAUMForTest(t, []key.NLPrivate{nlPriv1}, disableSecret)

	_, err := s.TKAInitBegin(signerNode, tailcfg.TKAInitBeginRequest{
		Version:    tailcfg.CurrentCapabilityVersion,
		NodeKey:    signerNode.NodeKey(),
		GenesisAUM: genesis.Serialize(),
	})
	require.NoError(t, err)

	_, _, err = s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: signerNode.NodeKey(),
		Signatures: map[tailcfg.NodeID]tkatype.MarshaledSignature{
			signerNode.ID().NodeID(): signNodeKeyDirectForTest(t, nlPriv1, signerNode.NodeKey(), signerNode.NLKey()),
		},
	})
	require.NoError(t, err)

	nlPriv2 := key.NewNLPrivate()
	updater := clientAuth.NewUpdater(nlPriv1)
	require.NoError(t, updater.AddKey(tka.Key{
		Kind:   tka.Key25519,
		Public: nlPriv2.Public().Verifier(),
		Votes:  1,
	}))
	addAUMs, err := updater.Finalize(clientMem)
	require.NoError(t, err)
	require.Len(t, addAUMs, 1)

	rawAUM := addAUMs[0].Serialize()
	_, c, err := s.TKASyncSend(tailcfg.TKASyncSendRequest{
		Version:     tailcfg.CurrentCapabilityVersion,
		NodeKey:     signerNode.NodeKey(),
		MissingAUMs: []tkatype.MarshaledAUM{rawAUM, rawAUM, rawAUM},
	})
	require.NoError(t, err)
	assert.Equal(t, change.TKAOnly(), c)
	assert.Equal(t, 2, s.DebugTKAJSON().AUMCount, "duplicate AUMs in one batch must not inflate stored AUM count")
}

func TestTKAConcurrentInitDisableSignAndMapPersistNoDeadlockOrClobber(t *testing.T) {
	dbPath, s, signerNode, nlPriv, disableSecret := tkaTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	user, err := s.GetUserByName("tka-user")
	require.NoError(t, err)

	peerDB := s.CreateRegisteredNodeForTest(user, "concurrent-peer")
	peerNL := key.NewNLPrivate()
	peerDB.NLKey = peerNL.Public()
	peerNode := s.PutNodeInStoreForTest(*peerDB)
	_, err = s.persistNode(peerNode)
	require.NoError(t, err)

	// Run multiple rounds of concurrent TKAInitFinish, TKASign, MapRequest persistence,
	// TKAInfo reads, invalid Argon2 disablement attempts, and TKADisable under -race.
	for round := range 4 {
		_, _, genesis := createGenesisAUMForTest(t, []key.NLPrivate{nlPriv}, disableSecret)

		beginResp, err := s.TKAInitBegin(signerNode, tailcfg.TKAInitBeginRequest{
			Version:    tailcfg.CurrentCapabilityVersion,
			NodeKey:    signerNode.NodeKey(),
			GenesisAUM: genesis.Serialize(),
		})
		require.NoError(t, err)

		sigs := make(map[tailcfg.NodeID]tkatype.MarshaledSignature, len(beginResp.NeedSignatures))
		for _, info := range beginResp.NeedSignatures {
			sigs[info.NodeID] = signNodeKeyDirectForTest(t, nlPriv, info.NodePublic, key.NLPublic{})
		}

		peerSig := signNodeKeyDirectForTest(t, nlPriv, peerNode.NodeKey(), peerNode.NLKey())

		var wg sync.WaitGroup

		// Background MapRequest persistence + TKAInfo reader churn racing TKAInitFinish.
		wg.Go(func() {
			for i := range 10 {
				_, _ = s.UpdateNodeFromMapRequest(peerNode.ID(), tailcfg.MapRequest{
					NodeKey:  peerNode.NodeKey(),
					DiscoKey: peerNode.DiscoKey(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "concurrent-peer",
						NetInfo:  &tailcfg.NetInfo{PreferredDERP: tailcfg.DERPRegionID((round*10+i)%5 + 1)},
					},
				})
				_ = s.TKAInfo()
				_ = s.TKAEnabled()
			}
		})

		wg.Go(func() {
			for range 10 {
				_, _, _ = s.TKASign(tailcfg.TKASubmitSignatureRequest{
					Version:   tailcfg.CurrentCapabilityVersion,
					NodeKey:   signerNode.NodeKey(),
					Signature: peerSig,
				})
			}
		})

		_, _, err = s.TKAInitFinish(signerNode, tailcfg.TKAInitFinishRequest{
			Version:    tailcfg.CurrentCapabilityVersion,
			NodeKey:    signerNode.NodeKey(),
			Signatures: sigs,
		})
		require.NoError(t, err)

		wg.Wait()

		// DB row must hold a non-empty signature (never clobbered back to NULL by persistNode).
		dbPeerAfterInit, err := s.DB().GetNodeByID(peerNode.ID())
		require.NoError(t, err)
		assert.NotEmpty(t, dbPeerAfterInit.KeySignature, "round %d: persistNode must not clobber initialized KeySignature", round)

		// Now race concurrent TKASign + MapRequest + wrong-secret Argon2 TKADisable + valid TKADisable.
		var disableWG sync.WaitGroup
		disableWG.Go(func() {
			_, _, _ = s.TKADisable(tailcfg.TKADisableRequest{
				Version:           tailcfg.CurrentCapabilityVersion,
				NodeKey:           signerNode.NodeKey(),
				DisablementSecret: []byte("wrong-secret-argon2-check"),
			})
		})
		disableWG.Go(func() {
			for i := range 10 {
				_, _ = s.UpdateNodeFromMapRequest(peerNode.ID(), tailcfg.MapRequest{
					NodeKey:  peerNode.NodeKey(),
					DiscoKey: peerNode.DiscoKey(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "concurrent-peer",
						NetInfo:  &tailcfg.NetInfo{PreferredDERP: tailcfg.DERPRegionID(i + 10)},
					},
				})
				_, _, _ = s.TKASign(tailcfg.TKASubmitSignatureRequest{
					Version:   tailcfg.CurrentCapabilityVersion,
					NodeKey:   signerNode.NodeKey(),
					Signature: peerSig,
				})
			}
		})

		_, _, err = s.TKADisable(tailcfg.TKADisableRequest{
			Version:           tailcfg.CurrentCapabilityVersion,
			NodeKey:           signerNode.NodeKey(),
			DisablementSecret: disableSecret,
		})
		require.NoError(t, err)

		disableWG.Wait()

		dbPeerAfterDisable, err := s.DB().GetNodeByID(peerNode.ID())
		require.NoError(t, err)
		assert.Empty(t, dbPeerAfterDisable.KeySignature, "round %d: persistNode/TKASign must not resurrect cleared KeySignature", round)
	}

	_ = dbPath
}
