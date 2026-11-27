package types

import (
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveVersionInfo(t *testing.T) {
	t.Parallel()

	bi := &debug.BuildInfo{
		Main: debug.Module{
			Version: "(devel)",
		},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abcdef123456"},
			{Key: "vcs.time", Value: "2026-11-27T00:00:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}

	t.Run("defaults without buildinfo or ldflags", func(t *testing.T) {
		t.Parallel()

		got := resolveVersionInfo(nil, false, "", "", "", "")
		require.NotNil(t, got)
		assert.Equal(t, "dev", got.Version)
		assert.Equal(t, "unknown", got.Commit)
		assert.Equal(t, "unknown", got.BuildTime)
		assert.False(t, got.Dirty)
	})

	t.Run("vcs settings used when ldflags unset", func(t *testing.T) {
		t.Parallel()

		got := resolveVersionInfo(bi, true, "", "", "", "")
		assert.Equal(t, "dev", got.Version)
		assert.Equal(t, "abcdef123456", got.Commit)
		assert.Equal(t, "2026-11-27T00:00:00Z", got.BuildTime)
		assert.True(t, got.Dirty)
		assert.Contains(t, got.String(), "headscale version dev-dirty")
	})

	t.Run("ldflags override buildinfo and Commit takes precedence over GitCommitHash", func(t *testing.T) {
		t.Parallel()

		got := resolveVersionInfo(bi, true, "v0.29.8-fork", "deadbeef", "ignored", "2026-11-27T12:00:00Z")
		assert.Equal(t, "v0.29.8-fork", got.Version)
		assert.Equal(t, "deadbeef", got.Commit)
		assert.Equal(t, "2026-11-27T12:00:00Z", got.BuildTime)
	})

	t.Run("GitCommitHash fallback when Commit is empty", func(t *testing.T) {
		t.Parallel()

		got := resolveVersionInfo(nil, false, "v0.29.8", "", "cafebabe", "2026-11-27T12:00:00Z")
		assert.Equal(t, "v0.29.8", got.Version)
		assert.Equal(t, "cafebabe", got.Commit)
		assert.Equal(t, "2026-11-27T12:00:00Z", got.BuildTime)
	})
}
