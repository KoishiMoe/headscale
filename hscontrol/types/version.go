package types

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
)

type GoInfo struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

type VersionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"buildTime"`
	Go        GoInfo `json:"go"`
	Dirty     bool   `json:"dirty"`
}

func (v *VersionInfo) String() string {
	var sb strings.Builder

	version := v.Version
	if v.Dirty && !strings.Contains(version, "dirty") {
		version += "-dirty"
	}

	fmt.Fprintf(&sb, "headscale version %s\n", version)
	fmt.Fprintf(&sb, "commit: %s\n", v.Commit)
	fmt.Fprintf(&sb, "build time: %s\n", v.BuildTime)
	fmt.Fprintf(&sb, "built with: %s %s/%s\n", v.Go.Version, v.Go.OS, v.Go.Arch)

	return sb.String()
}

// Variables that can be overwritten at build time via -ldflags:
//
//	-X github.com/juanfont/headscale/hscontrol/types.Version=...
//	-X github.com/juanfont/headscale/hscontrol/types.Commit=...
//	-X github.com/juanfont/headscale/hscontrol/types.GitCommitHash=...
//	-X github.com/juanfont/headscale/hscontrol/types.BuildTime=...
var (
	Version       = ""
	Commit        = ""
	GitCommitHash = ""
	BuildTime     = ""
)

var buildInfo = sync.OnceValues(debug.ReadBuildInfo)

func resolveVersionInfo(bi *debug.BuildInfo, ok bool, ldVersion, ldCommit, ldGitCommitHash, ldBuildTime string) *VersionInfo {
	info := &VersionInfo{
		Version:   "dev",
		Commit:    "unknown",
		BuildTime: "unknown",
		Go: GoInfo{
			Version: runtime.Version(),
			OS:      runtime.GOOS,
			Arch:    runtime.GOARCH,
		},
		Dirty: false,
	}

	if ok && bi != nil {
		// Extract version from module path or main version
		if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			info.Version = bi.Main.Version
		}

		// Extract build settings
		for _, setting := range bi.Settings {
			switch setting.Key {
			case "vcs.revision":
				info.Commit = setting.Value
			case "vcs.modified":
				info.Dirty = setting.Value == "true"
			case "vcs.time":
				info.BuildTime = setting.Value
			}
		}
	}

	if ldVersion != "" {
		info.Version = ldVersion
	}

	if ldCommit != "" {
		info.Commit = ldCommit
	} else if ldGitCommitHash != "" {
		info.Commit = ldGitCommitHash
	}

	if ldBuildTime != "" {
		info.BuildTime = ldBuildTime
	}

	return info
}

var GetVersionInfo = sync.OnceValue(func() *VersionInfo {
	bi, ok := buildInfo()
	return resolveVersionInfo(bi, ok, Version, Commit, GitCommitHash, BuildTime)
})
