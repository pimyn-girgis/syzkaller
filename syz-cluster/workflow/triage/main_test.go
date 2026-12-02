// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"testing"

	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/triage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildFuzzConfigs(t *testing.T) {
	result := &SelectResult{
		Tree:   &api.Tree{Name: "linux-6.12.y"},
		Commit: "deadbeef",
	}
	focusSymbols := []string{"tcp_v4_rcv", "sk_filter"}

	stableRCSeries := &api.Series{
		XStable:           "review",
		XKernelTestBranch: "linux-6.12.y",
	}
	nonRCSeries := &api.Series{
		Title: "net: fix crash",
	}

	t.Run("stable-rc-sets-duration-and-skips-ai-symbols-for-focus-paths", func(t *testing.T) {
		target := &triage.MergedFuzzConfig{
			KernelConfig: "upstream-apparmor-kasan.config",
			Track:        string(api.TrackKASAN),
			FuzzConfigs: []*api.FuzzConfig{
				nil,
				{
					Label: "Fuzz (net)",
					Focus: []string{api.FocusNet},
					FocusPaths: []api.PathRule{
						{
							Include: []string{"^net/"},
							Exclude: []string{"^net/bluetooth/"},
						},
					},
					CorpusURLs: []string{"net.db"},
				},
				{
					Label:      "Fuzz (custom)",
					Focus:      []string{api.FocusFS},
					FuzzTime:   "6h",
					CorpusURLs: []string{"fs.db"},
				},
				{
					CorpusURLs: []string{"net.db", "root.db"},
				},
			},
		}

		got := buildFuzzConfigs(stableRCSeries, result, target, focusSymbols)
		require.Len(t, got, 3)

		assert.Equal(t, &api.FuzzConfig{
			Label: "Fuzz (net)",
			Focus: []string{api.FocusNet},
			FocusPaths: []api.PathRule{
				{
					Include: []string{"^net/"},
					Exclude: []string{"^net/bluetooth/"},
				},
			},
			FocusSymbols: nil,
			CorpusURLs:   []string{"net.db"},
			FuzzTime:     api.StableRCFuzzDuration,
			BaseCommit:   "deadbeef",
			BaseTree:     "linux-6.12.y",
		}, got[0])

		assert.Equal(t, &api.FuzzConfig{
			Label:        "Fuzz (custom)",
			Focus:        []string{api.FocusFS},
			FocusSymbols: focusSymbols,
			CorpusURLs:   []string{"fs.db"},
			FuzzTime:     "6h",
			BaseCommit:   "deadbeef",
			BaseTree:     "linux-6.12.y",
		}, got[1])

		assert.Equal(t, &api.FuzzConfig{
			FocusSymbols: focusSymbols,
			CorpusURLs:   []string{"net.db", "root.db"},
			FuzzTime:     api.StableRCFuzzDuration,
			BaseCommit:   "deadbeef",
			BaseTree:     "linux-6.12.y",
		}, got[2])

		// Original configs must remain unmodified.
		assert.Empty(t, target.FuzzConfigs[1].FuzzTime)
		assert.Empty(t, target.FuzzConfigs[3].FocusSymbols)
	})

	t.Run("non-rc-leaves-fuzz-time-empty", func(t *testing.T) {
		target := &triage.MergedFuzzConfig{
			FuzzConfigs: []*api.FuzzConfig{
				{
					Focus:      []string{api.FocusNet},
					CorpusURLs: []string{"net.db"},
				},
			},
		}

		got := buildFuzzConfigs(nonRCSeries, result, target, focusSymbols)
		require.Len(t, got, 1)
		assert.Equal(t, &api.FuzzConfig{
			Focus:        []string{api.FocusNet},
			FocusSymbols: focusSymbols,
			CorpusURLs:   []string{"net.db"},
			FuzzTime:     "",
			BaseCommit:   "deadbeef",
			BaseTree:     "linux-6.12.y",
		}, got[0])
	})
}
