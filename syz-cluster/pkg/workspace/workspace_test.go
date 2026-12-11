// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package workspace

import (
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClone(t *testing.T) {
	osutil.RequireSandbox(t)
	baseDir := osutil.SandboxTempDir(t)
	baseRepo := vcs.MakeTestRepo(t, baseDir)
	osutil.WriteSandboxFile(t, filepath.Join(baseDir, "file.txt"), []byte("First\nSecond\nThird\n"))
	baseRepo.Git("add", "file.txt")
	base := baseRepo.CommitChange("base")
	baseRepo.SetTag("mainline/main")

	workDir := osutil.SandboxTempDir(t)
	ws, err := Clone(baseDir, workDir, true, &debugtracer.TestTracer{T: t})
	require.NoError(t, err)
	assert.Equal(t, workDir, ws.Dir())

	assert.True(t, osutil.IsExist(filepath.Join(workDir, ".git", "objects", "info", "commit-graph")))

	head, err := ws.HeadCommit(&api.Tree{Name: "mainline", Branch: "main"})
	require.NoError(t, err)
	assert.Equal(t, base.Hash, head.Hash)

	commit, err := ws.Checkout("mainline", base.Hash, nil)
	require.NoError(t, err)
	assert.Equal(t, base.Hash, commit.Hash)
}
