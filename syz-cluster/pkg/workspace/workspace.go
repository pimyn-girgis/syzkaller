// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package workspace manages repository checkouts and patch application for workflow actions.
package workspace

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/syz-cluster/pkg/triage"
)

const cloneTimeout = 30 * time.Minute

type Workspace struct {
	*triage.GitTreeOps
	dir    string
	tracer debugtracer.DebugTracer
}

// New initializes a Workspace for the specified repository directory.
func New(dir string, tracer debugtracer.DebugTracer) (*Workspace, error) {
	ops, err := triage.NewGitTreeOps(dir, true)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize repository: %w", err)
	}
	return &Workspace{
		GitTreeOps: ops,
		dir:        dir,
		tracer:     tracer,
	}, nil
}

// Clone creates a shared git clone from baseRepo into dir, optionally writes the commit graph,
// transfers ownership to the sandbox user, and returns an initialized Workspace.
func Clone(baseRepo, dir string, writeCommitGraph bool, tracer debugtracer.DebugTracer) (*Workspace, error) {
	if tracer != nil {
		tracer.Logf("cloning %q into %q", baseRepo, dir)
	}
	if _, err := osutil.RunCmd(cloneTimeout, "", "git", "clone", "--shared",
		"-c", "remote.origin.fetch=+refs/heads/*:refs/heads/*", baseRepo, dir); err != nil {
		return nil, fmt.Errorf("git clone failed: %s", osutil.VerboseMessage(err))
	}
	if writeCommitGraph {
		if tracer != nil {
			tracer.Logf("writing commit graph in %q", dir)
		}
		if _, err := osutil.RunCmd(cloneTimeout, dir, "git", "commit-graph", "write", "--reachable"); err != nil {
			return nil, fmt.Errorf("git commit-graph write failed: %s", osutil.VerboseMessage(err))
		}
	}
	if err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return osutil.SandboxChown(p)
	}); err != nil {
		return nil, fmt.Errorf("failed to chown workspace: %w", err)
	}
	return New(dir, tracer)
}

func (ws *Workspace) Dir() string {
	return ws.dir
}

// Checkout checks out the given commit (or branch within treeName) and applies the provided patch series.
func (ws *Workspace) Checkout(treeName, commit string, patches [][]byte) (*vcs.Commit, error) {
	if ws.tracer != nil {
		ws.tracer.Logf("checking out %q in %q", commit, treeName)
	}
	vcsCommit, err := ws.GitTreeOps.Commit(treeName, commit)
	if err != nil {
		return nil, fmt.Errorf("failed to get commit info: %w", err)
	}
	if len(patches) > 0 && ws.tracer != nil {
		ws.tracer.Logf("applying %d patches", len(patches))
	}
	if err := ws.ApplySeries(vcsCommit.Hash, patches); err != nil {
		return nil, fmt.Errorf("failed to apply series: %w", err)
	}
	return vcsCommit, nil
}

// CommitPatches stages and commits applied patches into git history for AI evaluation tools.
func (ws *Workspace) CommitPatches() error {
	return triage.CommitPatchForAflow(ws.GitTreeOps)
}
