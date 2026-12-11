// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/app"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetVerdictSkipsOutdatedWithoutWorkspace(t *testing.T) {
	treesCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sessions/session-1":
			require.NoError(t, json.NewEncoder(w).Encode(&api.SessionInfo{
				Series: &api.Series{
					ID:      "series-1",
					Version: 1,
				},
			}))
		case "/series/series-1/latest_version":
			require.NoError(t, json.NewEncoder(w).Encode(&api.LatestSeriesVersionResp{
				Version: 2,
			}))
		case "/trees":
			treesCalled = true
			http.Error(w, "unexpected /trees call", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	triager := &seriesTriager{
		DebugTracer: &debugtracer.TestTracer{T: t},
		client:      api.NewClient(srv.URL),
		baseRepoDir: "/nonexistent/kernel-repo",
		repoDir:     "/nonexistent/workdir",
		config:      &app.AppConfig{},
	}

	verdict, err := triager.GetVerdict(context.Background(), "session-1")
	require.NoError(t, err)
	assert.Equal(t, "newer version v2 is already available", verdict.SkipReason)
	assert.Empty(t, verdict.Targets)
	assert.Nil(t, triager.ws)
	assert.False(t, treesCalled)
}

func TestGetVerdictJobSkipsWorkspace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sessions/session-job":
			require.NoError(t, json.NewEncoder(w).Encode(&api.SessionInfo{
				Series: &api.Series{
					ID:      "series-1",
					Version: 1,
				},
				Job: &api.Job{
					ID: "job-1",
					FindingGroups: []api.FindingGroup{
						{
							Build: api.Build{
								TreeName:   "mainline",
								TreeURL:    "https://example.com/linux.git",
								ConfigName: "all",
								CommitHash: "abcdef1234",
								Arch:       "amd64",
							},
							FindingIDs: []string{"finding-1"},
						},
					},
				},
			}))
		case "/trees":
			require.NoError(t, json.NewEncoder(w).Encode(&api.TreesResp{
				Trees: []*api.Tree{
					{Name: "mainline", URL: "https://example.com/linux.git", Branch: "main"},
				},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	triager := &seriesTriager{
		DebugTracer: &debugtracer.TestTracer{T: t},
		client:      api.NewClient(srv.URL),
		baseRepoDir: "/nonexistent/kernel-repo",
		repoDir:     "/nonexistent/workdir",
		config:      &app.AppConfig{},
	}

	verdict, err := triager.GetVerdict(context.Background(), "session-job")
	require.NoError(t, err)
	assert.Empty(t, verdict.SkipReason)
	require.Len(t, verdict.Targets, 1)
	assert.Equal(t, "job-1", verdict.Targets[0].Patched.JobID)
	assert.Nil(t, triager.ws)
}

func TestGetVerdictStableBackportSkipsWorkspace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sessions/session-stable":
			require.NoError(t, json.NewEncoder(w).Encode(&api.SessionInfo{
				Series: &api.Series{
					ID:          "series-1",
					Version:     1,
					SubjectTags: []string{"stable"},
				},
			}))
		case "/series/series-1/latest_version":
			require.NoError(t, json.NewEncoder(w).Encode(&api.LatestSeriesVersionResp{
				Version: 1,
			}))
		case "/trees":
			require.NoError(t, json.NewEncoder(w).Encode(&api.TreesResp{
				Trees: []*api.Tree{
					{Name: "mainline", Branch: "main"},
				},
				FuzzTargets: []*api.FuzzTriageTarget{
					{
						Campaigns: []*api.KernelFuzzConfig{
							{Track: string(api.TrackKASAN), KernelConfig: "all"},
						},
					},
				},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	triager := &seriesTriager{
		DebugTracer: &debugtracer.TestTracer{T: t},
		client:      api.NewClient(srv.URL),
		baseRepoDir: "/nonexistent/kernel-repo",
		repoDir:     "/nonexistent/workdir",
		config:      &app.AppConfig{},
	}

	verdict, err := triager.GetVerdict(context.Background(), "session-stable")
	require.NoError(t, err)
	assert.Equal(t, "developer stable backport skipped", verdict.SkipReason)
	assert.Empty(t, verdict.Targets)
	assert.Nil(t, triager.ws)
}

func TestGetVerdictClonesWorkspaceWhenNeeded(t *testing.T) {
	osutil.RequireSandbox(t)
	baseDir := osutil.SandboxTempDir(t)
	baseRepo := vcs.MakeTestRepo(t, baseDir)
	osutil.WriteSandboxFile(t, filepath.Join(baseDir, "file.txt"), []byte("First\nSecond\nThird\n"))
	baseRepo.Git("add", "file.txt")
	base := baseRepo.CommitChange("base")
	baseRepo.SetTag("mainline/main")

	workDir := osutil.SandboxTempDir(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sessions/session-1":
			require.NoError(t, json.NewEncoder(w).Encode(&api.SessionInfo{
				Series: &api.Series{
					ID:          "series-1",
					Version:     1,
					PublishedAt: time.Now(),
					Patches: []api.SeriesPatch{
						{
							Seq:   1,
							Title: "change1",
							Body:  testGoodPatch,
						},
					},
				},
			}))
		case "/series/series-1/latest_version":
			require.NoError(t, json.NewEncoder(w).Encode(&api.LatestSeriesVersionResp{
				Version: 1,
			}))
		case "/trees":
			require.NoError(t, json.NewEncoder(w).Encode(&api.TreesResp{
				Trees: []*api.Tree{
					{Name: "mainline", URL: "https://example.com/linux.git", Branch: "main"},
				},
				FuzzTargets: []*api.FuzzTriageTarget{
					{
						Campaigns: []*api.KernelFuzzConfig{
							{Track: string(api.TrackKASAN), KernelConfig: "all"},
						},
					},
				},
			}))
		case "/findings/previous":
			require.NoError(t, json.NewEncoder(w).Encode([]string{}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	triager := &seriesTriager{
		DebugTracer: &debugtracer.TestTracer{T: t},
		client:      api.NewClient(srv.URL),
		baseRepoDir: baseDir,
		repoDir:     workDir,
		config:      &app.AppConfig{},
	}

	verdict, err := triager.GetVerdict(context.Background(), "session-1")
	require.NoError(t, err)
	assert.Empty(t, verdict.SkipReason)
	require.Len(t, verdict.Targets, 1)
	assert.Equal(t, base.Hash, verdict.Targets[0].Base.CommitHash)
	assert.Equal(t, "mainline", verdict.Targets[0].Base.TreeName)
	require.NotNil(t, triager.ws)
	assert.True(t, osutil.IsExist(filepath.Join(workDir, ".git", "objects", "info", "commit-graph")))
}

var testGoodPatch = []byte(`From 708670e05c0462d3783f774cef82f9a3b3099f9a Mon Sep 17 00:00:00 2001
From: Test Syzkaller <test@syzkaller.com>
Date: Tue, 10 Dec 2024 17:57:37 +0100
Subject: [PATCH] change1

---
 file.txt | 4 ++--
 1 file changed, 2 insertions(+), 2 deletions(-)

diff --git a/file.txt b/file.txt
index ab7c514..97c39a4 100644
--- a/file.txt
+++ b/file.txt
@@ -1,3 +1,3 @@
-First
+First1
 Second
-Third
+Third1
--
2.47.1.545.g3c1d2e2a6a-goog
`)
