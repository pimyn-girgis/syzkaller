// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/spanner"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/app"
	"github.com/google/syzkaller/syz-cluster/pkg/controller"
	"github.com/google/syzkaller/syz-cluster/pkg/db"
	"github.com/google/syzkaller/syz-cluster/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// It's a bit too long for a unit test, but it captures the whole main scenario of operation.
func TestProcessor(t *testing.T) {
	workflows := newMockedWorkflows()
	processor, client, ctx := prepareProcessorTest(t, workflows)

	stop := startTestLoop(t, ctx, processor)

	// Add some series.
	var allSeries []*api.Series
	for i := range 10 {
		id := fmt.Sprintf("series-%d", i)
		allSeries = append(allSeries, &api.Series{
			ExtID: id,
			Title: id,
		})
	}
	for _, series := range allSeries[0:5] {
		controller.UploadTestSeries(t, ctx, client, series)
	}

	// Let some workflows finish.
	for range 2 {
		workflows.finish <- struct{}{}
	}

	awaitFinishedSessions(t, processor.seriesRepo, 2)

	// Emulate the service restart by aborting the loop.
	// This may break the execution in arbitrary places, which actually resembles the environment in which the code
	// will actually work. The bugs it triggers may be difficult to reproduce though.
	stop()
	stop = startTestLoop(t, ctx, processor)

	// Add some more series.
	for _, series := range allSeries[5:10] {
		controller.UploadTestSeries(t, ctx, client, series)
	}

	// Finish all of them.
	for range 8 {
		workflows.finish <- struct{}{}
	}

	awaitFinishedSessions(t, processor.seriesRepo, 10)
	stop()
}

func TestFinishRunningSteps(t *testing.T) {
	workflows := newMockedWorkflows()
	processor, client, ctx := prepareProcessorTest(t, workflows)

	stop := startTestLoop(t, ctx, processor)

	series := &api.Series{
		ExtID: "ext-id",
		Title: "title",
	}
	ids := controller.UploadTestSeries(t, ctx, client, series)
	buildResp := controller.UploadTestBuild(t, ctx, client, &api.Build{
		Arch:       "amd64",
		TreeName:   "mainline",
		ConfigName: "config",
		CommitHash: "abcd",
	})
	err := client.UploadSessionTest(ctx, &api.SessionTest{
		SessionID:   ids.SessionID,
		BaseBuildID: buildResp.ID,
		TestName:    "test",
		Result:      api.TestRunning,
	})
	assert.NoError(t, err)

	// Let the workflow finish.
	workflows.finish <- struct{}{}
	awaitFinishedSessions(t, processor.seriesRepo, 1)
	stop()

	// Verify that the session test is finished.
	// A bit hacky, but it works.
	list, err := processor.sessionTestRepo.BySessionRaw(ctx, ids.SessionID)
	assert.NoError(t, err)
	assert.Equal(t, api.TestError, list[0].Result)
}

func awaitFinishedSessions(t *testing.T, seriesRepo *db.SeriesRepository, wantFinished int) {
	t.Logf("awaiting %d finished sessions", wantFinished)
	deadline := time.Second * 2
	interval := time.Second / 10
	for range int(deadline / interval) {
		time.Sleep(interval)

		list, err := seriesRepo.ListLatest(context.Background(), db.SeriesFilter{}, time.Time{})
		assert.NoError(t, err)
		withFinishedSeries := 0
		for _, item := range list {
			if item.Session == nil {
				continue
			}
			if item.Session.FinishedAt.IsNull() {
				continue
			}
			withFinishedSeries++
		}
		t.Logf("have %d finished", withFinishedSeries)
		if withFinishedSeries == wantFinished {
			return
		}
	}
	t.Fatalf("never reached %d finished series", wantFinished)
}

type mockedWorkflows struct {
	workflow.MockService
	finish   chan struct{}
	created  map[string]struct{}
	finished map[string]struct{}
	mu       sync.Mutex
}

func newMockedWorkflows() *mockedWorkflows {
	obj := mockedWorkflows{
		finish:   make(chan struct{}, 100),
		created:  make(map[string]struct{}),
		finished: make(map[string]struct{}),
	}
	obj.PollDelayValue = time.Millisecond
	obj.OnStart = func(id string) error {
		obj.mu.Lock()
		defer obj.mu.Unlock()
		obj.created[id] = struct{}{}
		return nil
	}
	obj.OnStatus = func(id string) (workflow.Status, []byte, error) {
		obj.mu.Lock()
		defer obj.mu.Unlock()
		if _, ok := obj.created[id]; !ok {
			return workflow.StatusNotFound, nil, nil
		}
		if _, ok := obj.finished[id]; ok {
			return workflow.StatusFinished, nil, nil
		}
		select {
		case <-obj.finish:
			obj.finished[id] = struct{}{}
			return workflow.StatusFinished, nil, nil
		default:
		}
		return workflow.StatusRunning, nil, nil
	}
	return &obj
}

func TestParallelWorkflowsLimit(t *testing.T) {
	workflows := newMockedWorkflows()
	processor, client, ctx := prepareProcessorTest(t, workflows)
	processor.parallelWorkflows = 1

	stop := startTestLoop(t, ctx, processor)

	// Add 3 series.
	for i := range 3 {
		id := fmt.Sprintf("series-%d", i)
		controller.UploadTestSeries(t, ctx, client, &api.Series{
			ExtID: id,
			Title: id,
		})
	}

	// Wait for the first workflow to be created.
	assert.Eventually(t, func() bool {
		workflows.mu.Lock()
		defer workflows.mu.Unlock()
		return len(workflows.created) == 1
	}, 2*time.Second, time.Millisecond*50)

	// Check the series statuses.
	inProgress, err := processor.seriesRepo.ListLatest(ctx, db.SeriesFilter{
		Status: db.SessionStatusInProgress,
	}, time.Time{})
	assert.NoError(t, err)
	assert.Len(t, inProgress, 1)

	waiting, err := processor.seriesRepo.ListLatest(ctx, db.SeriesFilter{
		Status: db.SessionStatusWaiting,
	}, time.Time{})
	assert.NoError(t, err)
	assert.Len(t, waiting, 2)

	// Finish the first workflow.
	workflows.finish <- struct{}{}
	awaitFinishedSessions(t, processor.seriesRepo, 1)

	// Wait for the second workflow to start.
	assert.Eventually(t, func() bool {
		workflows.mu.Lock()
		defer workflows.mu.Unlock()
		return len(workflows.created) == 2
	}, 2*time.Second, time.Millisecond*50)

	inProgress, err = processor.seriesRepo.ListLatest(ctx, db.SeriesFilter{
		Status: db.SessionStatusInProgress,
	}, time.Time{})
	assert.NoError(t, err)
	assert.Len(t, inProgress, 1)

	// Finish remaining workflows.
	workflows.finish <- struct{}{}
	workflows.finish <- struct{}{}
	awaitFinishedSessions(t, processor.seriesRepo, 3)
	stop()
}

func TestRecoverStartedSession(t *testing.T) {
	workflows := newMockedWorkflows()
	processor, client, ctx := prepareProcessorTest(t, workflows)

	stop := startTestLoop(t, ctx, processor)

	// Process one normal series first so Loop is guaranteed to be past its initial poll.
	controller.UploadTestSeries(t, ctx, client, &api.Series{
		ExtID: "series-1",
		Title: "series-1",
	})
	workflows.finish <- struct{}{}
	awaitFinishedSessions(t, processor.seriesRepo, 1)

	// Simulate an in-flight Start commit from a previous controller instance that became
	// visible only after the new Loop had already started polling.
	series := &db.Series{ExtID: "series-2", PublishedAt: time.Now()}
	require.NoError(t, processor.seriesRepo.Insert(ctx, series, nil))
	session := &db.Session{SeriesID: series.ID, CreatedAt: time.Now()}
	session.SetStartedAt(time.Now())
	require.NoError(t, processor.sessionRepo.Insert(ctx, session))

	workflows.finish <- struct{}{}
	require.Eventually(t, func() bool {
		updated, err := processor.sessionRepo.GetByID(ctx, session.ID)
		return err == nil && !updated.FinishedAt.IsNull()
	}, 2*time.Second, 50*time.Millisecond)
	stop()
}

func TestSkipOlderSeriesVersions(t *testing.T) {
	workflows := newMockedWorkflows()
	processor, client, env, ctx := prepareProcessorTestWithEnv(t, workflows)
	processor.parallelWorkflows = 1

	baseTime := time.Date(2025, time.January, 1, 12, 0, 0, 0, time.UTC)
	v2 := uploadVersionedSeries(t, ctx, client, 2, baseTime.Add(time.Hour))
	v3 := uploadVersionedSeries(t, ctx, client, 3, baseTime.Add(2*time.Hour))
	v4 := uploadVersionedSeries(t, ctx, client, 4, baseTime.Add(3*time.Hour))

	// Direct sessions on older versions are skipped, while job sessions must still run.
	v2Direct, err := client.UploadSession(ctx, &api.NewSession{
		ExtID:         "series-v2",
		DirectRequest: true,
		ReportLevel:   api.ReportLevelAll,
	})
	require.NoError(t, err)

	expectedCreated := map[string]struct{}{
		v4.SessionID: {},
	}
	report := controller.UploadTestSessionReport(t, env, v4.SessionID)
	job := &db.Job{
		ID:       "job-1",
		ExtID:    "ext-job-1",
		Type:     db.JobPatchTest,
		ReportID: report.ID,
		Reporter: report.Reporter,
	}
	require.NoError(t, db.NewJobRepository(env.Spanner).Insert(ctx, job, nil))
	v2Job := &db.Session{
		SeriesID:  v2.SeriesID,
		CreatedAt: baseTime,
		JobID:     spanner.NullString{StringVal: job.ID, Valid: true},
	}
	require.NoError(t, processor.sessionRepo.Insert(ctx, v2Job))
	expectedCreated[v2Job.ID] = struct{}{}

	stop := startTestLoop(t, ctx, processor)
	for range len(expectedCreated) {
		workflows.finish <- struct{}{}
	}
	awaitNoUnfinishedSessions(t, ctx, processor.sessionRepo)
	stop()

	assert.Empty(t, workflows.finish)
	assert.Equal(t, expectedCreated, workflows.created)

	for _, id := range []string{v2.SessionID, v2Direct.ID, v3.SessionID} {
		session, err := processor.sessionRepo.GetByID(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, db.SessionStatusSkipped, session.Status())
		assert.False(t, session.StartedAt.IsNull())
		assert.True(t, session.StartedAt.Time.Equal(session.FinishedAt.Time))
		assert.Equal(t, "newer version v4 is already available", session.SkipReason.StringVal)
	}
	for id := range expectedCreated {
		session, err := processor.sessionRepo.GetByID(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, db.SessionStatusFinished, session.Status())
	}
}

func TestSkipOlderSeriesConcurrentAndRecovery(t *testing.T) {
	baseTime := time.Date(2025, time.January, 1, 12, 0, 0, 0, time.UTC)

	t.Run("concurrent_running_not_skipped", func(t *testing.T) {
		workflows := newMockedWorkflows()
		processor, client, ctx := prepareProcessorTest(t, workflows)
		processor.parallelWorkflows = 2

		stop := startTestLoop(t, ctx, processor)
		v5 := uploadVersionedSeries(t, ctx, client, 5, baseTime)
		require.Eventually(t, func() bool {
			return workflows.hasCreated(v5.SessionID)
		}, 2*time.Second, 20*time.Millisecond)

		// Upload v6 while v5 is still running and wait for v6 to start concurrently.
		v6 := uploadVersionedSeries(t, ctx, client, 6, baseTime.Add(time.Hour))
		require.Eventually(t, func() bool {
			return workflows.hasCreated(v6.SessionID)
		}, 2*time.Second, 20*time.Millisecond)

		workflows.finish <- struct{}{}
		workflows.finish <- struct{}{}
		awaitNoUnfinishedSessions(t, ctx, processor.sessionRepo)
		stop()

		assert.Empty(t, workflows.finish)
		assert.Equal(t, map[string]struct{}{
			v5.SessionID: {},
			v6.SessionID: {},
		}, workflows.created)
		for _, id := range []string{v5.SessionID, v6.SessionID} {
			session, err := processor.sessionRepo.GetByID(ctx, id)
			require.NoError(t, err)
			require.NotNil(t, session)
			assert.Equal(t, db.SessionStatusFinished, session.Status())
		}
	})

	t.Run("recover_started_session_with_newer_version", func(t *testing.T) {
		workflows := newMockedWorkflows()
		processor, client, ctx := prepareProcessorTest(t, workflows)
		processor.parallelWorkflows = 2

		v1 := uploadVersionedSeries(t, ctx, client, 1, baseTime)
		v2 := uploadVersionedSeries(t, ctx, client, 2, baseTime.Add(time.Hour))
		// Simulate crash after Start committed but before workflow started.
		require.NoError(t, processor.sessionRepo.Start(ctx, v1.SessionID))

		stop := startTestLoop(t, ctx, processor)
		workflows.finish <- struct{}{}
		workflows.finish <- struct{}{}
		awaitNoUnfinishedSessions(t, ctx, processor.sessionRepo)
		stop()

		assert.Empty(t, workflows.finish)
		assert.Equal(t, map[string]struct{}{
			v1.SessionID: {},
			v2.SessionID: {},
		}, workflows.created)
		for _, id := range []string{v1.SessionID, v2.SessionID} {
			session, err := processor.sessionRepo.GetByID(ctx, id)
			require.NoError(t, err)
			require.NotNil(t, session)
			assert.Equal(t, db.SessionStatusFinished, session.Status())
		}
	})
}

func TestNewerSeriesVersion(t *testing.T) {
	baseTime := time.Date(2025, time.January, 1, 12, 0, 0, 0, time.UTC)
	oldV5 := &db.Series{ID: "old-v5", Version: 5, PublishedAt: baseTime.Add(-time.Hour)}
	v1 := &db.Series{ID: "v1", Version: 1, PublishedAt: baseTime}
	v2 := &db.Series{ID: "v2", Version: 2, PublishedAt: baseTime.Add(time.Hour)}
	v3 := &db.Series{ID: "v3", Version: 3, PublishedAt: baseTime.Add(2 * time.Hour)}
	v3Resend := &db.Series{ID: "v3-resend", Version: 3, PublishedAt: baseTime.Add(3 * time.Hour)}
	versions := []*db.Series{oldV5, v1, v2, v3, v3Resend}

	eqV1 := &db.Series{ID: "eq-v1", Version: 1, PublishedAt: baseTime}
	eqV2 := &db.Series{ID: "eq-v2", Version: 2, PublishedAt: baseTime}
	equalTimeVersions := []*db.Series{eqV1, eqV2}

	tests := []struct {
		name      string
		cur       *db.Series
		versions  []*db.Series
		wantVer   int64
		wantFound bool
	}{
		{name: "v1_finds_highest_newer_v3", cur: v1, versions: versions, wantVer: 3, wantFound: true},
		{name: "v1_ignores_older_higher_version", cur: v1, versions: versions[:2]},
		{name: "v3_ignores_same_version_resend", cur: v3, versions: versions},
		{name: "old_high_version_ignores_lower", cur: oldV5, versions: versions},
		{name: "equal_published_at_matches", cur: eqV1, versions: equalTimeVersions, wantVer: 2, wantFound: true},
		{name: "empty_list", cur: v1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ver, found := newerSeriesVersion(tc.cur, tc.versions)
			assert.Equal(t, tc.wantFound, found)
			assert.Equal(t, tc.wantVer, ver)
		})
	}
}

func uploadVersionedSeries(t *testing.T, ctx context.Context, client *api.Client,
	ver int, publishedAt time.Time) controller.EntityIDs {
	return controller.UploadTestSeries(t, ctx, client, &api.Series{
		ExtID:       fmt.Sprintf("series-v%d", ver),
		Title:       "mm/ksm: clean up",
		Version:     ver,
		PublishedAt: publishedAt,
	})
}

func (m *mockedWorkflows) hasCreated(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.created[id]
	return ok
}

func awaitNoUnfinishedSessions(t *testing.T, ctx context.Context, sessionRepo *db.SessionRepository) {
	require.Eventually(t, func() bool {
		list, err := sessionRepo.ListUnfinished(ctx, 1)
		return err == nil && len(list) == 0
	}, 5*time.Second, 20*time.Millisecond)
}

func startTestLoop(t *testing.T, ctx context.Context, processor *SeriesProcessor) func() {
	loopCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		processor.Loop(loopCtx)
	})
	stop := func() {
		cancel()
		wg.Wait()
	}
	t.Cleanup(stop)
	return stop
}

func prepareProcessorTest(t *testing.T, workflows workflow.Service) (*SeriesProcessor,
	*api.Client, context.Context) {
	processor, client, _, ctx := prepareProcessorTestWithEnv(t, workflows)
	return processor, client, ctx
}

func prepareProcessorTestWithEnv(t *testing.T, workflows workflow.Service) (*SeriesProcessor,
	*api.Client, *app.AppEnvironment, context.Context) {
	env, ctx := app.TestEnvironment(t)
	client := controller.TestServer(t, env)
	return &SeriesProcessor{
		seriesRepo:        db.NewSeriesRepository(env.Spanner),
		sessionRepo:       db.NewSessionRepository(env.Spanner),
		sessionTestRepo:   db.NewSessionTestRepository(env.Spanner),
		workflows:         workflows,
		dbPollInterval:    time.Second / 10,
		parallelWorkflows: 2,
	}, client, env, ctx
}
