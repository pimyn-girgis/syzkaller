// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package db

import (
	"context"
	"errors"
	"strings"
	"time"

	"cloud.google.com/go/spanner"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
)

type SessionRepository struct {
	client *spanner.Client
	*genericEntityOps[Session, string]
}

func NewSessionRepository(client *spanner.Client) *SessionRepository {
	return &SessionRepository{
		client: client,
		genericEntityOps: &genericEntityOps[Session, string]{
			client:   client,
			keyField: "ID",
			table:    "Sessions",
		},
	}
}

var (
	ErrSessionAlreadyStarted  = errors.New("the session already started")
	ErrSessionAlreadyFinished = errors.New("the session already finished")
)

// Start marks a waiting session as started and updates Series.LatestSessionID for non-job sessions.
func (repo *SessionRepository) Start(ctx context.Context, sessionID string) error {
	return repo.transitionWaiting(ctx, sessionID, true, func(now time.Time) *spanner.Mutation {
		return spanner.Update("Sessions", []string{"ID", "StartedAt"}, []any{sessionID, now})
	})
}

// Skip marks a waiting session as skipped with the given reason, setting StartedAt and FinishedAt to now.
// For non-job sessions, it sets Series.LatestSessionID only if it is currently NULL.
func (repo *SessionRepository) Skip(ctx context.Context, sessionID, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return errors.New("skip reason must not be empty")
	}
	return repo.transitionWaiting(ctx, sessionID, false, func(now time.Time) *spanner.Mutation {
		return spanner.Update("Sessions",
			[]string{"ID", "StartedAt", "FinishedAt", "SkipReason"},
			[]any{sessionID, now, now, reason})
	})
}

func (repo *SessionRepository) transitionWaiting(ctx context.Context, sessionID string,
	overwriteLatest bool, makeMutation func(time.Time) *spanner.Mutation) error {
	_, err := repo.client.ReadWriteTransaction(ctx,
		func(ctx context.Context, txn *spanner.ReadWriteTransaction) error {
			row, err := txn.ReadRow(ctx, "Sessions", spanner.Key{sessionID},
				[]string{"SeriesID", "StartedAt", "FinishedAt", "JobID"})
			if err != nil {
				return err
			}
			var (
				seriesID   string
				startedAt  spanner.NullTime
				finishedAt spanner.NullTime
				jobID      spanner.NullString
			)
			if err := row.Columns(&seriesID, &startedAt, &finishedAt, &jobID); err != nil {
				return err
			}
			if !finishedAt.IsNull() {
				return ErrSessionAlreadyFinished
			}
			if !startedAt.IsNull() {
				return ErrSessionAlreadyStarted
			}
			muts := []*spanner.Mutation{makeMutation(time.Now())}
			if jobID.IsNull() {
				updateLatest := overwriteLatest
				if !updateLatest {
					seriesRow, err := txn.ReadRow(ctx, "Series", spanner.Key{seriesID},
						[]string{"LatestSessionID"})
					if err != nil {
						return err
					}
					var latest spanner.NullString
					if err := seriesRow.Column(0, &latest); err != nil {
						return err
					}
					updateLatest = latest.IsNull()
				}
				if updateLatest {
					muts = append(muts, spanner.Update("Series",
						[]string{"ID", "LatestSessionID"}, []any{seriesID, sessionID}))
				}
			}
			return txn.BufferWrite(muts)
		})
	if spanner.ErrCode(err) == codes.NotFound {
		return ErrEntityNotFound
	}
	return err
}

func (repo *SessionRepository) Insert(ctx context.Context, session *Session) error {
	if session.ID == "" {
		session.ID = uuid.NewString()
	}
	return repo.genericEntityOps.Insert(ctx, session)
}

func (repo *SessionRepository) ListUnfinished(ctx context.Context, limit int) ([]*Session, error) {
	// Resume already started sessions first, then give priority to the job-related
	// and direct sessions to improve user experience, then to LTS RC sessions.
	// Otherwise, follow the FIFO order.
	stmt := spanner.Statement{
		SQL: "SELECT `Sessions`.* FROM `Sessions` " +
			"JOIN `Series` ON `Sessions`.`SeriesID` = `Series`.`ID` " +
			"WHERE `Sessions`.`FinishedAt` IS NULL " +
			"ORDER BY CASE " +
			"WHEN `Sessions`.`StartedAt` IS NOT NULL THEN 0 " +
			"WHEN `Sessions`.`JobID` IS NOT NULL OR `Sessions`.`Direct` = TRUE THEN 1 " +
			"WHEN `Series`.`XStable` = 'review' THEN 2 " +
			"ELSE 3 END, `Sessions`.`CreatedAt`, `Sessions`.`ID`",
		Params: map[string]any{},
	}
	addLimit(&stmt, limit)
	return repo.readEntities(ctx, stmt)
}

// ListForSeries returns the list of sessions for the given series.
// golint sees too much similarity with SeriesRepository's ListPatches, but in reality there's not.
func (repo *SessionRepository) ListForSeries(ctx context.Context, series *Series) ([]*Session, error) {
	return repo.readEntities(ctx, spanner.Statement{
		SQL:    "SELECT * FROM `Sessions` WHERE `SeriesID` = @series ORDER BY CreatedAt DESC",
		Params: map[string]any{"series": series.ID},
	})
}

// MissingReportList lists the session objects that are missing any SessionReport objects,
// but do have Findings.
// Once the conditions for creating a SessionRepor object become more complex, it will
// likely be not enough to have this simple method, but for now it should be fine.
func (repo *SessionRepository) MissingReportList(ctx context.Context, from time.Time, limit int) ([]*Session, error) {
	stmt := spanner.Statement{
		SQL: "SELECT * FROM Sessions WHERE FinishedAt IS NOT NULL " +
			" AND NOT EXISTS (" +
			"SELECT 1 FROM SessionReports WHERE SessionReports.SessionID = Sessions.ID" +
			") AND (" +
			"(ReportLevel = 'all' AND (JobID IS NOT NULL OR SkipReason IS NULL)) OR " +
			"((ReportLevel = 'bugs' OR ReportLevel IS NULL) AND EXISTS (" +
			"SELECT 1 FROM Findings WHERE Findings.SessionID = Sessions.ID))" +
			")",
		Params: map[string]any{},
	}
	if !from.IsZero() {
		stmt.SQL += " AND `FinishedAt` > @from"
		stmt.Params["from"] = from
	}
	stmt.SQL += " ORDER BY `FinishedAt`"
	addLimit(&stmt, limit)
	return repo.readEntities(ctx, stmt)
}
