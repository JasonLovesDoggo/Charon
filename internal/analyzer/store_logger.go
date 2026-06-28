package analyzer

import (
	"context"
	"database/sql"

	"charon/internal/store"
)

type StoreLogger struct {
	Store *store.Store
}

func (l StoreLogger) LogAnalyzerEvent(ctx context.Context, event Event) error {
	return l.Store.InsertAnalyzerEvent(ctx, store.InsertAnalyzerEventParams{
		SessionID:   nullString(event.SessionID),
		Event:       event.Event,
		QueueDepth:  nullInt(event.QueueDepth),
		QueueSize:   nullInt(event.QueueSize),
		Workers:     nullInt(event.Workers),
		PayloadJson: event.PayloadJSON,
		CreatedAt:   event.CreatedAt,
	})
}

func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

func nullInt(v int) sql.NullInt64 {
	return sql.NullInt64{Int64: int64(v), Valid: v != 0}
}
