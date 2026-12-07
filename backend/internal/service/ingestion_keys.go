package service

import (
	"context"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
)

type ingestionKeyStore interface {
	Ready(context.Context) error
	Authenticate(context.Context, [32]byte, int) (model.IngestionIdentity, bool, error)
	Touch(context.Context, model.IngestionIdentity, int) error
}

type IngestionKeys struct {
	store        ingestionKeyStore
	timeout      time.Duration
	touchSeconds int
}

func NewIngestionKeys(store ingestionKeyStore, timeout time.Duration, touchSeconds int) *IngestionKeys {
	return &IngestionKeys{store, timeout, touchSeconds}
}

func (s *IngestionKeys) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.store.Ready(ctx)
}

func (s *IngestionKeys) Authenticate(ctx context.Context, key string) (model.IngestionIdentity, bool, error) {
	digest, valid := auth.APIKeyDigest(key)
	if !valid {
		return model.IngestionIdentity{}, false, auth.ErrInvalidAPIKey
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.store.Authenticate(ctx, digest, s.touchSeconds)
}

func (s *IngestionKeys) Touch(ctx context.Context, ids model.IngestionIdentity) {
	ctx, cancel := context.WithTimeout(ctx, min(s.timeout, 250*time.Millisecond))
	defer cancel()
	// Usage metadata is advisory. Authorization always reads Oracle directly.
	_ = s.store.Touch(ctx, ids, s.touchSeconds)
}
