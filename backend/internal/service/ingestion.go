package service

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/google/uuid"
)

var (
	ErrWriterNotInitialized = errors.New("log writer not initialized")
	ErrBrokerUnavailable    = errors.New("kafka unavailable")
	ErrShuttingDown         = errors.New("server shutting down")
	ErrQueueFull            = errors.New("ingestion queue full, retry later")
)

type Publisher interface {
	Ping(context.Context) error
	Publish(dto.IngestionEvent, []byte)
}

type job struct {
	event dto.IngestionEvent
	raw   []byte
}

type Ingestion struct {
	publisher Publisher
	queue     chan job
	drained   chan struct{}
	workers   sync.WaitGroup

	mu     sync.Mutex // Guards queue closure and enqueue.
	closed bool
}

func New(publisher Publisher, queueCapacity, workerCount int) *Ingestion {
	s := &Ingestion{
		publisher: publisher,
		queue:     make(chan job, queueCapacity),
		drained:   make(chan struct{}),
	}

	for i := 0; i < workerCount; i++ {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			for job := range s.queue {
				s.publisher.Publish(job.event, job.raw)
			}
		}()
	}

	return s
}

func (s *Ingestion) Health(ctx context.Context) error {
	if s.publisher == nil {
		return ErrWriterNotInitialized
	}
	return s.publisher.Ping(ctx)
}

func (s *Ingestion) Ingest(ctx context.Context, identity model.IngestionIdentity, entry dto.LogEntry) error {
	now := time.Now().UTC()
	if entry.Timestamp == 0 {
		entry.Timestamp = now.Unix()
	}

	if err := s.Health(ctx); err != nil {
		if err != ErrWriterNotInitialized {
			log.Printf("rejecting ingestion while Kafka is unavailable: %v", err)
		}
		return ErrBrokerUnavailable
	}

	if identity.OrganizationID == uuid.Nil || identity.APIKeyID == uuid.Nil {
		return errors.New("missing verified ingestion identity")
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	event := dto.IngestionEvent{Version: 1, ID: id, OrganizationID: identity.OrganizationID, APIKeyID: identity.APIKeyID,
		AcceptedAt: now, Log: entry}
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrShuttingDown
	}

	select {
	case s.queue <- job{event: event, raw: raw}:
		return nil
	default:
		return ErrQueueFull
	}
}

func (s *Ingestion) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.queue)
		go func() {
			s.workers.Wait()
			close(s.drained)
		}()
	}
	s.mu.Unlock()

	select {
	case <-s.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
