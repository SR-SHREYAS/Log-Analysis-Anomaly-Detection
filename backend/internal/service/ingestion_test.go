package service

import (
	"context"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/google/uuid"
	"sync"
	"testing"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
)

type blockingPublisher struct {
	release   <-chan struct{}
	published int
}

func (*blockingPublisher) Ping(context.Context) error { return nil }

func (p *blockingPublisher) Publish(dto.IngestionEvent, []byte) {
	<-p.release
	p.published++
}

func TestShutdownDrainsAcceptedLogsWithConcurrentIngest(t *testing.T) {
	const requests = 32
	release := make(chan struct{})
	publisher := &blockingPublisher{release: release}
	ingestion := New(publisher, requests+1, 1)
	identity := model.IngestionIdentity{OrganizationID: uuid.New(), APIKeyID: uuid.New()}
	entry := dto.LogEntry{Service: "test-svc", Level: "info"}

	if err := ingestion.Ingest(context.Background(), identity, entry); err != nil {
		close(release)
		t.Fatalf("enqueue before shutdown: %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, requests)
	var ready sync.WaitGroup
	ready.Add(requests)
	for i := 0; i < requests; i++ {
		go func() {
			ready.Done()
			<-start
			results <- ingestion.Ingest(context.Background(), identity, entry)
		}()
	}
	ready.Wait()
	close(start)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ingestion.Shutdown(ctx); err != context.Canceled {
		t.Errorf("shutdown with a blocked worker = %v, want context.Canceled", err)
	}

	accepted := 1
	for i := 0; i < requests; i++ {
		switch err := <-results; err {
		case nil:
			accepted++
		case ErrShuttingDown:
		default:
			t.Errorf("concurrent ingestion returned %v, want success or ErrShuttingDown", err)
		}
	}
	if err := ingestion.Ingest(context.Background(), identity, entry); err != ErrShuttingDown {
		t.Errorf("ingestion after shutdown = %v, want ErrShuttingDown", err)
	}

	close(release)
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDrain()
	if err := ingestion.Shutdown(drainCtx); err != nil {
		t.Fatalf("draining accepted logs: %v", err)
	}
	if publisher.published != accepted {
		t.Errorf("published %d logs, want all %d accepted logs", publisher.published, accepted)
	}
}
