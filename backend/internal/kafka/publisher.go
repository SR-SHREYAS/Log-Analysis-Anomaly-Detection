package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/segmentio/kafka-go"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/observability"
)

const (
	healthCheckTimeout = 3 * time.Second
	writeTimeout       = 10 * time.Second
	maxRetries         = 3
	initialBackoff     = 100 * time.Millisecond
)

type messageWriter interface {
	WriteMessages(context.Context, ...kafka.Message) error
	Close() error
}

type logWriter interface {
	messageWriter
	Ping(context.Context) error
}

type Publisher struct {
	writer    logWriter
	dlqWriter messageWriter
	metrics   *observability.Metrics
	topic     string
	sleep     func(time.Duration)
}

func NewPublisher(writer logWriter, dlqWriter messageWriter, metrics *observability.Metrics) *Publisher {
	return &Publisher{writer: writer, dlqWriter: dlqWriter, metrics: metrics, topic: logTopic, sleep: time.Sleep}
}

func NewTopicPublisher(broker, topic string, metrics *observability.Metrics) *Publisher {
	publisher := NewPublisher(newWriter(broker, topic), newWriter(broker, topic+"-dlq"), metrics)
	publisher.topic = topic
	return publisher
}

func (p *Publisher) Ping(ctx context.Context) error {
	if p.writer == nil {
		return errors.New("kafka broker not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
	defer cancel()
	return p.writer.Ping(ctx)
}

func (p *Publisher) Publish(event dto.IngestionEvent, raw []byte) {
	// The first 16 bytes are the UUID, followed by the exact UTF-8 service.
	partitionKey := append(event.OrganizationID[:16:16], event.Log.Service...)
	entry := event.Log
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			p.sleep(initialBackoff * time.Duration(1<<(attempt-1)))
		}

		ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
		writeStart := time.Now()
		err := p.writer.WriteMessages(ctx, kafka.Message{
			Key:   partitionKey,
			Value: raw,
		})
		writeDuration := time.Since(writeStart).Seconds()
		cancel()

		if err == nil {
			p.metrics.ObserveWrite("success", writeDuration)
			p.metrics.LogIngested(entry.Service, entry.Level)
			return
		}
		p.metrics.ObserveWrite("error", writeDuration)
		lastErr = err
		log.Printf("kafka write attempt %d failed for service %s: %v", attempt+1, entry.Service, err)
	}

	p.publishToDLQ(event, partitionKey, lastErr)
}

func (p *Publisher) publishToDLQ(event dto.IngestionEvent, partitionKey []byte, lastErr error) {
	entry := event.Log
	payload := dto.DLQPayload{
		Event:         event,
		OriginalTopic: p.topic,
		RetryCount:    maxRetries,
		FailureReason: lastErr.Error(),
		FailedAt:      time.Now().Unix(),
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		p.metrics.DLQWriteFailed(entry.Service)
		log.Printf("failed to marshal DLQ payload for service %s: %v", entry.Service, err)
		return
	}

	if p.dlqWriter == nil {
		p.metrics.DLQWriteFailed(entry.Service)
		log.Printf("DLQ writer not configured for service %s", entry.Service)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	err = p.dlqWriter.WriteMessages(ctx, kafka.Message{
		Key:   partitionKey,
		Value: raw,
	})
	cancel()

	if err != nil {
		p.metrics.DLQWriteFailed(entry.Service)
		log.Printf("failed to write to DLQ for service %s: %v", entry.Service, err)
		return
	}

	p.metrics.LogSentToDLQ(entry.Service)
	log.Printf("successfully routed log for service %s to DLQ topic '%s'", entry.Service, dlqTopic)
}

func (p *Publisher) Close() {
	if p.writer != nil {
		if err := p.writer.Close(); err != nil {
			log.Printf("kafka writer close error: %v", err)
		}
	}
	if p.dlqWriter != nil {
		if err := p.dlqWriter.Close(); err != nil {
			log.Printf("kafka dlq writer close error: %v", err)
		}
	}
}
