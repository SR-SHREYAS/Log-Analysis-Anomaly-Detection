package kafka

import (
	"context"
	"errors"

	"github.com/segmentio/kafka-go"
)

const (
	logTopic = "raw-logs"
	dlqTopic = "raw-logs-dlq"
)

type writer struct {
	*kafka.Writer
	broker string
}

func NewLogWriter(broker string) *writer {
	return newWriter(broker, logTopic)
}

func NewDLQWriter(broker string) *writer {
	return newWriter(broker, dlqTopic)
}

func newWriter(broker, topic string) *writer {
	return &writer{
		Writer: &kafka.Writer{
			Addr:     kafka.TCP(broker),
			Topic:    topic,
			Balancer: &kafka.Hash{},
		},
		broker: broker,
	}
}

func (w *writer) Ping(ctx context.Context) error {
	if w == nil || w.broker == "" {
		return errors.New("kafka broker not configured")
	}
	conn, err := kafka.DialContext(ctx, "tcp", w.broker)
	if err != nil {
		return err
	}
	return conn.Close()
}
