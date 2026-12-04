package kafka

import (
	"testing"

	"github.com/segmentio/kafka-go"
)

func TestWriterTopicsAndPartitioning(t *testing.T) {
	writers := []struct {
		writer *writer
		topic  string
	}{
		{NewLogWriter("kafka:9092"), "raw-logs"},
		{NewDLQWriter("kafka:9092"), "raw-logs-dlq"},
	}
	for _, tt := range writers {
		if tt.writer.Topic != tt.topic {
			t.Errorf("writer topic = %q, want %q", tt.writer.Topic, tt.topic)
		}
		if _, ok := tt.writer.Balancer.(*kafka.Hash); !ok {
			t.Errorf("writer for %s uses %T, want *kafka.Hash", tt.topic, tt.writer.Balancer)
		}
	}
}
