package config

import "testing"

func TestWorkerCountConfigValidation(t *testing.T) {
	tests := []struct {
		envVal   string
		expected int
	}{
		{"0", defaultWorkerCount},
		{"-1", defaultWorkerCount},
		{"invalid", defaultWorkerCount},
		{"2", 2},
	}

	for _, tt := range tests {
		t.Setenv("INGEST_WORKERS", tt.envVal)
		count := Load().WorkerCount
		if count != tt.expected {
			t.Errorf("INGEST_WORKERS=%q: expected worker count %d, got %d", tt.envVal, tt.expected, count)
		}
	}
}

func TestLoadDefaultsAndOverrides(t *testing.T) {
	t.Setenv("KAFKA_BROKER", "")
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("INGEST_QUEUE_CAPACITY", "")
	t.Setenv("INGEST_WORKERS", "")

	want := Config{"localhost:9092", ":8080", 10000, 4}
	if got := Load(); got != want {
		t.Errorf("default config = %+v, want %+v", got, want)
	}

	t.Setenv("KAFKA_BROKER", "kafka:19092")
	t.Setenv("LISTEN_ADDR", "127.0.0.1:18080")
	t.Setenv("INGEST_QUEUE_CAPACITY", "12")
	t.Setenv("INGEST_WORKERS", "2")

	want = Config{"kafka:19092", "127.0.0.1:18080", 12, 2}
	if got := Load(); got != want {
		t.Errorf("configured values = %+v, want %+v", got, want)
	}
}

func TestInvalidQueueAndBodyLimitsUseDefaults(t *testing.T) {
	for _, value := range []string{"", "0", "-1", "invalid", "9223372036854775808"} {
		t.Setenv("INGEST_QUEUE_CAPACITY", value)
		t.Setenv("MAX_BODY_SIZE", value)
		if got := Load().QueueCapacity; got != 10000 {
			t.Errorf("INGEST_QUEUE_CAPACITY=%q yielded %d, want 10000", value, got)
		}
		if got := MaxBodySize(); got != 1<<20 {
			t.Errorf("MAX_BODY_SIZE=%q yielded %d, want %d", value, got, 1<<20)
		}
	}

	t.Setenv("MAX_BODY_SIZE", "4096")
	if got := MaxBodySize(); got != 4096 {
		t.Errorf("MAX_BODY_SIZE=4096 yielded %d, want 4096", got)
	}
}
