package config

import (
	"os"
	"strconv"
)

const (
	defaultKafkaBroker   = "localhost:9092"
	defaultListenAddr    = ":8080"
	defaultMaxBodySize   = 1 << 20 // 1 MB
	defaultQueueCapacity = 10000
	defaultWorkerCount   = 4
)

type Config struct {
	KafkaBroker   string
	ListenAddr    string
	QueueCapacity int
	WorkerCount   int
}

func Load() Config {
	return Config{
		KafkaBroker:   stringValue("KAFKA_BROKER", defaultKafkaBroker),
		ListenAddr:    stringValue("LISTEN_ADDR", defaultListenAddr),
		QueueCapacity: positiveInt("INGEST_QUEUE_CAPACITY", defaultQueueCapacity),
		WorkerCount:   positiveInt("INGEST_WORKERS", defaultWorkerCount),
	}
}

// MaxBodySize reads the limit at request time, as the ingestion endpoint has
// always done. Unset or invalid limits fall back to the default.
func MaxBodySize() int64 {
	n, err := strconv.ParseInt(os.Getenv("MAX_BODY_SIZE"), 10, 64)
	if err != nil || n <= 0 {
		return defaultMaxBodySize
	}
	return n
}

func positiveInt(name string, fallback int) int {
	n, err := strconv.Atoi(os.Getenv(name))
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func stringValue(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
