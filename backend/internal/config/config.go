package config

import (
	"errors"
	"os"
	"regexp"
	"strconv"
	"time"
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

type Ingestion struct {
	Config
	KafkaTopic   string
	Oracle       Oracle
	KeyRate      RateLimit
	TouchSeconds int
}

var kafkaTopicName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,244}$`)

func LoadIngestion() (Ingestion, error) {
	oracle, err := LoadAPIOracle()
	if err != nil {
		return Ingestion{}, err
	}
	window, err := durationValue("INGEST_KEY_RATE_WINDOW", time.Minute)
	if err != nil {
		return Ingestion{}, err
	}
	topic := stringValue("KAFKA_LOG_TOPIC", "raw-logs")
	if !kafkaTopicName.MatchString(topic) {
		return Ingestion{}, errors.New("KAFKA_LOG_TOPIC must be a valid Kafka topic name of at most 245 characters")
	}
	return Ingestion{Config: Load(), KafkaTopic: topic, Oracle: oracle,
		KeyRate:      RateLimit{Attempts: positiveInt("INGEST_KEY_RATE_ATTEMPTS", 1200), Window: window},
		TouchSeconds: positiveInt("INGEST_KEY_TOUCH_SECONDS", 300)}, nil
}
