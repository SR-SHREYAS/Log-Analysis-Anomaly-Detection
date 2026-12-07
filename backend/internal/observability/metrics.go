package observability

import (
	"net/http"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	logsIngested          *prometheus.CounterVec
	ingestionLatency      *prometheus.HistogramVec
	logsDLQTotal          *prometheus.CounterVec
	dlqWriteFailuresTotal *prometheus.CounterVec
	handler               http.Handler
	keyAuth               *prometheus.CounterVec
	ingest                *prometheus.CounterVec
}

func New(registerer prometheus.Registerer, gatherer prometheus.Gatherer) *Metrics {
	m := &Metrics{
		keyAuth: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "api_key_authentication_total", Help: "Ingestion API key authentication outcomes"}, []string{"outcome"}),
		ingest:  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ingestion_requests_total", Help: "Ingestion request outcomes by HTTP status"}, []string{"status"}),
		logsIngested: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "logs_ingested_total",
				Help: "Total number of logs received by the ingestion service",
			},
			[]string{"service", "level"},
		),
		ingestionLatency: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "ingestion_duration_seconds",
				Help:    "Time taken to process and send log to Kafka",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"status"},
		),
		logsDLQTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "logs_dlq_total",
				Help: "Total number of logs sent to the Dead Letter Queue (DLQ)",
			},
			[]string{"service", "reason"},
		),
		dlqWriteFailuresTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "dlq_write_failures_total",
				Help: "Total number of failed attempts to write to the Dead Letter Queue (DLQ)",
			},
			[]string{"service"},
		),
	}
	registerer.MustRegister(m.logsIngested, m.ingestionLatency, m.logsDLQTotal, m.dlqWriteFailuresTotal, m.keyAuth, m.ingest)
	m.handler = promhttp.InstrumentMetricHandler(registerer, promhttp.HandlerFor(gatherer, promhttp.HandlerOpts{}))
	return m
}

func (m *Metrics) Handler() http.Handler {
	return m.handler
}

func (m *Metrics) ObserveWrite(status string, seconds float64) {
	m.ingestionLatency.WithLabelValues(status).Observe(seconds)
}

func (m *Metrics) LogIngested(service, level string) {
	m.logsIngested.WithLabelValues(service, level).Inc()
}

func (m *Metrics) DLQWriteFailed(service string) {
	m.dlqWriteFailuresTotal.WithLabelValues(service).Inc()
}

func (m *Metrics) LogSentToDLQ(service string) {
	m.logsDLQTotal.WithLabelValues(service, "retry_exhaustion").Inc()
}

func (m *Metrics) KeyAuthOutcome(outcome string) { m.keyAuth.WithLabelValues(outcome).Inc() }
func (m *Metrics) IngestOutcome(status int)      { m.ingest.WithLabelValues(strconv.Itoa(status)).Inc() }
