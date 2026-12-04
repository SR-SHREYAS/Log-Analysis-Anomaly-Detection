package observability

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	logsIngested          *prometheus.CounterVec
	ingestionLatency      *prometheus.HistogramVec
	logsDLQTotal          *prometheus.CounterVec
	dlqWriteFailuresTotal *prometheus.CounterVec
	handler               http.Handler
}

func New(registerer prometheus.Registerer, gatherer prometheus.Gatherer) *Metrics {
	m := &Metrics{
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
	registerer.MustRegister(m.logsIngested, m.ingestionLatency, m.logsDLQTotal, m.dlqWriteFailuresTotal)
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
