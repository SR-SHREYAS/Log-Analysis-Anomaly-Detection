package dto

import "time"

type ServiceStatistics struct {
	Service    string     `json:"service"`
	Total      int64      `json:"total_logs"`
	Errors     int64      `json:"error_logs"`
	Anomalies  int64      `json:"anomaly_count"`
	ErrorRate  float64    `json:"error_rate"`
	LastSeenAt *time.Time `json:"last_seen_at"`
}

type ServiceStatisticsList struct {
	Services []ServiceStatistics `json:"services"`
}

type Summary struct {
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	Total       int64     `json:"total_logs"`
	Errors      int64     `json:"error_logs"`
	Critical    int64     `json:"critical_logs"`
	Anomalies   int64     `json:"anomaly_count"`
	Services    int64     `json:"service_count"`
	ErrorRate   float64   `json:"error_rate"`
	AnomalyRate float64   `json:"anomaly_rate"`
}

type TimelinePoint struct {
	Timestamp time.Time `json:"timestamp"`
	Total     int64     `json:"total_logs"`
	Errors    int64     `json:"error_logs"`
	Anomalies int64     `json:"anomalies"`
}

type Timeline struct {
	BucketSeconds int64           `json:"bucket_seconds"`
	Points        []TimelinePoint `json:"points"`
}

type SeverityCount struct {
	Level string `json:"level"`
	Count int64  `json:"count"`
}

type Severity struct {
	Levels []SeverityCount `json:"levels"`
}

type AnomalyAnalytics struct {
	From         time.Time           `json:"from"`
	To           time.Time           `json:"to"`
	AnomalyCount int64               `json:"anomaly_count"`
	Services     []ServiceStatistics `json:"services"`
	Recent       []DashboardLog      `json:"recent"`
}
