package model

import "time"

type LogFilter struct {
	Query   string
	Service string
	Levels  []string
	Anomaly *bool
	Trace   string
	Host    string
	From    *time.Time
	To      *time.Time
}

type LogPosition struct {
	Timestamp *string `json:"timestamp"`
	ID        string  `json:"id"`
}
