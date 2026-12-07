package service

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/google/uuid"
)

var bucketOptions = []int64{60, 300, 900, 3600, 14400, 86400}

const maximumBuckets = 400

func (s *Telemetry) Summary(ctx context.Context, org uuid.UUID, f model.LogFilter) (dto.Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.Summary(ctx, org, f)
}

func bucketBounds(from, to time.Time, width int64) (int64, int64) {
	first := int64(math.Floor(float64(from.Unix()) / float64(width)))
	last := int64(math.Floor(float64(to.Add(-time.Nanosecond).Unix()) / float64(width)))
	return first, last
}

func (s *Telemetry) Timeline(ctx context.Context, org uuid.UUID, f model.LogFilter, width int64) (dto.Timeline, error) {
	if width == 0 {
		for _, candidate := range bucketOptions {
			first, last := bucketBounds(*f.From, *f.To, candidate)
			if last-first+1 <= maximumBuckets {
				width = candidate
				break
			}
		}
	}
	if !slices.Contains(bucketOptions, width) {
		return dto.Timeline{}, auth.ErrValidation
	}
	first, last := bucketBounds(*f.From, *f.To, width)
	if last-first+1 > maximumBuckets {
		return dto.Timeline{}, auth.ErrValidation
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	found, err := s.repo.Timeline(ctx, org, f, width)
	if err != nil {
		return dto.Timeline{}, err
	}
	out := dto.Timeline{BucketSeconds: width, Points: make([]dto.TimelinePoint, 0, last-first+1)}
	for index := first; index <= last; index++ {
		point := found[index]
		point.Timestamp = time.Unix(index*width, 0).UTC()
		out.Points = append(out.Points, point)
	}
	return out, nil
}

func (s *Telemetry) Severity(ctx context.Context, org uuid.UUID, f model.LogFilter) (dto.Severity, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.Severity(ctx, org, f)
}

func (s *Telemetry) AnomalyAnalytics(ctx context.Context, org uuid.UUID, f model.LogFilter) (dto.AnomalyAnalytics, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	yes := true
	f.Anomaly = &yes
	summary, err := s.repo.Summary(ctx, org, f)
	if err != nil {
		return dto.AnomalyAnalytics{}, err
	}
	services, err := s.repo.Services(ctx, org, f, 50)
	if err != nil {
		return dto.AnomalyAnalytics{}, err
	}
	logs, err := s.repo.Logs(ctx, org, f, nil, uuid.Nil, 20, true)
	if err != nil {
		return dto.AnomalyAnalytics{}, err
	}
	return dto.AnomalyAnalytics{From: summary.From, To: summary.To, AnomalyCount: summary.Total, Services: services, Recent: publicLogs(logs)}, nil
}
