package webmorph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

type Ollama struct {
	endpoint string
	model    string
	client   *http.Client
}

func NewOllama(host, model string, timeout time.Duration) *Ollama {
	return &Ollama{host + "/api/generate", model, &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type suggestion struct {
	Intent     Intent  `json:"intent"`
	Confidence float64 `json:"confidence"`
	Service    *string `json:"service"`
}

func (o *Ollama) Interpret(ctx context.Context, objective string) (suggestion, error) {
	var result suggestion
	query, _ := json.Marshal(struct {
		Model   string         `json:"model"`
		Prompt  string         `json:"prompt"`
		Format  string         `json:"format"`
		Stream  bool           `json:"stream"`
		Options map[string]int `json:"options"`
	}{o.model, "Classify the objective into one of SYSTEM_MONITORING, INCIDENT_INVESTIGATION, ANOMALY_ANALYSIS, PERFORMANCE_ANALYSIS, SERVICE_COMPARISON, LOG_EXPLORATION, REPORT_GENERATION. Return JSON with intent, confidence (0–1) and service (exact name explicitly stated or null). Objective: " + objective, "json", false, map[string]int{"num_predict": 96, "temperature": 0}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.endpoint, bytes.NewReader(query))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := o.client.Do(req)
	if err != nil {
		return result, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, errors.New("intent provider unavailable")
	}
	const maxResponse = 8192
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return result, errors.New("invalid provider response size")
	}
	var outer struct {
		Response string `json:"response"`
	}
	if json.Unmarshal(raw, &outer) != nil || len(outer.Response) > 1024 {
		return result, errors.New("invalid provider response")
	}
	decoder := json.NewDecoder(bytes.NewBufferString(outer.Response))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return result, errors.New("invalid structured intent")
	}
	fields := make(map[string]json.RawMessage, 3)
	for decoder.More() {
		token, err := decoder.Token()
		key, valid := token.(string)
		if err != nil || !valid || fields[key] != nil || (key != "intent" && key != "confidence" && key != "service") {
			return result, errors.New("invalid structured intent field")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return result, errors.New("invalid structured intent value")
		}
		fields[key] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return result, errors.New("invalid structured intent")
	}
	var decoded struct {
		Intent     Intent
		Confidence *float64
		Service    *string
	}
	if json.Unmarshal(fields["intent"], &decoded.Intent) != nil ||
		json.Unmarshal(fields["confidence"], &decoded.Confidence) != nil ||
		(fields["service"] != nil && json.Unmarshal(fields["service"], &decoded.Service) != nil) ||
		!decoded.Intent.Valid() ||
		decoded.Confidence == nil || *decoded.Confidence < 0 || *decoded.Confidence > 1 ||
		(decoded.Service != nil && !validText(*decoded.Service, 255)) {
		return result, errors.New("invalid structured intent")
	}
	return suggestion{decoded.Intent, *decoded.Confidence, decoded.Service}, nil
}
