package config

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"time"
)

type Webmorph struct {
	OllamaEnabled bool
	OllamaHost    string
	IntentModel   string
	IntentTimeout time.Duration
	TabletColumns int
}

var ollamaModel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$`)

func LoadWebmorph() (Webmorph, error) {
	enabled, err := strconv.ParseBool(stringValue("WEBMORPH_LLM_ENABLED", "false"))
	if err != nil {
		return Webmorph{}, errors.New("WEBMORPH_LLM_ENABLED must be a boolean")
	}
	timeout, err := durationValue("WEBMORPH_INTENT_TIMEOUT", 2*time.Second)
	if err != nil || timeout > 10*time.Second {
		return Webmorph{}, errors.New("WEBMORPH_INTENT_TIMEOUT must be positive and at most 10s")
	}
	host := stringValue("OLLAMA_HOST", "http://localhost:11434")
	u, err := url.Parse(host)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return Webmorph{}, errors.New("OLLAMA_HOST must be an HTTP origin")
	}
	model := stringValue("WEBMORPH_INTENT_MODEL", "llama3.2:1b")
	if !ollamaModel.MatchString(model) {
		return Webmorph{}, errors.New("WEBMORPH_INTENT_MODEL is invalid")
	}
	columns, err := strconv.Atoi(stringValue("WEBMORPH_TABLET_COLUMNS", "6"))
	if err != nil || columns < 4 || columns > 8 {
		return Webmorph{}, errors.New("WEBMORPH_TABLET_COLUMNS must be between 4 and 8")
	}
	return Webmorph{enabled, u.Scheme + "://" + u.Host, model, timeout, columns}, nil
}
