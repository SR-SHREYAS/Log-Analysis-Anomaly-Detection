package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

func decodeJSON(c *gin.Context, value any) bool {
	headers := c.Request.Header.Values("Content-Type")
	if len(headers) != 1 {
		return false
	}
	media, params, err := mime.ParseMediaType(headers[0])
	if err != nil || media != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return false
	}
	body := http.MaxBytesReader(c.Writer, c.Request.Body, maxJSONBody)
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil || !utf8.Valid(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	if !uniqueJSON(decoder, json.Delim('{')) {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value) == nil
}

func uniqueJSON(decoder *json.Decoder, container json.Delim) bool {
	seen := make(map[string]bool)
	for decoder.More() {
		if container == '{' {
			key, err := decoder.Token()
			if err != nil {
				return false
			}
			name, ok := key.(string)
			name = strings.ToLower(name)
			if !ok || seen[name] {
				return false
			}
			seen[name] = true
		}
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if nested, ok := token.(json.Delim); ok && !uniqueJSON(decoder, nested) {
			return false
		}
	}
	end, err := decoder.Token()
	return err == nil && ((container == '{' && end == json.Delim('}')) || (container == '[' && end == json.Delim(']')))
}
