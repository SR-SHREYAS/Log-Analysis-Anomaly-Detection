package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

const maxJSONBody = 8 * 1024

func decodeAuthJSON(c *gin.Context, fields map[string]*string) bool {
	return decodeStringJSON(c, fields, nil)
}

// decodeStringJSON consumes recognized fields from the supplied maps. Remaining
// optional fields indicate which values were absent from a partial update.
func decodeStringJSON(c *gin.Context, required, optional map[string]*string) bool {
	contentType := c.Request.Header.Values("Content-Type")
	if len(contentType) != 1 {
		return false
	}
	media, params, err := mime.ParseMediaType(contentType[0])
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
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		target := required[name]
		if target == nil {
			target = optional[name]
		}
		if err != nil || !ok || target == nil {
			return false
		}
		var raw json.RawMessage
		var value *string
		if decoder.Decode(&raw) != nil || json.Unmarshal(raw, &value) != nil || value == nil || !validSurrogates(raw) {
			return false
		}
		*target = *value
		delete(required, name)
		delete(optional, name)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(required) != 0 {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF
}

// encoding/json replaces lone surrogate escapes with U+FFFD. Reject them
// before accepting a password so the decoded credential remains unambiguous.
func validSurrogates(raw []byte) bool {
	for i := 1; i < len(raw)-1; i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		value, _ := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		i += 4
		switch {
		case value >= 0xdc00 && value <= 0xdfff:
			return false
		case value >= 0xd800 && value <= 0xdbff:
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, _ := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}
