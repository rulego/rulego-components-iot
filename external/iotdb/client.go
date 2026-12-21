/*
 * Copyright 2026 The RuleGo Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package iotdb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	pathTableQuery        = "/rest/table/v1/query"
	pathTableNonQuery     = "/rest/table/v1/nonQuery"
	pathTableInsertTablet = "/rest/table/v1/insertTablet"
	pathTreeQuery         = "/rest/v2/query"
	pathTreeNonQuery      = "/rest/v2/nonQuery"
	pathTreeInsertTablet  = "/rest/v2/insertTablet"
	pathTreeInsertRecords = "/rest/v2/insertRecords"
)

const maxResponseBytes = 64 << 20

// restClient is the shared HTTP transport for the Table and Tree REST APIs.
type restClient struct {
	baseURL  string
	username string
	password string
	client   *http.Client
}

func normalizeServerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("iotdb: server URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("iotdb: invalid server URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("iotdb: server URL must use http or https")
	}
	if u.Host == "" {
		return "", fmt.Errorf("iotdb: server URL is missing host")
	}
	if u.User != nil {
		return "", fmt.Errorf("iotdb: server URL must not contain credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("iotdb: server URL must not contain a query or fragment")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Path = strings.TrimRight(u.Path, "/")
	return strings.TrimRight(u.String(), "/"), nil
}

func newRESTClient(server, username, password string, client *http.Client) (*restClient, error) {
	baseURL, err := normalizeServerURL(server)
	if err != nil {
		return nil, err
	}
	if username == "" {
		return nil, fmt.Errorf("iotdb: username is required")
	}
	if client == nil {
		return nil, fmt.Errorf("iotdb: HTTP client is not initialized")
	}
	return &restClient{
		baseURL:  baseURL,
		username: username,
		password: password,
		client:   client,
	}, nil
}

// post sends a JSON request and validates both the HTTP status and an optional
// IoTDB response code. Query success responses normally omit "code", while
// write/non-query success responses include it.
func (c *restClient) post(ctx context.Context, path string, payload interface{}, requireSuccessCode bool) (map[string]interface{}, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("iotdb: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("iotdb: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.username, c.password)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("iotdb: request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("iotdb: read response: %w", err)
	}
	if len(respBody) > maxResponseBytes {
		return nil, fmt.Errorf("iotdb: response exceeds %d bytes", maxResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, httpStatusError(resp.StatusCode, respBody)
	}

	result, err := decodeJSONObject(respBody)
	if err != nil {
		return nil, fmt.Errorf("iotdb: invalid response: %w", err)
	}

	codeValue, hasCode := result["code"]
	if hasCode {
		code, ok := jsonInteger(codeValue)
		if !ok {
			return nil, fmt.Errorf("iotdb: response contains an invalid code")
		}
		if code != 0 && code != 200 {
			return nil, fmt.Errorf("iotdb: error %d: %s", code, responseMessage(result))
		}
	} else if requireSuccessCode {
		return nil, fmt.Errorf("iotdb: response is missing a success code")
	}
	return result, nil
}

func httpStatusError(status int, body []byte) error {
	if result, err := decodeJSONObject(body); err == nil {
		if codeValue, ok := result["code"]; ok {
			if code, valid := jsonInteger(codeValue); valid {
				if message := responseMessage(result); message != "" {
					return fmt.Errorf("iotdb: HTTP %d, error %d: %s", status, code, message)
				}
				return fmt.Errorf("iotdb: HTTP %d, error %d", status, code)
			}
		}
		if message := responseMessage(result); message != "" {
			return fmt.Errorf("iotdb: HTTP %d: %s", status, message)
		}
	}
	detail := strings.Join(strings.Fields(string(body)), " ")
	if len(detail) > 256 {
		detail = detail[:256]
	}
	if detail == "" {
		return fmt.Errorf("iotdb: HTTP %d", status)
	}
	return fmt.Errorf("iotdb: HTTP %d: %s", status, detail)
}

func responseMessage(result map[string]interface{}) string {
	message, ok := result["message"]
	if !ok || message == nil {
		return ""
	}
	switch value := message.(type) {
	case string:
		return value
	default:
		return fmt.Sprintf("%v", value)
	}
}

func decodeJSONObject(body []byte) (map[string]interface{}, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, fmt.Errorf("empty response")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var result map[string]interface{}
	if err := decoder.Decode(&result); err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("response is not a JSON object")
	}
	return result, nil
}

func jsonInteger(value interface{}) (int64, bool) {
	switch v := value.(type) {
	case json.Number:
		n, err := strconv.ParseInt(v.String(), 10, 64)
		return n, err == nil
	case int:
		return int64(v), true
	case int64:
		return v, true
	case float64:
		if float64(int64(v)) != v {
			return 0, false
		}
		return int64(v), true
	default:
		return 0, false
	}
}
