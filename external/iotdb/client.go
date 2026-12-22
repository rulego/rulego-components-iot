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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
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

// restClient is the shared connection resource for the Table and Tree REST
// APIs. It carries the endpoint, credentials and HTTP transport so that nodes
// borrowing it through ref:// use the owner's settings, and it caches the
// server timestamp precision, which is fixed for the lifetime of a cluster.
type restClient struct {
	baseURL  string
	username string
	password string
	client   *http.Client

	precisionMu sync.Mutex
	precision   string
}

// apiError is an IoTDB status code returned by the REST service.
type apiError struct {
	httpStatus int
	code       int64
	message    string
}

func (e *apiError) Error() string {
	switch {
	case e.httpStatus != 0 && e.message != "":
		return fmt.Sprintf("iotdb: HTTP %d, error %d: %s", e.httpStatus, e.code, e.message)
	case e.httpStatus != 0:
		return fmt.Sprintf("iotdb: HTTP %d, error %d", e.httpStatus, e.code)
	default:
		return fmt.Sprintf("iotdb: error %d: %s", e.code, e.message)
	}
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
			return nil, &apiError{code: code, message: responseMessage(result)}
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
				return &apiError{httpStatus: status, code: code, message: responseMessage(result)}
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

// serverPrecision returns the server timestamp_precision. It first reads
// SHOW VARIABLES; accounts without the SYSTEM privilege fall back to the
// magnitude of now(). Successful results are cached on the shared client.
func (c *restClient) serverPrecision(ctx context.Context, model string) (string, error) {
	c.precisionMu.Lock()
	defer c.precisionMu.Unlock()
	if c.precision != "" {
		return c.precision, nil
	}
	precision, err := c.precisionFromVariables(ctx, model)
	if err != nil {
		var fallbackErr error
		precision, fallbackErr = c.precisionFromNow(ctx)
		if fallbackErr != nil {
			return "", fmt.Errorf("SHOW VARIABLES: %v; now(): %v", err, fallbackErr)
		}
	}
	c.precision = precision
	return precision, nil
}

func (c *restClient) precisionFromVariables(ctx context.Context, model string) (string, error) {
	var (
		response map[string]interface{}
		columns  []string
		rows     []map[string]interface{}
		err      error
	)
	if model == modelTree {
		response, err = c.post(ctx, pathTreeQuery, map[string]interface{}{"sql": "SHOW VARIABLES"}, false)
		if err == nil {
			columns, rows, err = decodeColumnarRows(response)
		}
	} else {
		response, err = c.post(ctx, pathTableQuery, map[string]interface{}{"sql": "SHOW VARIABLES"}, false)
		if err == nil {
			columns, rows, err = decodeTableRows(response)
		}
	}
	if err != nil {
		return "", err
	}
	nameIndex := findColumn(columns, "Variable")
	valueIndex := findColumn(columns, "Value")
	if nameIndex < 0 || valueIndex < 0 {
		return "", fmt.Errorf("response is missing Variable or Value")
	}
	for _, row := range rows {
		name, _ := row[columns[nameIndex]].(string)
		if !strings.EqualFold(name, "TimestampPrecision") && !strings.EqualFold(name, "timestamp_precision") {
			continue
		}
		value, _ := row[columns[valueIndex]].(string)
		if strings.TrimSpace(value) == "" {
			return "", fmt.Errorf("empty TimestampPrecision")
		}
		precision, err := normalizeTimestampPrecision(value)
		if err != nil {
			return "", fmt.Errorf("unexpected TimestampPrecision %q", value)
		}
		return precision, nil
	}
	return "", fmt.Errorf("TimestampPrecision is not listed")
}

// precisionFromNow infers the precision from the magnitude of now(), which
// does not require the SYSTEM privilege. information_schema.databases is
// always visible and always contains at least information_schema itself.
func (c *restClient) precisionFromNow(ctx context.Context) (string, error) {
	response, err := c.post(ctx, pathTableQuery, map[string]interface{}{
		"database": "information_schema",
		"sql":      "SELECT CAST(now() AS INT64) AS now_value FROM information_schema.databases LIMIT 1",
	}, false)
	if err != nil {
		return "", err
	}
	columns, rows, err := decodeTableRows(response)
	if err != nil {
		return "", err
	}
	if len(columns) != 1 || len(rows) != 1 {
		return "", fmt.Errorf("unexpected now() result shape")
	}
	value, ok := rows[0][columns[0]].(int64)
	if !ok {
		return "", fmt.Errorf("unexpected now() value %v", rows[0][columns[0]])
	}
	return precisionFromMagnitude(value, time.Now())
}

// precisionFromMagnitude compares a server epoch value with the local clock.
// Adjacent units differ by a factor of 1000, so the ratio identifies the unit
// even with a large clock skew between the server and this host.
func precisionFromMagnitude(value int64, now time.Time) (string, error) {
	ms := now.UnixMilli()
	if value <= 0 || ms <= 0 {
		return "", fmt.Errorf("unexpected now() value %d", value)
	}
	ratio := float64(value) / float64(ms)
	switch {
	case ratio > 0.03 && ratio < 30:
		return precisionMS, nil
	case ratio >= 30 && ratio < 30000:
		return precisionUS, nil
	case ratio >= 30000 && ratio < 30000000:
		return precisionNS, nil
	default:
		return "", fmt.Errorf("cannot infer timestamp precision from now() value %d", value)
	}
}

// isSchemaError reports whether a write failure may be caused by stale cached
// schema: IoTDB 5xx schema-engine codes and 614/615/616/617 validation codes.
func isSchemaError(err error) bool {
	var api *apiError
	if !errors.As(err, &api) {
		return false
	}
	return (api.code >= 500 && api.code < 600) ||
		api.code == 614 ||
		api.code == 615 ||
		api.code == 616 ||
		api.code == 617
}
