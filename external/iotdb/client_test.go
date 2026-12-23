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
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeServerURL(t *testing.T) {
	valid := map[string]string{
		"http://127.0.0.1:18080":         "http://127.0.0.1:18080",
		"http://127.0.0.1:18080/":        "http://127.0.0.1:18080",
		"https://iotdb.example.com/api/": "https://iotdb.example.com/api",
	}
	for input, expected := range valid {
		got, err := normalizeServerURL(input)
		require.NoError(t, err, input)
		assert.Equal(t, expected, got)
	}
	for _, input := range []string{
		"",
		"localhost:18080",
		"ftp://localhost",
		"http://",
		"http://user:pass@localhost",
		"http://localhost?x=1",
		"http://localhost#fragment",
	} {
		_, err := normalizeServerURL(input)
		assert.Error(t, err, input)
	}
}

func TestRESTClientPostValidation(t *testing.T) {
	var authMutex sync.Mutex
	var authHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authMutex.Lock()
		authHeader = r.Header.Get("Authorization")
		authMutex.Unlock()
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/v2/query":
			assert.Equal(t, `{"sql":"SHOW VARIABLES"}`, string(body))
			_, _ = io.WriteString(w, `{"expressions":[],"values":[]}`)
		case "/write":
			assert.JSONEq(t, `{"sql":"CREATE DATABASE root.test"}`, string(body))
			_, _ = io.WriteString(w, `{"code":200,"message":"SUCCESS_STATUS"}`)
		case "/missing-code":
			_, _ = io.WriteString(w, `{"message":"missing"}`)
		case "/server-error":
			_, _ = io.WriteString(w, `{"code":701,"message":"bad request"}`)
		case "/http-error":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `<html>failed</html>`)
		case "/bad-json":
			_, _ = io.WriteString(w, `not JSON`)
		case "/bad-code":
			_, _ = io.WriteString(w, `{"code":true,"message":"bad code"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := newRESTClient(server.URL, "root", "secret", server.Client())
	require.NoError(t, err)
	ctx := context.Background()

	response, err := client.post(ctx, "/rest/v2/query", map[string]interface{}{"sql": "SHOW VARIABLES"}, false)
	require.NoError(t, err)
	assert.NotNil(t, response)
	authMutex.Lock()
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("root:secret")), authHeader)
	authMutex.Unlock()

	_, err = client.post(ctx, "/write", map[string]interface{}{"sql": "CREATE DATABASE root.test"}, true)
	require.NoError(t, err)

	_, err = client.post(ctx, "/missing-code", map[string]interface{}{}, true)
	assert.ErrorContains(t, err, "missing a success code")
	_, err = client.post(ctx, "/server-error", map[string]interface{}{}, true)
	assert.ErrorContains(t, err, "error 701")
	assert.ErrorContains(t, err, "bad request")
	_, err = client.post(ctx, "/http-error", map[string]interface{}{}, false)
	assert.ErrorContains(t, err, "HTTP 500")
	_, err = client.post(ctx, "/bad-json", map[string]interface{}{}, false)
	assert.ErrorContains(t, err, "invalid response")
	_, err = client.post(ctx, "/bad-code", map[string]interface{}{}, false)
	assert.ErrorContains(t, err, "invalid code")
	assert.False(t, strings.Contains(err.Error(), "secret"))
}

func TestIsSchemaError(t *testing.T) {
	for _, code := range []int64{500, 507, 599, 614, 615, 616, 617} {
		assert.True(t, isSchemaError(&apiError{code: code}), "code %d", code)
	}
	for _, code := range []int64{0, 200, 613, 618, 700, 701} {
		assert.False(t, isSchemaError(&apiError{code: code}), "code %d", code)
	}
	assert.False(t, isSchemaError(errors.New("not an IoTDB API error")))
}
