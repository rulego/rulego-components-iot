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
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/test"
	"github.com/stretchr/testify/require"
)

type nodeResult struct {
	msg      types.RuleMsg
	relation string
	err      error
}

func sendNodeMsg(t *testing.T, node types.Node, data string, metadata map[string]string) nodeResult {
	t.Helper()
	done := make(chan nodeResult, 1)
	test.NodeOnMsg(t, node, []test.Msg{{
		DataType: types.JSON,
		MsgType:  "TEST",
		Data:     data,
		MetaData: types.BuildMetadata(metadata),
	}}, func(msg types.RuleMsg, relation string, err error) {
		done <- nodeResult{msg: msg, relation: relation, err: err}
	})
	select {
	case result := <-done:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for node callback")
		return nodeResult{}
	}
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// withPrecision answers SHOW VARIABLES on both REST query paths with the given
// timestamp precision and forwards every other request to next.
func withPrecision(precision string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == pathTableQuery || r.URL.Path == pathTreeQuery {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var request map[string]interface{}
			_ = json.Unmarshal(body, &request)
			if sql, _ := request["sql"].(string); sql == "SHOW VARIABLES" {
				if r.URL.Path == pathTableQuery {
					writeJSON(w, http.StatusOK, map[string]interface{}{
						"column_names": []string{"Variable", "Value"},
						"data_types":   []string{"TEXT", "TEXT"},
						"values":       [][]string{{"ClusterName", "defaultCluster"}, {"TimestampPrecision", precision}},
					})
				} else {
					writeJSON(w, http.StatusOK, map[string]interface{}{
						"expressions":  nil,
						"column_names": []string{"Variable", "Value"},
						"data_types":   nil,
						"timestamps":   nil,
						"values":       [][]string{{"ClusterName", "TimestampPrecision"}, {"defaultCluster", precision}},
					})
				}
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		next.ServeHTTP(w, r)
	})
}

func readRequestObject(r *http.Request) (map[string]interface{}, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func requireSuccess(t *testing.T, result nodeResult) {
	t.Helper()
	require.NoError(t, result.err)
	require.Equal(t, types.Success, result.relation)
}

func requireFailure(t *testing.T, result nodeResult, contains string) {
	t.Helper()
	require.Error(t, result.err)
	require.Equal(t, types.Failure, result.relation)
	if contains != "" {
		require.Contains(t, result.err.Error(), contains)
	}
}
