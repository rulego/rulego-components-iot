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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQueryNodeTable(t *testing.T) {
	requests := make(chan map[string]interface{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != pathTableQuery {
			http.NotFound(w, r)
			return
		}
		request, err := readRequestObject(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		requests <- request
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"column_names": []string{"time", "count", "note"},
			"data_types":   []string{"TIMESTAMP", "INT64", "STRING"},
			"values":       []interface{}{[]interface{}{int64(1767225600000), int64(9007199254740991), "ok"}},
		})
	}))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&QueryNode{})
	node, err := test.CreateAndInitNode("x/iotdbQuery", types.Configuration{
		"model":    modelTable,
		"server":   server.URL,
		"username": "root",
		"password": "root",
		"db":       "factory",
		"rowLimit": 50,
		"query":    "SELECT time, count, note FROM t WHERE device_id = ${metadata.id} AND count > ${msg.limit} LIMIT ${msg.limit}",
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()
	assert.True(t, node.(*QueryNode).queryHasVar)

	result := sendNodeMsg(t, node, `{"limit":10}`, map[string]string{"id": "dev-1"})
	requireSuccess(t, result)

	select {
	case request := <-requests:
		assert.Equal(t, "factory", request["database"])
		assert.Equal(t, float64(50), request["row_limit"])
		assert.Equal(t, "SELECT time, count, note FROM t WHERE device_id = 'dev-1' AND count > 10 LIMIT 10", request["sql"])
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for table query request")
	}

	output := decodeQueryOutput(t, result.msg.GetData())
	assert.Equal(t, []string{"time", "count", "note"}, output.Columns)
	require.Len(t, output.Rows, 1)
	assert.Equal(t, json.Number("1767225600000"), output.Rows[0]["time"])
	assert.Equal(t, json.Number("9007199254740991"), output.Rows[0]["count"])
	assert.Equal(t, "ok", output.Rows[0]["note"])
}

func TestQueryNodeTree(t *testing.T) {
	requests := make(chan map[string]interface{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != pathTreeQuery {
			http.NotFound(w, r)
			return
		}
		request, err := readRequestObject(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		requests <- request
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"expressions":  []string{"root.d1.voltage"},
			"column_names": nil,
			"data_types":   []string{"DOUBLE"},
			"timestamps":   []interface{}{int64(1767225600000)},
			"values":       []interface{}{[]interface{}{1.5}},
		})
	}))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&QueryNode{})
	node, err := test.CreateAndInitNode("x/iotdbQuery", types.Configuration{
		"model":    modelTree,
		"server":   server.URL,
		"username": "root",
		"password": "root",
		"query":    "SELECT voltage FROM root.d1 WHERE id = ${metadata.id}",
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	result := sendNodeMsg(t, node, `{}`, map[string]string{"id": "dev-1"})
	requireSuccess(t, result)

	select {
	case request := <-requests:
		assert.NotContains(t, request, "database")
		assert.NotContains(t, request, "row_limit")
		assert.Equal(t, "SELECT voltage FROM root.d1 WHERE id = 'dev-1'", request["sql"])
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for tree query request")
	}

	output := decodeQueryOutput(t, result.msg.GetData())
	assert.Equal(t, []string{"time", "root.d1.voltage"}, output.Columns)
	require.Len(t, output.Rows, 1)
	assert.Equal(t, json.Number("1767225600000"), output.Rows[0]["time"])
	assert.Equal(t, json.Number("1.5"), output.Rows[0]["root.d1.voltage"])
}

func TestQueryNodeFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"code": 700, "message": "bad query"})
	}))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&QueryNode{})
	node, err := test.CreateAndInitNode("x/iotdbQuery", types.Configuration{
		"model":    modelTable,
		"server":   server.URL,
		"username": "root",
		"password": "root",
		"db":       "factory",
		"query":    "SELECT 1",
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()
	assert.False(t, node.(*QueryNode).queryHasVar)

	result := sendNodeMsg(t, node, `{}`, nil)
	requireFailure(t, result, "bad query")
}

func TestQueryNodeInitValidation(t *testing.T) {
	registry := &types.SafeComponentSlice{}
	registry.Add(&QueryNode{})
	cases := []struct {
		name   string
		config types.Configuration
	}{
		{"table without db", types.Configuration{"model": modelTable, "query": "SELECT 1", "server": "http://127.0.0.1:18080"}},
		{"empty query", types.Configuration{"model": modelTable, "db": "d", "query": "  ", "server": "http://127.0.0.1:18080"}},
		{"invalid model", types.Configuration{"model": "document", "query": "SELECT 1", "server": "http://127.0.0.1:18080"}},
		{"negative row limit", types.Configuration{"model": modelTable, "db": "d", "query": "SELECT 1", "rowLimit": -1, "server": "http://127.0.0.1:18080"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := test.CreateAndInitNode("x/iotdbQuery", tc.config, registry)
			assert.Error(t, err)
		})
	}
}

type queryOutput struct {
	Columns []string
	Rows    []map[string]interface{}
}

func decodeQueryOutput(t *testing.T, data string) queryOutput {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewBufferString(data))
	decoder.UseNumber()
	var output queryOutput
	require.NoError(t, decoder.Decode(&output))
	return output
}

func TestQueryNodeEmptyResultShape(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"column_names": []string{"time", "voltage"},
			"data_types":   []string{"TIMESTAMP", "DOUBLE"},
			"values":       []interface{}{},
		})
	}))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&QueryNode{})
	node, err := test.CreateAndInitNode("x/iotdbQuery", types.Configuration{
		"model":    modelTable,
		"server":   server.URL,
		"username": "root",
		"password": "root",
		"db":       "factory",
		"query":    "SELECT time, voltage FROM t WHERE 1 = 0",
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	result := sendNodeMsg(t, node, `{}`, nil)
	requireSuccess(t, result)
	output := decodeQueryOutput(t, result.msg.GetData())
	assert.Equal(t, []string{"time", "voltage"}, output.Columns)
	assert.Empty(t, output.Rows)
	assert.True(t, strings.Contains(result.msg.GetData(), `"Rows":[]`))
}
