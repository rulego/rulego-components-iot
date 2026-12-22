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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tableMock serves DESCRIBE and insertTablet for the table model and records
// the requests it receives.
type tableMock struct {
	mu        sync.Mutex
	describe  atomic.Int32
	schema    func() string
	inserts   []map[string]interface{}
	failNext  atomic.Int32
	failCode  int
	precision string
}

func (m *tableMock) server(t *testing.T) *httptest.Server {
	precision := m.precision
	if precision == "" {
		precision = precisionMS
	}
	return httptest.NewServer(withPrecision(precision, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, err := readRequestObject(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case pathTableQuery:
			sql, _ := request["sql"].(string)
			if !strings.HasPrefix(sql, "DESCRIBE ") {
				writeJSON(w, http.StatusOK, map[string]interface{}{"code": 700, "message": "unexpected query " + sql})
				return
			}
			m.describe.Add(1)
			writeJSON(w, http.StatusOK, mustJSONObject(t, m.schema()))
		case pathTableInsertTablet:
			if m.failNext.Load() > 0 {
				m.failNext.Add(-1)
				writeJSON(w, http.StatusOK, map[string]interface{}{"code": m.failCode, "message": "schema changed"})
				return
			}
			m.mu.Lock()
			m.inserts = append(m.inserts, request)
			m.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]interface{}{"code": 200, "message": "SUCCESS_STATUS"})
		default:
			http.NotFound(w, r)
		}
	})))
}

func (m *tableMock) lastInsert(t *testing.T) map[string]interface{} {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	require.NotEmpty(t, m.inserts)
	return m.inserts[len(m.inserts)-1]
}

func newTableWriteNode(t *testing.T, url string, extra types.Configuration) types.Node {
	t.Helper()
	configuration := types.Configuration{
		"model":    modelTable,
		"server":   url,
		"username": "root",
		"password": "root",
		"db":       "factory",
	}
	for key, value := range extra {
		configuration[key] = value
	}
	registry := &types.SafeComponentSlice{}
	registry.Add(&WriteNode{})
	node, err := test.CreateAndInitNode("x/iotdbWrite", configuration, registry)
	require.NoError(t, err)
	t.Cleanup(node.Destroy)
	return node
}

const camelCaseTable = `{
	"column_names": ["ColumnName", "DataType", "Category"],
	"values": [
		["time", "TIMESTAMP", "TIME"],
		["deviceid", "STRING", "TAG"],
		["voltage", "DOUBLE", "FIELD"]
	]
}`

func TestWriteNodeTableNamesAreCaseInsensitive(t *testing.T) {
	mock := &tableMock{schema: func() string { return camelCaseTable }}
	server := mock.server(t)
	defer server.Close()
	node := newTableWriteNode(t, server.URL, nil)

	requireSuccess(t, sendNodeMsg(t, node,
		`[{"measurement":"PowerMeter","tags":{"deviceId":"m1"},"fields":{"Voltage":220.5},"timestamp":1767225600000000000}]`, nil))
	payload := mock.lastInsert(t)
	assert.Equal(t, "powermeter", payload["table"])
	assert.Equal(t, []interface{}{"deviceid", "voltage"}, payload["column_names"])
	assert.Equal(t, []interface{}{[]interface{}{"m1", 220.5}}, payload["values"])

	requireFailure(t, sendNodeMsg(t, node,
		`[{"measurement":"powermeter","tags":{"deviceId":"m1","DEVICEID":"m2"},"fields":{"voltage":1},"timestamp":1767225600000000000}]`, nil),
		"refer to the same column")
	requireFailure(t, sendNodeMsg(t, node,
		`[{"measurement":"powermeter","tags":{"deviceId":"m1"},"fields":{"voltage":1,"VOLTAGE":2},"timestamp":1767225600000000000}]`, nil),
		"refer to the same column")
}

func TestWriteNodeSchemaCache(t *testing.T) {
	var withCurrent atomic.Bool
	mock := &tableMock{failCode: 507, schema: func() string {
		if withCurrent.Load() {
			return `{"column_names":["ColumnName","DataType","Category"],"values":[["time","TIMESTAMP","TIME"],["deviceid","STRING","TAG"],["voltage","DOUBLE","FIELD"],["current","DOUBLE","FIELD"]]}`
		}
		return camelCaseTable
	}}
	server := mock.server(t)
	defer server.Close()
	node := newTableWriteNode(t, server.URL, nil)

	for i := 0; i < 3; i++ {
		point := fmt.Sprintf(`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"voltage":1},"timestamp":%d}]`, 1767225600000000000+int64(i)*1000000000)
		requireSuccess(t, sendNodeMsg(t, node, point, nil))
	}
	assert.Equal(t, int32(1), mock.describe.Load(), "DESCRIBE must be cached between messages")

	// A column added after caching is found by refreshing the schema once.
	withCurrent.Store(true)
	requireSuccess(t, sendNodeMsg(t, node,
		`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"current":2},"timestamp":1767225601000000000}]`, nil))
	assert.Equal(t, int32(2), mock.describe.Load())

	// A schema-class server error invalidates the cached schema and retries once.
	mock.failNext.Store(1)
	requireSuccess(t, sendNodeMsg(t, node,
		`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"current":3},"timestamp":1767225602000000000}]`, nil))
	assert.Equal(t, int32(3), mock.describe.Load())

	// Without cached schema there is nothing to refresh: the error is returned.
	disabled := newTableWriteNode(t, server.URL, types.Configuration{"schemaCacheTtlMs": -1})
	mock.failNext.Store(1)
	requireFailure(t, sendNodeMsg(t, disabled,
		`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"current":4},"timestamp":1767225603000000000}]`, nil), "error 507")
	requireSuccess(t, sendNodeMsg(t, disabled,
		`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"current":4},"timestamp":1767225603000000000}]`, nil))
	assert.Equal(t, int32(5), mock.describe.Load(), "a disabled cache describes on every message")

	node.Destroy()
	assert.Empty(t, node.(*WriteNode).schemas.entries, "Destroy releases the schema cache")
}

func TestWriteNodeSchemaCacheRefreshesOnColumnValidationCodes(t *testing.T) {
	for _, code := range []int{614, 616, 617} {
		t.Run(fmt.Sprintf("error_%d", code), func(t *testing.T) {
			mock := &tableMock{
				failCode: code,
				schema:   func() string { return camelCaseTable },
			}
			server := mock.server(t)
			defer server.Close()
			node := newTableWriteNode(t, server.URL, nil)

			// The first message loads and caches the table schema.
			requireSuccess(t, sendNodeMsg(t, node,
				`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"voltage":1},"timestamp":1767225600000000000}]`, nil))
			mock.failNext.Store(1)

			// A cached write that fails with a column validation code refreshes
			// the schema once and retries the same rows.
			requireSuccess(t, sendNodeMsg(t, node,
				`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"voltage":2},"timestamp":1767225601000000000}]`, nil))
			assert.Equal(t, int32(2), mock.describe.Load())
			mock.mu.Lock()
			assert.Len(t, mock.inserts, 2)
			mock.mu.Unlock()
		})
	}
}

func TestWriteNodeConcurrentMessagesShareCache(t *testing.T) {
	mock := &tableMock{schema: func() string { return camelCaseTable }}
	server := mock.server(t)
	defer server.Close()
	node := newTableWriteNode(t, server.URL, nil)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			requireSuccess(t, sendNodeMsg(t, node, `[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"voltage":1}}]`, nil))
		}()
	}
	wg.Wait()
	mock.mu.Lock()
	defer mock.mu.Unlock()
	seen := make(map[float64]struct{})
	for _, insert := range mock.inserts {
		for _, ts := range insert["timestamps"].([]interface{}) {
			seen[ts.(float64)] = struct{}{}
		}
	}
	assert.Len(t, seen, 8, "rows without a timestamp get unique write times")
}

func TestWriteNodeTimestampPrecision(t *testing.T) {
	mock := &tableMock{precision: precisionUS, schema: func() string { return camelCaseTable }}
	server := mock.server(t)
	defer server.Close()

	auto := newTableWriteNode(t, server.URL, nil)
	requireSuccess(t, sendNodeMsg(t, auto,
		`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"voltage":1},"timestamp":1767225600123456789}]`, nil))
	assert.Equal(t, []interface{}{float64(1767225600123456)}, mock.lastInsert(t)["timestamps"])

	explicit := newTableWriteNode(t, server.URL, types.Configuration{"timestampPrecision": "ms"})
	requireFailure(t, sendNodeMsg(t, explicit,
		`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"voltage":1},"timestamp":1767225600123456789}]`, nil),
		`timestampPrecision "ms" does not match the server timestamp_precision "us"`)
}

func TestWriteNodeAssignsTimesToRowsWithoutTimestamp(t *testing.T) {
	mock := &tableMock{schema: func() string { return camelCaseTable }}
	server := mock.server(t)
	defer server.Close()
	node := newTableWriteNode(t, server.URL, types.Configuration{
		"measurement": "powermeter",
		"tags":        []map[string]interface{}{{"key": "deviceId", "value": "w"}},
	})

	requireSuccess(t, sendNodeMsg(t, node, `[{"voltage":1.1},{"voltage":1.2},{"voltage":1.3,"window_id":7}]`, nil))
	times := mock.lastInsert(t)["timestamps"].([]interface{})
	require.Len(t, times, 3)
	assert.Less(t, times[0].(float64), times[1].(float64))
	assert.Less(t, times[1].(float64), times[2].(float64))

	requireSuccess(t, sendNodeMsg(t, node, `[{"voltage":2.1,"timestamp":1767225600000000000},{"voltage":2.2,"timestamp":1767225601000000000}]`, nil))
	assert.Equal(t, []interface{}{float64(1767225600000), float64(1767225601000)}, mock.lastInsert(t)["timestamps"])
}

func TestWriteNodeTreeSeriesPointWithoutMeasurement(t *testing.T) {
	var inserted atomic.Value
	server := httptest.NewServer(withPrecision(precisionMS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, _ := readRequestObject(r)
		switch r.URL.Path {
		case pathTreeQuery:
			sql, _ := request["sql"].(string)
			if strings.HasPrefix(sql, "SHOW DEVICES ") {
				writeJSON(w, http.StatusOK, mustJSONObject(t, `{"column_names":["Device","IsAligned"],"values":[["root.f.d2"],["false"]]}`))
				return
			}
			writeJSON(w, http.StatusOK, mustJSONObject(t, `{"column_names":["Timeseries","DataType"],"values":[["root.f.d2.voltage"],["DOUBLE"]]}`))
		case pathTreeInsertTablet:
			inserted.Store(request)
			writeJSON(w, http.StatusOK, map[string]interface{}{"code": 200, "message": "SUCCESS_STATUS"})
		default:
			http.NotFound(w, r)
		}
	})))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&WriteNode{})
	node, err := test.CreateAndInitNode("x/iotdbWrite", types.Configuration{
		"model":      modelTree,
		"server":     server.URL,
		"username":   "root",
		"password":   "root",
		"devicePath": "root.f.${tags.device}",
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	requireSuccess(t, sendNodeMsg(t, node, `[{"tags":{"device":"d2"},"fields":{"voltage":5.5},"timestamp":1767225605000000000}]`, nil))
	payload := inserted.Load().(map[string]interface{})
	assert.Equal(t, "root.`f`.`d2`", payload["device"])
	assert.Equal(t, []interface{}{[]interface{}{5.5}}, payload["values"])
}

func TestWriteNodeRefServerSkipsLocalCredentials(t *testing.T) {
	registry := &types.SafeComponentSlice{}
	registry.Add(&WriteNode{})
	_, err := test.CreateAndInitNode("x/iotdbWrite", types.Configuration{
		"model":    modelTable,
		"server":   "ref://shared_iotdb",
		"password": "",
		"db":       "factory",
	}, registry)
	assert.NoError(t, err)
}
