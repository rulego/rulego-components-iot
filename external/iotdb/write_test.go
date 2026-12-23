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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rulego/rulego-components-iot/pkg/tsdb"
	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const describeTestTable = `{
	"column_names": ["ColumnName", "DataType", "Category"],
	"data_types": ["TEXT", "TEXT", "TEXT"],
	"values": [
		["time", "TIMESTAMP", "TIME"],
		["device_id", "STRING", "TAG"],
		["site", "STRING", "TAG"],
		["model", "STRING", "ATTRIBUTE"],
		["voltage", "DOUBLE", "FIELD"],
		["note", "STRING", "FIELD"]
	]
}`

func TestWriteNodeTableAcquisitionMapping(t *testing.T) {
	schema := mustJSONObject(t, describeTestTable)
	inserted := make(chan map[string]interface{}, 1)
	server := httptest.NewServer(withPrecision(precisionMS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathTableQuery:
			request, err := readRequestObject(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sql, _ := request["sql"].(string)
			if !strings.HasPrefix(sql, "DESCRIBE ") {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"code": 700, "message": "unexpected query"})
				return
			}
			writeJSON(w, http.StatusOK, schema)
		case pathTableInsertTablet:
			request, err := readRequestObject(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			inserted <- request
			writeJSON(w, http.StatusOK, map[string]interface{}{"code": 200, "message": "SUCCESS_STATUS"})
		default:
			http.NotFound(w, r)
		}
	})))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&WriteNode{})
	node, err := test.CreateAndInitNode("x/iotdbWrite", types.Configuration{
		"model":              modelTable,
		"server":             server.URL,
		"username":           "root",
		"password":           "root",
		"db":                 "factory",
		"timestampPrecision": precisionMS,
		"measurement":        "power_meter",
		"tags": []map[string]interface{}{
			{"key": "device_id", "value": "${metadata.deviceId}"},
			{"key": "site", "value": "${metadata.site}"},
		},
		"fields": []map[string]interface{}{
			{"key": "voltage", "source": "temperature"},
			{"key": "note", "source": "status"},
		},
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	input := `[{"name":"temperature","value":25.3,"timestamp":1767225600123456789},{"name":"status","value":"ok","timestamp":1767225600123456789}]`
	result := sendNodeMsg(t, node, input, map[string]string{
		"deviceId": "dev-1",
		"site":     "A",
	})
	requireSuccess(t, result)

	select {
	case payload := <-inserted:
		assert.Equal(t, "factory", payload["database"])
		assert.Equal(t, "power_meter", payload["table"])
		assert.Equal(t, []interface{}{float64(1767225600123)}, payload["timestamps"])
		assert.Equal(t, []interface{}{"device_id", "site", "note", "voltage"}, payload["column_names"])
		assert.Equal(t, []interface{}{"TAG", "TAG", "FIELD", "FIELD"}, payload["column_categories"])
		assert.Equal(t, []interface{}{"STRING", "STRING", "STRING", "DOUBLE"}, payload["data_types"])
		assert.Equal(t, []interface{}{
			[]interface{}{"dev-1", "A", "ok", 25.3},
		}, payload["values"])
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for table insertTablet request")
	}
}

func TestWriteNodeTreeAcquisitionMapping(t *testing.T) {
	devicesResponse := mustJSONObject(t, `{
		"expressions": null,
		"column_names": ["Device", "IsAligned", "Template", "TTL(ms)"],
		"data_types": null,
		"timestamps": null,
		"values": [["root.factory.beijing.dev1"], ["false"], [null], ["INF"]]
	}`)
	seriesResponse := mustJSONObject(t, `{
		"expressions": null,
		"column_names": ["Timeseries", "DataType"],
		"data_types": null,
		"timestamps": null,
		"values": [
			["root.factory.beijing.dev1.voltage", "root.factory.beijing.dev1.note"],
			["DOUBLE", "TEXT"]
		]
	}`)
	inserted := make(chan map[string]interface{}, 1)
	server := httptest.NewServer(withPrecision(precisionMS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathTreeQuery:
			request, err := readRequestObject(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sql, _ := request["sql"].(string)
			switch {
			case strings.HasPrefix(sql, "SHOW DEVICES "):
				writeJSON(w, http.StatusOK, devicesResponse)
			case strings.HasPrefix(sql, "SHOW TIMESERIES "):
				writeJSON(w, http.StatusOK, seriesResponse)
			default:
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"code": 700, "message": "unexpected query"})
			}
		case pathTreeInsertTablet:
			request, err := readRequestObject(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			inserted <- request
			writeJSON(w, http.StatusOK, map[string]interface{}{"code": 200, "message": "SUCCESS_STATUS"})
		default:
			http.NotFound(w, r)
		}
	})))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&WriteNode{})
	node, err := test.CreateAndInitNode("x/iotdbWrite", types.Configuration{
		"model":              modelTree,
		"server":             server.URL,
		"username":           "root",
		"password":           "root",
		"devicePath":         "root.factory.${tags.site}.${tags.device}",
		"timestampPrecision": precisionMS,
		"tags": []map[string]interface{}{
			{"key": "site", "value": "${metadata.site}"},
			{"key": "device", "value": "${metadata.device}"},
		},
		"fields": []map[string]interface{}{
			{"key": "voltage", "source": "temperature"},
			{"key": "note", "source": "status"},
		},
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	input := `[{"name":"temperature","value":25.3,"timestamp":1767225600123456789},{"name":"status","value":"ok","timestamp":1767225600123456789}]`
	result := sendNodeMsg(t, node, input, map[string]string{
		"site":   "beijing",
		"device": "dev1",
	})
	requireSuccess(t, result)

	select {
	case payload := <-inserted:
		assert.Equal(t, "root.`factory`.`beijing`.`dev1`", payload["device"])
		assert.Equal(t, []interface{}{"`note`", "`voltage`"}, payload["measurements"])
		assert.Equal(t, []interface{}{"TEXT", "DOUBLE"}, payload["data_types"])
		assert.Equal(t, []interface{}{float64(1767225600123)}, payload["timestamps"])
		assert.Equal(t, []interface{}{
			[]interface{}{"ok"},
			[]interface{}{25.3},
		}, payload["values"])
		assert.Equal(t, false, payload["is_aligned"])
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for tree insertTablet request")
	}
}

func TestWriteNodeTreePrimaryKeyRules(t *testing.T) {
	devicesResponse := mustJSONObject(t, `{
		"expressions": null,
		"column_names": ["Device", "IsAligned"],
		"data_types": null,
		"values": [["root.factory.dev1"], ["false"]]
	}`)
	seriesResponse := mustJSONObject(t, `{
		"expressions": null,
		"column_names": ["Timeseries", "DataType"],
		"data_types": null,
		"values": [
			["root.factory.dev1.voltage", "root.factory.dev1.note"],
			["DOUBLE", "TEXT"]
		]
	}`)
	var mu sync.Mutex
	var inserts []map[string]interface{}
	server := httptest.NewServer(withPrecision(precisionMS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathTreeQuery:
			request, err := readRequestObject(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sql, _ := request["sql"].(string)
			switch {
			case strings.HasPrefix(sql, "SHOW DEVICES "):
				writeJSON(w, http.StatusOK, devicesResponse)
			case strings.HasPrefix(sql, "SHOW TIMESERIES "):
				writeJSON(w, http.StatusOK, seriesResponse)
			default:
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"code": 700, "message": "unexpected query"})
			}
		case pathTreeInsertTablet:
			request, err := readRequestObject(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			inserts = append(inserts, request)
			mu.Unlock()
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
		"devicePath": "root.factory.${tags.device}",
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	// Different measurements of the same device share a timestamp and are
	// written as separate tablets.
	requireSuccess(t, sendNodeMsg(t, node, `[
		{"tags":{"device":"dev1"},"fields":{"voltage":1.5},"timestamp":1767225600000000000},
		{"tags":{"device":"dev1"},"fields":{"note":"ok"},"timestamp":1767225600000000000}
	]`, nil))
	mu.Lock()
	assert.Len(t, inserts, 2)
	mu.Unlock()

	// The same device, measurement and timestamp is a duplicate primary key.
	requireFailure(t, sendNodeMsg(t, node, `[
		{"tags":{"device":"dev1"},"fields":{"voltage":1.5},"timestamp":1767225600000000000},
		{"tags":{"device":"dev1"},"fields":{"voltage":2.5},"timestamp":1767225600000000000}
	]`, nil), "after conversion to ms precision")
	mu.Lock()
	assert.Len(t, inserts, 2)
	mu.Unlock()
}

func TestWriteNodeTableValidationErrors(t *testing.T) {
	schema := mustJSONObject(t, describeTestTable)
	inserted := make(chan struct{}, 1)
	server := httptest.NewServer(withPrecision(precisionMS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathTableQuery:
			writeJSON(w, http.StatusOK, schema)
		case pathTableInsertTablet:
			inserted <- struct{}{}
			writeJSON(w, http.StatusOK, map[string]interface{}{"code": 200, "message": "SUCCESS_STATUS"})
		default:
			http.NotFound(w, r)
		}
	})))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&WriteNode{})
	node, err := test.CreateAndInitNode("x/iotdbWrite", types.Configuration{
		"model":              modelTable,
		"server":             server.URL,
		"username":           "root",
		"password":           "root",
		"db":                 "factory",
		"timestampPrecision": precisionMS,
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	cases := []struct {
		name     string
		data     string
		contains string
	}{
		{
			name:     "missing tag",
			data:     `[{"measurement":"power_meter","fields":{"voltage":1.25},"timestamp":1767225600000000000}]`,
			contains: "missing TAG",
		},
		{
			name:     "unknown field",
			data:     `[{"measurement":"power_meter","tags":{"device_id":"d1","site":"A"},"fields":{"missing":1.25},"timestamp":1767225600000000000}]`,
			contains: "unknown FIELD",
		},
		{
			name:     "type mismatch",
			data:     `[{"measurement":"power_meter","tags":{"device_id":"d1","site":"A"},"fields":{"voltage":"not-a-number"},"timestamp":1767225600000000000}]`,
			contains: "invalid DOUBLE",
		},
		{
			name: "duplicate primary key after precision conversion",
			data: `[
				{"measurement":"power_meter","tags":{"device_id":"d1","site":"A"},"fields":{"voltage":1.0},"timestamp":1000000},
				{"measurement":"power_meter","tags":{"device_id":"d1","site":"A"},"fields":{"voltage":2.0},"timestamp":1500000}
			]`,
			contains: "after conversion to ms precision",
		},
		{
			name: "duplicate primary key with disjoint fields",
			data: `[
				{"measurement":"power_meter","tags":{"device_id":"d1","site":"A"},"fields":{"voltage":1.0},"timestamp":1767225600000000000},
				{"measurement":"power_meter","tags":{"device_id":"d1","site":"A"},"fields":{"note":"second"},"timestamp":1767225600000000000}
			]`,
			contains: "duplicate primary key",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := sendNodeMsg(t, node, tc.data, nil)
			requireFailure(t, result, tc.contains)
		})
	}
	assert.Len(t, inserted, 0)
}

func TestWriteNodeRoutesServerErrorsToFailure(t *testing.T) {
	schema := mustJSONObject(t, describeTestTable)
	server := httptest.NewServer(withPrecision(precisionMS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pathTableQuery:
			writeJSON(w, http.StatusOK, schema)
		case pathTableInsertTablet:
			writeJSON(w, http.StatusOK, map[string]interface{}{"code": 701, "message": "store failed"})
		default:
			http.NotFound(w, r)
		}
	})))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&WriteNode{})
	node, err := test.CreateAndInitNode("x/iotdbWrite", types.Configuration{
		"model":    modelTable,
		"server":   server.URL,
		"username": "root",
		"password": "root",
		"db":       "factory",
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	result := sendNodeMsg(t, node,
		`[{"measurement":"power_meter","tags":{"device_id":"d1","site":"A"},"fields":{"voltage":1.25},"timestamp":1767225600000000000}]`,
		nil)
	requireFailure(t, result, "store failed")
}

func TestWriteNodeInitValidation(t *testing.T) {
	registry := &types.SafeComponentSlice{}
	registry.Add(&WriteNode{})
	cases := []struct {
		name   string
		config types.Configuration
	}{
		{"table without db", types.Configuration{"model": modelTable, "server": "http://127.0.0.1:18080"}},
		{"tree without devicePath", types.Configuration{"model": modelTree, "server": "http://127.0.0.1:18080"}},
		{"invalid precision", types.Configuration{"model": modelTable, "db": "d", "timestampPrecision": "s", "server": "http://127.0.0.1:18080"}},
		{"invalid model", types.Configuration{"model": "document", "server": "http://127.0.0.1:18080"}},
		{"empty password", types.Configuration{"model": modelTable, "db": "d", "password": "", "server": "http://127.0.0.1:18080"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := test.CreateAndInitNode("x/iotdbWrite", tc.config, registry)
			assert.Error(t, err)
		})
	}
}

func TestWriteNodeMapFlatRowsBatch(t *testing.T) {
	node := &WriteNode{Config: WriteConfig{
		Model: modelTable,
		AcquisitionMapping: tsdb.AcquisitionMapping{
			Measurement: "m",
			Tags:        []tsdb.TagPair{{Key: "site", Value: "${metadata.site}"}},
		},
	}}
	env := map[string]interface{}{"metadata": map[string]string{"site": "A"}}
	mapped, ok := node.mapData(`[
		{"voltage":1.1},
		{"voltage":2.2,"timestamp":1767225600000000000},
		{"voltage":3.3}
	]`, env)
	require.True(t, ok)

	var points []tsdb.SeriesPoint
	require.NoError(t, json.Unmarshal([]byte(mapped), &points))
	require.Len(t, points, 3)
	assert.Zero(t, points[0].Timestamp)
	assert.Equal(t, int64(1767225600000000000), points[1].Timestamp)
	assert.Zero(t, points[2].Timestamp)
	assert.Equal(t, "m", points[0].Measurement)
	assert.Equal(t, map[string]string{"site": "A"}, points[0].Tags)
	assert.Equal(t, 1.1, points[0].Fields["voltage"])
	assert.NotContains(t, points[1].Fields, "timestamp")
}

func TestWriteNodeMapFlatRowsFallbacks(t *testing.T) {
	t.Run("timestamp field mapping", func(t *testing.T) {
		node := &WriteNode{Config: WriteConfig{
			Model: modelTable,
			AcquisitionMapping: tsdb.AcquisitionMapping{
				Measurement: "m",
				Fields:      []tsdb.FieldPair{{Key: "ts", Source: "timestamp"}},
			},
		}}
		mapped, ok := node.mapData(`[{"voltage":1.1}]`, nil)
		assert.False(t, ok)
		assert.Equal(t, `[{"voltage":1.1}]`, mapped)
	})

	t.Run("non-numeric timestamp", func(t *testing.T) {
		node := &WriteNode{Config: WriteConfig{
			Model:              modelTable,
			AcquisitionMapping: tsdb.AcquisitionMapping{Measurement: "m"},
		}}
		mapped, ok := node.mapData(`[{"voltage":1.1,"timestamp":"not-a-number"}]`, nil)
		require.True(t, ok)
		var points []tsdb.SeriesPoint
		require.NoError(t, json.Unmarshal([]byte(mapped), &points))
		require.Len(t, points, 1)
		assert.Zero(t, points[0].Timestamp)
		assert.Equal(t, "not-a-number", points[0].Fields["timestamp"])
	})

	t.Run("mixed SeriesPoint row", func(t *testing.T) {
		node := &WriteNode{Config: WriteConfig{
			Model:              modelTable,
			AcquisitionMapping: tsdb.AcquisitionMapping{Measurement: "m"},
		}}
		mapped, ok := node.mapData(`[
			{"voltage":1.1},
			{"measurement":"other","fields":{"voltage":2.2}}
		]`, nil)
		require.True(t, ok)
		var points []tsdb.SeriesPoint
		require.NoError(t, json.Unmarshal([]byte(mapped), &points))
		require.Len(t, points, 1)
		assert.Equal(t, 1.1, points[0].Fields["voltage"])
	})
}
