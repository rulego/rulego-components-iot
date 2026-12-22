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

package tsdb

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const iotdbDescribeResponse = `{
	"column_names": ["ColumnName", "DataType", "Category"],
	"data_types": ["TEXT", "TEXT", "TEXT"],
	"values": [
		["time", "TIMESTAMP", "TIME"],
		["device_id", "STRING", "TAG"],
		["voltage", "DOUBLE", "FIELD"]
	]
}`

func TestNodeOnMsgIoTDB(t *testing.T) {
	inserted := make(chan map[string]interface{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/table/v1/query":
			body, _ := io.ReadAll(r.Body)
			var request map[string]interface{}
			_ = json.Unmarshal(body, &request)
			if request["sql"] == "SHOW VARIABLES" {
				_, _ = io.WriteString(w, `{"column_names":["Variable","Value"],"data_types":["TEXT","TEXT"],"values":[["TimestampPrecision","ms"]]}`)
				return
			}
			_, _ = io.WriteString(w, iotdbDescribeResponse)
		case "/rest/table/v1/insertTablet":
			body, _ := io.ReadAll(r.Body)
			var request map[string]interface{}
			if json.Unmarshal(body, &request) == nil {
				inserted <- request
			}
			_, _ = io.WriteString(w, `{"code":200,"message":"SUCCESS_STATUS"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&Node{})
	node, err := test.CreateAndInitNode("x/tsdbWrite", types.Configuration{
		"driver":      "iotdb",
		"model":       "table",
		"server":      server.URL,
		"username":    "root",
		"password":    "root",
		"db":          "factory",
		"measurement": "power_meter",
		"tags":        []map[string]interface{}{{"key": "device_id", "value": "dev-1"}},
		"fields":      []map[string]interface{}{{"key": "voltage", "source": "temperature"}},
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	done := make(chan struct{}, 1)
	test.NodeOnMsg(t, node, []test.Msg{{
		DataType: types.JSON,
		MsgType:  "TEST",
		Data:     `[{"name":"temperature","value":25.3,"timestamp":1767225600000000000}]`,
	}}, func(msg types.RuleMsg, relation string, err error) {
		assert.NoError(t, err)
		assert.Equal(t, types.Success, relation)
		done <- struct{}{}
	})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for generic IoTDB write")
	}
	select {
	case payload := <-inserted:
		assert.Equal(t, "factory", payload["database"])
		assert.Equal(t, "power_meter", payload["table"])
		assert.Equal(t, []interface{}{"device_id", "voltage"}, payload["column_names"])
		assert.Equal(t, []interface{}{float64(1767225600000)}, payload["timestamps"])
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for generic IoTDB insertTablet")
	}
}

func TestQueryNodeOnMsgIoTDB(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/rest/table/v1/query" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{
			"column_names": ["time", "voltage"],
			"data_types": ["TIMESTAMP", "DOUBLE"],
			"values": [[1767225600000, 1.5]]
		}`)
	}))
	defer server.Close()

	registry := &types.SafeComponentSlice{}
	registry.Add(&QueryNode{})
	node, err := test.CreateAndInitNode("x/tsdbQuery", types.Configuration{
		"driver":   "iotdb",
		"model":    "table",
		"server":   server.URL,
		"username": "root",
		"password": "root",
		"db":       "factory",
		"query":    "SELECT time, voltage FROM power_meter",
	}, registry)
	require.NoError(t, err)
	defer node.Destroy()

	done := make(chan struct{}, 1)
	var output string
	test.NodeOnMsg(t, node, []test.Msg{{
		DataType: types.JSON,
		MsgType:  "TEST",
		Data:     `{}`,
	}}, func(msg types.RuleMsg, relation string, err error) {
		assert.NoError(t, err)
		assert.Equal(t, types.Success, relation)
		output = msg.GetData()
		done <- struct{}{}
	})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for generic IoTDB query")
	}

	var result struct {
		Columns []string                 `json:"Columns"`
		Rows    []map[string]interface{} `json:"Rows"`
	}
	require.NoError(t, json.Unmarshal([]byte(output), &result))
	assert.Equal(t, []string{"time", "voltage"}, result.Columns)
	require.Len(t, result.Rows, 1)
	assert.Equal(t, float64(1.5), result.Rows[0]["voltage"])
}
