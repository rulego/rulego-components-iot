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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rulego/rulego"
	"github.com/rulego/rulego/api/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var iotdbCaptureCh = make(chan types.RuleMsg, 4)

type iotdbE2ECaptureNode struct{}

func (n *iotdbE2ECaptureNode) New() types.Node {
	return &iotdbE2ECaptureNode{}
}

func (n *iotdbE2ECaptureNode) Type() string {
	return "test/iotdbE2ECapture"
}

func (n *iotdbE2ECaptureNode) Init(types.Config, types.Configuration) error {
	return nil
}

func (n *iotdbE2ECaptureNode) OnMsg(ctx types.RuleContext, msg types.RuleMsg) {
	select {
	case iotdbCaptureCh <- msg:
	default:
	}
	ctx.TellSuccess(msg)
}

func (n *iotdbE2ECaptureNode) Destroy() {}

func init() {
	_ = rulego.Registry.Register(&iotdbE2ECaptureNode{})
}

// TestE2EChain_IoTDB verifies the generic write and query nodes through real
// RuleGo chains against an actual IoTDB REST service.
func TestE2EChain_IoTDB(t *testing.T) {
	serverURL := os.Getenv("E2E_IOTDB_URL")
	if serverURL == "" {
		t.Skip("set E2E_IOTDB_URL to run the real IoTDB chain test")
	}
	username := os.Getenv("E2E_IOTDB_USERNAME")
	if username == "" {
		username = "root"
	}
	password := os.Getenv("E2E_IOTDB_PASSWORD")
	if password == "" {
		password = "root"
	}
	precision := os.Getenv("E2E_IOTDB_TIMESTAMP_PRECISION")
	if precision == "" {
		precision = "ms"
	}

	db := fmt.Sprintf("rg_e2e_chain_%d", time.Now().UnixNano())
	iotdbE2EPost(t, serverURL, "/rest/table/v1/nonQuery", username, password, map[string]interface{}{
		"sql": "CREATE DATABASE IF NOT EXISTS " + db,
	})
	t.Cleanup(func() {
		iotdbE2ECleanup(serverURL, "/rest/table/v1/nonQuery", username, password, map[string]interface{}{
			"sql": "DROP DATABASE IF EXISTS " + db,
		})
	})
	iotdbE2EPost(t, serverURL, "/rest/table/v1/nonQuery", username, password, map[string]interface{}{
		"database": db,
		"sql": `CREATE TABLE IF NOT EXISTS e2e_chain (
			time TIMESTAMP TIME,
			device_id STRING TAG,
			temp_c DOUBLE FIELD,
			humi_pct DOUBLE FIELD
		)`,
	})

	config := map[string]interface{}{
		"driver":             "iotdb",
		"model":              "table",
		"server":             serverURL,
		"username":           username,
		"password":           password,
		"db":                 db,
		"timestampPrecision": precision,
		"measurement":        "e2e_chain",
		"tags":               []map[string]interface{}{{"key": "device_id", "value": "e2e"}},
		"fields": []map[string]interface{}{
			{"key": "temp_c", "source": "temperature"},
			{"key": "humi_pct", "source": "humidity"},
		},
	}
	runWriteChain(t, "e2e_chain_iotdb", config)

	chainID := fmt.Sprintf("e2e_chain_iotdb_query_%d", time.Now().UnixNano())
	captured := iotdbQueryChain(t, chainID, map[string]interface{}{
		"driver":   "iotdb",
		"model":    "table",
		"server":   serverURL,
		"username": username,
		"password": password,
		"db":       db,
		"query":    "SELECT device_id, temp_c, humi_pct FROM e2e_chain LIMIT 10",
	})

	var result struct {
		Columns []string                 `json:"Columns"`
		Rows    []map[string]interface{} `json:"Rows"`
	}
	require.NoError(t, json.Unmarshal([]byte(captured.GetData()), &result))
	assert.Equal(t, []string{"device_id", "temp_c", "humi_pct"}, result.Columns)
	require.Len(t, result.Rows, 1)
	assert.Equal(t, "e2e", result.Rows[0]["device_id"])
	assert.Equal(t, 25.3, result.Rows[0]["temp_c"])
	assert.Equal(t, 60.0, result.Rows[0]["humi_pct"])
}

// TestE2EChain_IoTDBTree verifies the generic write and query nodes through real
// RuleGo chains against an actual IoTDB tree-model REST service.
func TestE2EChain_IoTDBTree(t *testing.T) {
	serverURL := os.Getenv("E2E_IOTDB_URL")
	if serverURL == "" {
		t.Skip("set E2E_IOTDB_URL to run the real IoTDB chain test")
	}
	username := os.Getenv("E2E_IOTDB_USERNAME")
	if username == "" {
		username = "root"
	}
	password := os.Getenv("E2E_IOTDB_PASSWORD")
	if password == "" {
		password = "root"
	}
	precision := os.Getenv("E2E_IOTDB_TIMESTAMP_PRECISION")
	if precision == "" {
		precision = "ms"
	}

	dbName := fmt.Sprintf("rg_e2e_chain_tree_%d", time.Now().UnixNano())
	dbPath := "root." + dbName
	iotdbE2EPost(t, serverURL, "/rest/v2/nonQuery", username, password, map[string]interface{}{
		"sql": "CREATE DATABASE " + dbPath,
	})
	t.Cleanup(func() {
		iotdbE2ECleanup(serverURL, "/rest/v2/nonQuery", username, password, map[string]interface{}{
			"sql": "DROP DATABASE " + dbPath,
		})
	})
	for _, sql := range []string{
		"CREATE TIMESERIES " + dbPath + ".e2e.temp_c WITH DATATYPE=DOUBLE",
		"CREATE TIMESERIES " + dbPath + ".e2e.humi_pct WITH DATATYPE=DOUBLE",
	} {
		iotdbE2EPost(t, serverURL, "/rest/v2/nonQuery", username, password, map[string]interface{}{"sql": sql})
	}

	config := map[string]interface{}{
		"driver":             "iotdb",
		"model":              "tree",
		"server":             serverURL,
		"username":           username,
		"password":           password,
		"timestampPrecision": precision,
		"devicePath":         dbPath + ".${tags.device}",
		"tags":               []map[string]interface{}{{"key": "device", "value": "e2e"}},
		"fields": []map[string]interface{}{
			{"key": "temp_c", "source": "temperature"},
			{"key": "humi_pct", "source": "humidity"},
		},
	}
	runWriteChain(t, "e2e_chain_iotdb_tree", config)

	chainID := fmt.Sprintf("e2e_chain_iotdb_tree_query_%d", time.Now().UnixNano())
	captured := iotdbQueryChain(t, chainID, map[string]interface{}{
		"driver":   "iotdb",
		"model":    "tree",
		"server":   serverURL,
		"username": username,
		"password": password,
		"query":    "SELECT temp_c, humi_pct FROM " + dbPath + ".e2e LIMIT 10",
	})

	var result struct {
		Columns []string                 `json:"Columns"`
		Rows    []map[string]interface{} `json:"Rows"`
	}
	require.NoError(t, json.Unmarshal([]byte(captured.GetData()), &result))
	tempColumn := iotdbFindColumnBySuffix(result.Columns, ".temp_c")
	humiColumn := iotdbFindColumnBySuffix(result.Columns, ".humi_pct")
	require.NotEmpty(t, tempColumn)
	require.NotEmpty(t, humiColumn)
	require.Len(t, result.Rows, 1)
	assert.Equal(t, 25.3, result.Rows[0][tempColumn])
	assert.Equal(t, 60.0, result.Rows[0][humiColumn])
}

func iotdbQueryChain(t *testing.T, chainID string, queryConfig map[string]interface{}) types.RuleMsg {
	t.Helper()
	dsl := map[string]interface{}{
		"ruleChain": map[string]interface{}{"id": chainID, "root": true},
		"metadata": map[string]interface{}{
			"firstNodeIndex": 0,
			"nodes": []map[string]interface{}{
				{
					"id":            "q",
					"type":          "x/tsdbQuery",
					"configuration": queryConfig,
				},
				{
					"id":            "capture",
					"type":          "test/iotdbE2ECapture",
					"configuration": map[string]interface{}{},
				},
			},
			"connections": []map[string]interface{}{
				{"fromId": "q", "toId": "capture", "type": "Success"},
			},
		},
	}
	body, err := json.Marshal(dsl)
	require.NoError(t, err)
	rg, err := rulego.New(chainID, body)
	require.NoError(t, err)
	defer rulego.Del(chainID)

	select {
	case <-iotdbCaptureCh:
	default:
	}
	rg.OnMsgAndWait(types.NewMsg(0, "QUERY", types.JSON, types.NewMetadata(), "{}"))

	select {
	case captured := <-iotdbCaptureCh:
		return captured
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for IoTDB query chain output")
		return types.RuleMsg{}
	}
}

func iotdbFindColumnBySuffix(columns []string, suffix string) string {
	for _, column := range columns {
		if strings.HasSuffix(column, suffix) {
			return column
		}
	}
	return ""
}

func iotdbE2EPost(t *testing.T, serverURL, path, username, password string, payload interface{}) map[string]interface{} {
	t.Helper()
	result, err := iotdbE2ERequest(serverURL, path, username, password, payload)
	require.NoError(t, err)
	return result
}

func iotdbE2ERequest(serverURL, path, username, password string, payload interface{}) (map[string]interface{}, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodPost, strings.TrimRight(serverURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.SetBasicAuth(username, password)
	client := &http.Client{Timeout: 30 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("iotdb: HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(responseBody)))
	}
	var result map[string]interface{}
	if err := json.Unmarshal(responseBody, &result); err != nil {
		return nil, err
	}
	if code, ok := result["code"].(float64); ok && code != 0 && code != 200 {
		return nil, fmt.Errorf("iotdb: code %v: %v", code, result["message"])
	}
	return result, nil
}

func iotdbE2ECleanup(serverURL, path, username, password string, payload interface{}) {
	_, _ = iotdbE2ERequest(serverURL, path, username, password, payload)
}
