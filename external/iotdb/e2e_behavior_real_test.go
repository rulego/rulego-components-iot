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
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rulego/rulego-components-iot/pkg/tsdb"
	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// e2eServerPrecision returns E2E_IOTDB_TIMESTAMP_PRECISION when set (and
// checks it against the server), otherwise the detected server precision.
func e2eServerPrecision(t *testing.T, rest *restClient, config e2eConfig) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	detected, err := rest.serverPrecision(ctx, modelTable)
	require.NoError(t, err)
	if config.precision != "" {
		require.Equal(t, config.precision, detected, "E2E_IOTDB_TIMESTAMP_PRECISION does not match the server")
	}
	return detected
}

func e2eRest(t *testing.T, config e2eConfig) *restClient {
	t.Helper()
	rest, err := newRESTClient(config.url, config.username, config.password, e2eHTTPClient())
	require.NoError(t, err)
	return rest
}

func e2eWriteNode(t *testing.T, config e2eConfig, extra types.Configuration) types.Node {
	t.Helper()
	configuration := types.Configuration{
		"server":   config.url,
		"username": config.username,
		"password": config.password,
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

func e2eQueryNode(t *testing.T, config e2eConfig, extra types.Configuration) types.Node {
	t.Helper()
	configuration := types.Configuration{
		"server":   config.url,
		"username": config.username,
		"password": config.password,
	}
	for key, value := range extra {
		configuration[key] = value
	}
	registry := &types.SafeComponentSlice{}
	registry.Add(&QueryNode{})
	node, err := test.CreateAndInitNode("x/iotdbQuery", configuration, registry)
	require.NoError(t, err)
	t.Cleanup(node.Destroy)
	return node
}

func e2eQueryResult(t *testing.T, result nodeResult) tsdb.QueryResult {
	t.Helper()
	requireSuccess(t, result)
	var decoded tsdb.QueryResult
	decoder := json.NewDecoder(strings.NewReader(result.msg.GetData()))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&decoded))
	return decoded
}

func e2eInt(t *testing.T, value interface{}) int64 {
	t.Helper()
	number, ok := value.(json.Number)
	require.True(t, ok, "expected a JSON number, got %T", value)
	n, err := number.Int64()
	require.NoError(t, err)
	return n
}

// TestE2E_IoTDBTimestampPrecision writes through the node with the detected
// server precision, rejects a mismatching explicit precision and checks the
// now() fallback used by accounts without the SYSTEM privilege.
func TestE2E_IoTDBTimestampPrecision(t *testing.T) {
	config := loadE2EConfig(t)
	rest := e2eRest(t, config)
	precision := e2eServerPrecision(t, rest, config)
	treeCtx, treeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	treePrecision, err := rest.precisionFromVariables(treeCtx, modelTree)
	treeCancel()
	require.NoError(t, err)
	assert.Equal(t, precision, treePrecision)

	db := fmt.Sprintf("rg_e2e_p_%d", time.Now().UnixNano())
	e2eExecute(t, rest, pathTableNonQuery, "", "CREATE DATABASE IF NOT EXISTS "+db, true)
	t.Cleanup(func() { e2eCleanup(rest, pathTableNonQuery, "", "DROP DATABASE IF EXISTS "+db) })
	e2eExecute(t, rest, pathTableNonQuery, db, "CREATE TABLE meter (time TIMESTAMP TIME, dev STRING TAG, v DOUBLE FIELD)", true)

	node := e2eWriteNode(t, config, types.Configuration{"model": modelTable, "db": db})
	const ts = int64(1767225600123456789) // 2026-01-01T00:00:00.123456789Z
	requireSuccess(t, sendNodeMsg(t, node, `[{"measurement":"meter","tags":{"dev":"p"},"fields":{"v":1.5},"timestamp":1767225600123456789}]`, nil))

	matching := e2eWriteNode(t, config, types.Configuration{"model": modelTable, "db": db, "timestampPrecision": precision})
	requireSuccess(t, sendNodeMsg(t, matching, `[{"measurement":"meter","tags":{"dev":"p"},"fields":{"v":2.5},"timestamp":1767225601123456789}]`, nil))

	other := precisionMS
	if precision == precisionMS {
		other = precisionUS
	}
	mismatched := e2eWriteNode(t, config, types.Configuration{"model": modelTable, "db": db, "timestampPrecision": other})
	requireFailure(t, sendNodeMsg(t, mismatched, `[{"measurement":"meter","tags":{"dev":"p"},"fields":{"v":9.5},"timestamp":1767225602123456789}]`, nil), "does not match the server timestamp_precision")

	query := e2eQueryNode(t, config, types.Configuration{"model": modelTable, "db": db,
		"query": "SELECT time, CAST(time AS STRING) AS iso, v FROM meter WHERE dev = 'p' ORDER BY time"})
	result := e2eQueryResult(t, sendNodeMsg(t, query, `{}`, nil))
	require.Len(t, result.Rows, 2)
	expected, err := convertTimestamp(ts, precision)
	require.NoError(t, err)
	assert.Equal(t, expected, e2eInt(t, result.Rows[0]["time"]))
	assert.Contains(t, result.Rows[0]["iso"], "2026-01-01T00:00:00.123")
	assert.Contains(t, result.Rows[1]["iso"], "2026-01-01T00:00:01.123")

	user := fmt.Sprintf("rg_e2e_u%d", time.Now().UnixNano()%1_000_000_000)
	e2eExecute(t, rest, pathTableNonQuery, "", "CREATE USER "+user+" 'Rg_e2e_pw_2026'", true)
	t.Cleanup(func() { e2eCleanup(rest, pathTableNonQuery, "", "DROP USER "+user) })
	limited, err := newRESTClient(config.url, user, "Rg_e2e_pw_2026", e2eHTTPClient())
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = limited.precisionFromVariables(ctx, modelTable)
	require.Error(t, err, "a user without SYSTEM must not read SHOW VARIABLES")
	fallback, err := limited.serverPrecision(ctx, modelTable)
	require.NoError(t, err)
	assert.Equal(t, precision, fallback)
}

// TestE2E_IoTDBTableBehaviors covers case-insensitive column matching, the
// schema cache refresh after a column is added, rows without a timestamp,
// DATE/TIMESTAMP fields, expr query placeholders and duplicate result names.
func TestE2E_IoTDBTableBehaviors(t *testing.T) {
	config := loadE2EConfig(t)
	rest := e2eRest(t, config)
	precision := e2eServerPrecision(t, rest, config)

	db := fmt.Sprintf("rg_e2e_b_%d", time.Now().UnixNano())
	e2eExecute(t, rest, pathTableNonQuery, "", "CREATE DATABASE IF NOT EXISTS "+db, true)
	t.Cleanup(func() { e2eCleanup(rest, pathTableNonQuery, "", "DROP DATABASE IF EXISTS "+db) })
	e2eExecute(t, rest, pathTableNonQuery, db, `CREATE TABLE powerMeter (
		time TIMESTAMP TIME,
		deviceId STRING TAG,
		Voltage DOUBLE FIELD,
		readAt TIMESTAMP FIELD,
		day DATE FIELD
	)`, true)

	node := e2eWriteNode(t, config, types.Configuration{"model": modelTable, "db": db})
	requireSuccess(t, sendNodeMsg(t, node,
		`[{"measurement":"PowerMeter","tags":{"deviceId":"m1"},"fields":{"Voltage":220.5,"readAt":"2026-01-01T00:00:00Z","day":"2026-01-02"},"timestamp":1767225600000000000}]`, nil))
	requireFailure(t, sendNodeMsg(t, node,
		`[{"measurement":"powermeter","tags":{"deviceId":"m1","DEVICEID":"m2"},"fields":{"voltage":1},"timestamp":1767225601000000000}]`, nil), "refer to the same column")

	// The cached schema predates the new column; the write must refresh it.
	e2eExecute(t, rest, pathTableNonQuery, db, "ALTER TABLE powermeter ADD COLUMN current DOUBLE FIELD", true)
	requireSuccess(t, sendNodeMsg(t, node,
		`[{"measurement":"powermeter","tags":{"deviceid":"m1"},"fields":{"current":5.5},"timestamp":1767225602000000000}]`, nil))

	mapped := e2eWriteNode(t, config, types.Configuration{"model": modelTable, "db": db,
		"measurement": "powermeter", "tags": []map[string]interface{}{{"key": "deviceId", "value": "${metadata.dev}"}}})
	requireSuccess(t, sendNodeMsg(t, mapped, `[{"Voltage":1.1},{"Voltage":1.2},{"Voltage":1.3}]`, map[string]string{"dev": "window"}))

	query := e2eQueryNode(t, config, types.Configuration{"model": modelTable, "db": db,
		"query": "SELECT time, voltage FROM powermeter WHERE deviceid = ${metadata.dev} ORDER BY time LIMIT ${int(metadata.n)}"})
	window := e2eQueryResult(t, sendNodeMsg(t, query, `{}`, map[string]string{"dev": "window", "n": "5"}))
	require.Len(t, window.Rows, 3)
	assert.Equal(t, json.Number("1.1"), window.Rows[0]["voltage"])
	assert.Equal(t, json.Number("1.3"), window.Rows[2]["voltage"])
	assert.Less(t, e2eInt(t, window.Rows[0]["time"]), e2eInt(t, window.Rows[1]["time"]))

	start, err := convertTimestamp(1767225600000000000, precision)
	require.NoError(t, err)
	byTime := e2eQueryNode(t, config, types.Configuration{"model": modelTable, "db": db,
		"query": "SELECT time, voltage, voltage, readat, day, current FROM powermeter WHERE deviceid = '${metadata.dev}' AND time >= ${int(metadata.start)} ORDER BY time"})
	rows := e2eQueryResult(t, sendNodeMsg(t, byTime, `{}`, map[string]string{"dev": "m1", "start": fmt.Sprint(start)}))
	require.Len(t, rows.Rows, 2)
	assert.Equal(t, []string{"time", "voltage", "voltage#2", "readat", "day", "current"}, rows.Columns)
	assert.Equal(t, json.Number("220.5"), rows.Rows[0]["voltage#2"])
	readAt, err := convertTimestamp(1767225600000000000, precision)
	require.NoError(t, err)
	assert.Equal(t, readAt, e2eInt(t, rows.Rows[0]["readat"]))
	assert.Equal(t, "2026-01-02", rows.Rows[0]["day"])
	assert.Equal(t, json.Number("5.5"), rows.Rows[1]["current"])

	limited := e2eQueryNode(t, config, types.Configuration{"model": modelTable, "db": db, "rowLimit": 1,
		"query": "SELECT time, voltage FROM powermeter ORDER BY time"})
	requireFailure(t, sendNodeMsg(t, limited, `{}`, nil), "error 708")
}

// TestE2E_IoTDBTreeBehaviors covers SeriesPoint input without a measurement,
// the device schema cache refresh, rows without a timestamp, LAST and
// ALIGN BY DEVICE response shapes and rowLimit.
func TestE2E_IoTDBTreeBehaviors(t *testing.T) {
	config := loadE2EConfig(t)
	rest := e2eRest(t, config)
	e2eServerPrecision(t, rest, config)

	dbPath := fmt.Sprintf("root.rg_e2e_b_%d", time.Now().UnixNano())
	e2eExecute(t, rest, pathTreeNonQuery, "", "CREATE DATABASE "+dbPath, true)
	t.Cleanup(func() { e2eCleanup(rest, pathTreeNonQuery, "", "DROP DATABASE "+dbPath) })
	e2eExecute(t, rest, pathTreeNonQuery, "", "CREATE TIMESERIES "+dbPath+".d1.voltage WITH DATATYPE=DOUBLE", true)

	node := e2eWriteNode(t, config, types.Configuration{"model": modelTree, "devicePath": dbPath + ".${tags.device}"})
	requireSuccess(t, sendNodeMsg(t, node, `[{"tags":{"device":"d1"},"fields":{"voltage":5.5},"timestamp":1767225605000000000}]`, nil))

	e2eExecute(t, rest, pathTreeNonQuery, "", "CREATE TIMESERIES "+dbPath+".d1.current WITH DATATYPE=DOUBLE", true)
	requireSuccess(t, sendNodeMsg(t, node, `{"tags":{"device":"d1"},"fields":{"current":1.5},"timestamp":1767225606000000000}`, nil))

	mapped := e2eWriteNode(t, config, types.Configuration{"model": modelTree, "devicePath": dbPath + ".${tags.device}",
		"tags": []map[string]interface{}{{"key": "device", "value": "d1"}}})
	requireSuccess(t, sendNodeMsg(t, mapped, `[{"voltage":7.1},{"voltage":7.2}]`, nil))

	query := e2eQueryNode(t, config, types.Configuration{"model": modelTree,
		"query": "SELECT count(voltage) AS n, count(current) AS c FROM " + dbPath + ".d1"})
	result := e2eQueryResult(t, sendNodeMsg(t, query, `{}`, nil))
	require.Len(t, result.Rows, 1)
	assert.Equal(t, int64(3), e2eInt(t, result.Rows[0]["n"]))
	assert.Equal(t, int64(1), e2eInt(t, result.Rows[0]["c"]))

	last := e2eQueryNode(t, config, types.Configuration{"model": modelTree,
		"query": "SELECT LAST voltage FROM " + dbPath + ".d1"})
	lastResult := e2eQueryResult(t, sendNodeMsg(t, last, `{}`, nil))
	assert.Equal(t, []string{"time", "Timeseries", "Value", "DataType"}, lastResult.Columns)
	require.Len(t, lastResult.Rows, 1)
	assert.Equal(t, dbPath+".d1.voltage", lastResult.Rows[0]["Timeseries"])
	assert.Equal(t, "7.2", lastResult.Rows[0]["Value"])
	assert.Equal(t, "DOUBLE", lastResult.Rows[0]["DataType"])

	aligned := e2eQueryNode(t, config, types.Configuration{"model": modelTree,
		"query": "SELECT voltage FROM " + dbPath + ".d1 ALIGN BY DEVICE"})
	alignedResult := e2eQueryResult(t, sendNodeMsg(t, aligned, `{}`, nil))
	assert.Equal(t, []string{"time", "Device", "voltage"}, alignedResult.Columns)
	require.Len(t, alignedResult.Rows, 3)
	assert.Equal(t, dbPath+".d1", alignedResult.Rows[0]["Device"])

	limited := e2eQueryNode(t, config, types.Configuration{"model": modelTree, "rowLimit": 1,
		"query": "SELECT voltage FROM " + dbPath + ".d1 ORDER BY time"})
	requireFailure(t, sendNodeMsg(t, limited, `{}`, nil), "error 708")
}
