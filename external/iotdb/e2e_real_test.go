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
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rulego/rulego-components-iot/pkg/tsdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type e2eConfig struct {
	url       string
	username  string
	password  string
	precision string
}

func loadE2EConfig(t *testing.T) e2eConfig {
	t.Helper()
	url := os.Getenv("E2E_IOTDB_URL")
	if url == "" {
		t.Skip("set E2E_IOTDB_URL to run IoTDB real-database tests")
	}
	config := e2eConfig{
		url:       url,
		username:  os.Getenv("E2E_IOTDB_USERNAME"),
		password:  os.Getenv("E2E_IOTDB_PASSWORD"),
		precision: os.Getenv("E2E_IOTDB_TIMESTAMP_PRECISION"),
	}
	if config.username == "" {
		config.username = defaultUsername
	}
	if config.password == "" {
		config.password = defaultPassword
	}
	precision, err := normalizeTimestampPrecision(config.precision)
	require.NoError(t, err)
	config.precision = precision
	return config
}

func e2eHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

func e2eExecute(t *testing.T, rest *restClient, path, db, sql string, requireSuccessCode bool) {
	t.Helper()
	payload := map[string]interface{}{"sql": sql}
	if db != "" {
		payload["database"] = db
	}
	_, err := rest.post(context.Background(), path, payload, requireSuccessCode)
	require.NoError(t, err, sql)
}

func TestE2E_IoTDBTable(t *testing.T) {
	config := loadE2EConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := e2eHTTPClient()
	rest, err := newRESTClient(config.url, config.username, config.password, client)
	require.NoError(t, err)

	db := fmt.Sprintf("rg_e2e_t_%d", time.Now().UnixNano())
	e2eExecute(t, rest, pathTableNonQuery, "", "CREATE DATABASE IF NOT EXISTS "+db, true)
	t.Cleanup(func() {
		e2eCleanup(rest, pathTableNonQuery, "", "DROP DATABASE IF EXISTS "+db)
	})
	e2eExecute(t, rest, pathTableNonQuery, db, `CREATE TABLE power_meter (
		time TIMESTAMP TIME,
		device_id STRING TAG,
		site STRING TAG,
		model STRING ATTRIBUTE,
		voltage DOUBLE FIELD,
		note STRING FIELD,
		energy_total INT64 FIELD
	)`, true)

	baseNs := int64(1767225600000000000)
	seed, err := convertTimestamp(baseNs, config.precision)
	require.NoError(t, err)
	_, err = rest.post(ctx, pathTableInsertTablet, map[string]interface{}{
		"database":          db,
		"table":             "power_meter",
		"timestamps":        []int64{seed},
		"column_names":      []string{"device_id", "site", "model", "voltage"},
		"column_categories": []string{"TAG", "TAG", "ATTRIBUTE", "FIELD"},
		"data_types":        []string{"STRING", "STRING", "STRING", "DOUBLE"},
		"values":            [][]interface{}{{"dev-1", "A", "m1", 1.0}},
	}, true)
	require.NoError(t, err)

	driver, err := newDriver(driverOptions{
		model:              modelTable,
		server:             config.url,
		username:           config.username,
		password:           config.password,
		timestampPrecision: config.precision,
		batchSize:          1024,
	}, client)
	require.NoError(t, err)
	err = driver.WritePoints(ctx, db, []tsdb.SeriesPoint{
		{Measurement: "power_meter", Tags: map[string]string{"device_id": "dev-1", "site": "A"}, Fields: map[string]interface{}{"voltage": 2.5, "note": "first"}, Timestamp: baseNs + int64(time.Second)},
		{Measurement: "power_meter", Tags: map[string]string{"device_id": "dev-1", "site": "A"}, Fields: map[string]interface{}{"voltage": 3.5, "note": "second", "energy_total": "9007199254740993"}, Timestamp: baseNs + 2*int64(time.Second)},
	})
	require.NoError(t, err)

	result, err := driver.Query(ctx, db, "SELECT time, device_id, model, voltage, note, energy_total FROM power_meter ORDER BY time")
	require.NoError(t, err)
	assert.Equal(t, []string{"time", "device_id", "model", "voltage", "note", "energy_total"}, result.Columns)
	require.Len(t, result.Rows, 3)
	assert.Equal(t, "m1", result.Rows[0]["model"])
	assert.Equal(t, "m1", result.Rows[1]["model"])
	assert.Equal(t, "m1", result.Rows[2]["model"])
	assert.Equal(t, "first", result.Rows[1]["note"])
	assert.Equal(t, "second", result.Rows[2]["note"])
	assert.Equal(t, int64(9007199254740993), result.Rows[2]["energy_total"])
	expectedTimes := []int64{seed, seed + 1_000, seed + 2_000}
	if config.precision == precisionMS {
		expectedTimes = []int64{seed, seed + 1_000, seed + 2_000}
	} else {
		expectedTimes = []int64{seed, seed + 1_000_000, seed + 2_000_000}
	}
	if config.precision == precisionNS {
		expectedTimes = []int64{seed, seed + 1_000_000_000, seed + 2_000_000_000}
	}
	for i := range expectedTimes {
		assert.Equal(t, expectedTimes[i], result.Rows[i]["time"])
	}
}

func TestE2E_IoTDBTree(t *testing.T) {
	config := loadE2EConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := e2eHTTPClient()
	rest, err := newRESTClient(config.url, config.username, config.password, client)
	require.NoError(t, err)

	dbName := fmt.Sprintf("rg_e2e_t_%d", time.Now().UnixNano())
	dbPath := "root." + dbName
	e2eExecute(t, rest, pathTreeNonQuery, "", "CREATE DATABASE "+dbPath, true)
	t.Cleanup(func() {
		e2eCleanup(rest, pathTreeNonQuery, "", "DROP DATABASE "+dbPath)
	})
	for _, sql := range []string{
		"CREATE TIMESERIES " + dbPath + ".dev1.voltage WITH DATATYPE=DOUBLE",
		"CREATE TIMESERIES " + dbPath + ".dev1.note WITH DATATYPE=TEXT",
		"CREATE TIMESERIES " + dbPath + ".dev1.`a.b` WITH DATATYPE=DOUBLE",
		"CREATE ALIGNED TIMESERIES " + dbPath + ".dev2 (voltage DOUBLE, note TEXT)",
		"CREATE TIMESERIES " + dbPath + ".`meter.01`.voltage WITH DATATYPE=DOUBLE",
	} {
		e2eExecute(t, rest, pathTreeNonQuery, "", sql, true)
	}

	template, err := compileDevicePathTemplate(dbPath + ".${tags.device}")
	require.NoError(t, err)
	driver, err := newDriver(driverOptions{
		model:              modelTree,
		server:             config.url,
		username:           config.username,
		password:           config.password,
		timestampPrecision: config.precision,
		batchSize:          1024,
		deviceTemplate:     template,
	}, client)
	require.NoError(t, err)

	baseNs := int64(1767225600000000000)
	err = driver.WritePoints(ctx, "", []tsdb.SeriesPoint{
		{Tags: map[string]string{"device": "dev1"}, Fields: map[string]interface{}{"voltage": 1.25, "note": "a"}, Timestamp: baseNs},
		{Tags: map[string]string{"device": "dev1"}, Fields: map[string]interface{}{"voltage": 2.5, "note": "b"}, Timestamp: baseNs + int64(time.Second)},
	})
	require.NoError(t, err)
	err = driver.WritePoints(ctx, "", []tsdb.SeriesPoint{
		{Tags: map[string]string{"device": "dev2"}, Fields: map[string]interface{}{"voltage": 4.5, "note": "aligned"}, Timestamp: baseNs},
	})
	require.NoError(t, err)
	err = driver.WritePoints(ctx, "", []tsdb.SeriesPoint{
		{Tags: map[string]string{"device": "dev1"}, Fields: map[string]interface{}{"voltage": 3.5}, Timestamp: baseNs + 2*int64(time.Second)},
		{Tags: map[string]string{"device": "dev2"}, Fields: map[string]interface{}{"voltage": 5.5, "note": "aligned2"}, Timestamp: baseNs + int64(time.Second)},
	})
	require.NoError(t, err)

	result, err := driver.Query(ctx, "", "SELECT voltage, note FROM "+dbPath+".dev1 ORDER BY time")
	require.NoError(t, err)
	require.Len(t, result.Rows, 3)
	voltageColumn := findColumnBySuffix(result.Columns, ".voltage")
	noteColumn := findColumnBySuffix(result.Columns, ".note")
	require.NotEmpty(t, voltageColumn)
	require.NotEmpty(t, noteColumn)
	assert.Equal(t, 1.25, result.Rows[0][voltageColumn])
	assert.Equal(t, "a", result.Rows[0][noteColumn])
	assert.Equal(t, 3.5, result.Rows[2][voltageColumn])

	alignedResult, err := driver.Query(ctx, "", "SELECT voltage, note FROM "+dbPath+".dev2 ORDER BY time")
	require.NoError(t, err)
	require.Len(t, alignedResult.Rows, 2)
	alignedVoltage := findColumnBySuffix(alignedResult.Columns, ".voltage")
	require.NotEmpty(t, alignedVoltage)
	assert.Equal(t, 4.5, alignedResult.Rows[0][alignedVoltage])
	assert.Equal(t, 5.5, alignedResult.Rows[1][alignedVoltage])

	aggregateResult, err := driver.Query(ctx, "", "SELECT count(voltage) AS cnt FROM "+dbPath+".dev1")
	require.NoError(t, err)
	require.Len(t, aggregateResult.Rows, 1)
	assert.Equal(t, []string{"cnt"}, aggregateResult.Columns)
	assert.Equal(t, int64(3), aggregateResult.Rows[0]["cnt"])

	err = driver.WritePoints(ctx, "", []tsdb.SeriesPoint{
		{Tags: map[string]string{"device": "dev1"}, Fields: map[string]interface{}{"a.b": 6.5}, Timestamp: baseNs + 3*int64(time.Second)},
		{Tags: map[string]string{"device": "meter.01"}, Fields: map[string]interface{}{"voltage": 7.5}, Timestamp: baseNs + 3*int64(time.Second)},
	})
	require.NoError(t, err)

	specialField, err := driver.Query(ctx, "", "SELECT `a.b` FROM "+dbPath+".dev1 ORDER BY time")
	require.NoError(t, err)
	require.Len(t, specialField.Rows, 1)
	specialFieldColumn := findColumnBySuffix(specialField.Columns, "`a.b`")
	require.NotEmpty(t, specialFieldColumn)
	assert.Equal(t, 6.5, specialField.Rows[0][specialFieldColumn])

	specialDevice, err := driver.Query(ctx, "", "SELECT voltage FROM "+dbPath+".`meter.01` ORDER BY time")
	require.NoError(t, err)
	require.Len(t, specialDevice.Rows, 1)
	specialDeviceColumn := findColumnBySuffix(specialDevice.Columns, ".voltage")
	require.NotEmpty(t, specialDeviceColumn)
	assert.Equal(t, 7.5, specialDevice.Rows[0][specialDeviceColumn])
}

func findColumnBySuffix(columns []string, suffix string) string {
	for _, column := range columns {
		if strings.HasSuffix(column, suffix) {
			return column
		}
	}
	return ""
}

func e2eCleanup(rest *restClient, path, db, sql string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	payload := map[string]interface{}{"sql": sql}
	if db != "" {
		payload["database"] = db
	}
	_, _ = rest.post(ctx, path, payload, true)
}
