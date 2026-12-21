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
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConvertTimestamp(t *testing.T) {
	timestamp := int64(1767225600123456789)
	cases := []struct {
		precision string
		expected  int64
	}{
		{precisionMS, 1767225600123},
		{precisionUS, 1767225600123456},
		{precisionNS, timestamp},
	}
	for _, tc := range cases {
		got, err := convertTimestamp(timestamp, tc.precision)
		require.NoError(t, err)
		assert.Equal(t, tc.expected, got, tc.precision)
	}

	now, err := convertTimestamp(0, precisionMS)
	require.NoError(t, err)
	assert.InDelta(t, time.Now().UnixMilli(), now, 1000)

	negative, err := convertTimestamp(-1, precisionMS)
	require.NoError(t, err)
	assert.Equal(t, int64(-1), negative)

	_, err = convertTimestamp(timestamp, "seconds")
	assert.Error(t, err)
}

func TestNormalizeTimestampPrecision(t *testing.T) {
	for _, value := range []string{"", "MS", " us ", "ns"} {
		_, err := normalizeTimestampPrecision(value)
		assert.NoError(t, err)
	}
	_, err := normalizeTimestampPrecision("s")
	assert.Error(t, err)
}

func TestCoerceFieldValue(t *testing.T) {
	cases := []struct {
		name     string
		value    interface{}
		dataType string
		expected interface{}
	}{
		{"bool", true, "BOOLEAN", true},
		{"int32", float64(42), "INT32", int64(42)},
		{"int64 string", "9223372036854775807", "INT64", int64(math.MaxInt64)},
		{"int64 json number", json.Number("9007199254740991"), "INT64", int64(9007199254740991)},
		{"double", "25.5", "DOUBLE", 25.5},
		{"text", "line1\nline2 'q'", "TEXT", "line1\nline2 'q'"},
		{"string", "abc", "STRING", "abc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := coerceFieldValue(tc.value, tc.dataType)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, got)
		})
	}

	_, err := coerceFieldValue(float64(9007199254740992), "INT64")
	assert.Error(t, err)
	_, err = coerceFieldValue("9007199254740992", "INT64")
	assert.NoError(t, err)
	_, err = coerceFieldValue(math.NaN(), "DOUBLE")
	assert.Error(t, err)
	_, err = coerceFieldValue("1e39", "FLOAT")
	assert.Error(t, err)
	_, err = coerceFieldValue("1e-50", "FLOAT")
	assert.Error(t, err)
	_, err = coerceFieldValue(1.5, "INT32")
	assert.Error(t, err)
	_, err = coerceFieldValue(1, "STRING")
	assert.Error(t, err)
	_, err = coerceFieldValue("2024-01-01", "DATE")
	assert.Error(t, err)
}

func TestDevicePathTemplate(t *testing.T) {
	template, err := compileDevicePathTemplate(`root.factory.${tags.site}.${tags.device}`)
	require.NoError(t, err)
	quoted, components, err := template.render(map[string]string{
		"site":   "beijing",
		"device": "meter.01`x",
	})
	require.NoError(t, err)
	assert.Equal(t, `root.`+"`factory`"+`.`+"`beijing`"+`.`+"`meter.01``x`", quoted)
	assert.Equal(t, []string{"root", "factory", "beijing", "meter.01`x"}, components)

	_, _, err = template.render(map[string]string{"site": "beijing"})
	assert.Error(t, err)
	_, _, err = template.render(map[string]string{"site": "", "device": "dev"})
	assert.Error(t, err)

	for _, invalid := range []string{
		"",
		"factory.device",
		"root..device",
		"root.${metadata.site}",
		`root.${tags.site`,
		"root.${tags.}",
	} {
		_, err := compileDevicePathTemplate(invalid)
		assert.Error(t, err, invalid)
	}
}

func TestSplitTreePath(t *testing.T) {
	parts, err := splitTreePath("root.rg.dev.`a.b`")
	require.NoError(t, err)
	assert.Equal(t, []string{"root", "rg", "dev", "a.b"}, parts)

	parts, err = splitTreePath("root.`a``b`.value")
	require.NoError(t, err)
	assert.Equal(t, []string{"root", "a`b", "value"}, parts)

	_, err = splitTreePath("root..value")
	assert.Error(t, err)
	_, err = splitTreePath("root.`unterminated")
	assert.Error(t, err)
}

func TestRenderQueryTemplate(t *testing.T) {
	env := map[string]interface{}{
		"metadata": map[string]string{"deviceId": "dev'1", "site": "A"},
		"msg": map[string]interface{}{
			"temperature": 25.5,
			"active":      true,
			"nested":      map[string]interface{}{"name": "sensor"},
		},
	}
	query := "SELECT * FROM t WHERE device_id = ${metadata.deviceId} AND temp > ${msg.temperature} AND active = ${msg.active} AND name = ${msg.nested.name}"
	rendered, err := renderQueryTemplate(query, env)
	require.NoError(t, err)
	assert.Equal(t, "SELECT * FROM t WHERE device_id = 'dev''1' AND temp > 25.5 AND active = TRUE AND name = 'sensor'", rendered)

	same := "SELECT * FROM t"
	rendered, err = renderQueryTemplate(same, env)
	require.NoError(t, err)
	assert.Equal(t, same, rendered)

	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${metadata.missing}", env)
	assert.Error(t, err)
	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${msg.missing}", env)
	assert.Error(t, err)
	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${msg.nested}", env)
	assert.Error(t, err)
	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${unknown}", env)
	assert.Error(t, err)
	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${msg", env)
	assert.Error(t, err)
}

func TestDecodeTableRows(t *testing.T) {
	response := mustJSONObject(t, `{
		"column_names": ["time", "count", "value", "note", "active"],
		"data_types": ["TIMESTAMP", "INT64", "DOUBLE", "STRING", "BOOLEAN"],
		"values": [[1767225600000, 9007199254740991, 1.5, "x", true]]
	}`)
	columns, rows, err := decodeTableRows(response)
	require.NoError(t, err)
	assert.Equal(t, []string{"time", "count", "value", "note", "active"}, columns)
	require.Len(t, rows, 1)
	assert.Equal(t, int64(1767225600000), rows[0]["time"])
	assert.Equal(t, int64(9007199254740991), rows[0]["count"])
	assert.Equal(t, 1.5, rows[0]["value"])
	assert.Equal(t, "x", rows[0]["note"])
	assert.Equal(t, true, rows[0]["active"])

	_, _, err = decodeTableRows(mustJSONObject(t, `{"column_names":["a","a"],"values":[[1,2]]}`))
	assert.Error(t, err)
	_, _, err = decodeTableRows(mustJSONObject(t, `{"column_names":["a"],"data_types":["INT64"],"values":[[1,2]]}`))
	assert.Error(t, err)
	_, _, err = decodeTableRows(mustJSONObject(t, `{"column_names":["a"],"data_types":["INT64","INT64"],"values":[[1]]}`))
	assert.Error(t, err)
}

func TestDecodeColumnarRows(t *testing.T) {
	response := mustJSONObject(t, `{
		"expressions": null,
		"column_names": ["Device", "IsAligned"],
		"data_types": null,
		"values": [["root.d1", "root.d2"], ["false", "true"]]
	}`)
	columns, rows, err := decodeColumnarRows(response)
	require.NoError(t, err)
	assert.Equal(t, []string{"Device", "IsAligned"}, columns)
	require.Len(t, rows, 2)
	assert.Equal(t, "root.d1", rows[0]["Device"])
	assert.Equal(t, "false", rows[0]["IsAligned"])
	assert.Equal(t, "true", rows[1]["IsAligned"])

	_, _, err = decodeColumnarRows(mustJSONObject(t, `{"column_names":["a","b"],"values":[[1],[2,3]]}`))
	assert.Error(t, err)
}

func TestDecodeTreeQueryResponse(t *testing.T) {
	dataResponse := mustJSONObject(t, `{
		"expressions": ["root.sg.d1.voltage"],
		"column_names": null,
		"data_types": ["DOUBLE"],
		"timestamps": [1767225600000],
		"values": [[1.5]]
	}`)
	result, err := decodeTreeQueryResponse(dataResponse)
	require.NoError(t, err)
	assert.Equal(t, []string{"time", "root.sg.d1.voltage"}, result.Columns)
	require.Len(t, result.Rows, 1)
	assert.Equal(t, int64(1767225600000), result.Rows[0]["time"])
	assert.Equal(t, 1.5, result.Rows[0]["root.sg.d1.voltage"])

	aggregateResponse := mustJSONObject(t, `{
		"expressions": ["count(root.sg.d1.voltage)"],
		"column_names": null,
		"data_types": ["INT64"],
		"timestamps": [],
		"values": [[3]]
	}`)
	result, err = decodeTreeQueryResponse(aggregateResponse)
	require.NoError(t, err)
	assert.Equal(t, []string{"count(root.sg.d1.voltage)"}, result.Columns)
	require.Len(t, result.Rows, 1)
	assert.Equal(t, int64(3), result.Rows[0]["count(root.sg.d1.voltage)"])

	metadataResponse := mustJSONObject(t, `{
		"expressions": [],
		"column_names": ["CurrentTimestamp"],
		"data_types": ["TIMESTAMP"],
		"timestamps": [],
		"values": [[1767225600000]]
	}`)
	result, err = decodeTreeQueryResponse(metadataResponse)
	require.NoError(t, err)
	assert.Equal(t, []string{"CurrentTimestamp"}, result.Columns)
	require.Len(t, result.Rows, 1)
	assert.Equal(t, int64(1767225600000), result.Rows[0]["CurrentTimestamp"])

	_, err = decodeTreeQueryResponse(mustJSONObject(t, `{}`))
	assert.Error(t, err)
	_, err = decodeTreeQueryResponse(mustJSONObject(t, `{
		"expressions":["root.a","root.b"],
		"timestamps":[1],
		"values":[[1]]
	}`))
	assert.Error(t, err)
	_, err = decodeTreeQueryResponse(mustJSONObject(t, `{
		"expressions":["root.a"],
		"timestamps":[1,2],
		"values":[[1]]
	}`))
	assert.Error(t, err)
}

func TestSQLHelpers(t *testing.T) {
	assert.Equal(t, `"a""b"`, quoteTableIdentifier(`a"b`))
	assert.Equal(t, "`a``b`", quoteTreeNode("a`b"))
	literal, err := quoteSQLLiteral("a'b")
	require.NoError(t, err)
	assert.Equal(t, "'a''b'", literal)
	_, err = quoteSQLLiteral("a\x00b")
	assert.Error(t, err)
	assert.Len(t, strings.Split(encodeKeyParts("ab", "c"), ":"), 3)
}

func TestParseBoolValue(t *testing.T) {
	for _, value := range []interface{}{true, "true", json.Number("1")} {
		got, err := parseBoolValue(value)
		require.NoError(t, err)
		assert.True(t, got)
	}
	_, err := parseBoolValue("maybe")
	assert.Error(t, err)
}

func mustJSONObject(t *testing.T, raw string) map[string]interface{} {
	t.Helper()
	result, err := decodeJSONObject([]byte(raw))
	require.NoError(t, err)
	return result
}
