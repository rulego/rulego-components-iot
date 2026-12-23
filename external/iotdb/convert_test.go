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
		{"date string", "2024-02-29", "DATE", int64(20240229)},
		{"date integer", float64(20240101), "DATE", int64(20240101)},
		{"timestamp integer", float64(1767225600123), "TIMESTAMP", int64(1767225600123)},
		{"timestamp RFC 3339", "2026-01-01T00:00:00.123Z", "TIMESTAMP", int64(1767225600123)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := coerceFieldValue(tc.value, tc.dataType, precisionMS)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, got)
		})
	}

	_, err := coerceFieldValue(float64(9007199254740992), "INT64", precisionMS)
	assert.Error(t, err)
	_, err = coerceFieldValue("9007199254740992", "INT64", precisionMS)
	assert.NoError(t, err)
	_, err = coerceFieldValue(math.NaN(), "DOUBLE", precisionMS)
	assert.Error(t, err)
	_, err = coerceFieldValue("1e39", "FLOAT", precisionMS)
	assert.Error(t, err)
	_, err = coerceFieldValue("1e-50", "FLOAT", precisionMS)
	assert.Error(t, err)
	_, err = coerceFieldValue(1.5, "INT32", precisionMS)
	assert.Error(t, err)
	_, err = coerceFieldValue(1, "STRING", precisionMS)
	assert.Error(t, err)
	_, err = coerceFieldValue("2024-02-30", "DATE", precisionMS)
	assert.Error(t, err)
	_, err = coerceFieldValue([]byte("x"), "BLOB", precisionMS)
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
	assert.ErrorContains(t, err, "not a scalar",
		"a missing metadata key must fail instead of rendering as an empty string")

	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${msg.missing}", env)
	assert.Error(t, err)
	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${msg.nested}", env)
	assert.Error(t, err)
	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${unknown}", env)
	assert.Error(t, err)
	_, err = renderQueryTemplate("SELECT * FROM t WHERE id = ${msg", env)
	assert.Error(t, err)
}

func TestRenderQueryTemplateTyping(t *testing.T) {
	env := map[string]interface{}{
		"metadata": map[string]string{
			"n":     "2",
			"start": "1767225602000",
			"ratio": "-0.5",
			"code":  "007",
			"id":    "123",
			"name":  "a'b\"c`d",
			"bad":   "1 OR 1=1",
		},
	}
	cases := []struct {
		query    string
		expected string
	}{
		{"SELECT * FROM t LIMIT ${int(metadata.n)}", "SELECT * FROM t LIMIT 2"},
		{"SELECT * FROM t WHERE time >= ${int(metadata.start)}", "SELECT * FROM t WHERE time >= 1767225602000"},
		{"SELECT * FROM t WHERE v > ${float(metadata.ratio)}", "SELECT * FROM t WHERE v > -0.5"},
		{"SELECT * FROM t WHERE code = ${metadata.code}", "SELECT * FROM t WHERE code = '007'"},
		{"SELECT * FROM t WHERE n = ${metadata.n}", "SELECT * FROM t WHERE n = '2'"},
		{"SELECT * FROM t WHERE id = ${string(metadata.id)}", "SELECT * FROM t WHERE id = '123'"},
		{"SELECT * FROM t WHERE id = '${metadata.id}'", "SELECT * FROM t WHERE id = '123'"},
		{"SELECT * FROM t WHERE n = '${metadata.name}'", "SELECT * FROM t WHERE n = 'a''b\"c`d'"},
		{"SELECT * FROM t WHERE n = 'x-${metadata.name}-y'", "SELECT * FROM t WHERE n = 'x-a''b\"c`d-y'"},
		{`SELECT "${metadata.name}" FROM t`, `SELECT "a'b""c` + "`" + `d" FROM t`},
		{"SELECT v FROM root.`${metadata.name}`", "SELECT v FROM root.`a'b\"c``d`"},
		{"SELECT * FROM t WHERE a = 'it''s' AND b = ${metadata.bad}", "SELECT * FROM t WHERE a = 'it''s' AND b = '1 OR 1=1'"},
	}
	for _, tc := range cases {
		rendered, err := renderQueryTemplate(tc.query, env)
		require.NoError(t, err, tc.query)
		assert.Equal(t, tc.expected, rendered, tc.query)
	}
	_, err := renderQueryTemplate("SELECT * FROM t LIMIT ${int(metadata.bad)}", env)
	assert.Error(t, err)
	_, err = renderQueryTemplate("SELECT * FROM t WHERE v = ${int(metadata.name)}", env)
	assert.Error(t, err)
}

func TestRenderQueryTemplateExprEnvironment(t *testing.T) {
	env := map[string]interface{}{
		"metadata": map[string]string{"id": "123", "n": "5"},
		"msg": map[string]interface{}{
			"name":   "sensor",
			"active": true,
		},
		"vars":   map[string]interface{}{"limit": 2},
		"global": map[string]interface{}{"tenant": "acme"},
		"node1":  map[string]interface{}{"msg": map[string]interface{}{"device": "d1"}},
	}
	cases := []struct {
		query    string
		expected string
	}{
		{"SELECT * FROM t LIMIT ${vars.limit}", "SELECT * FROM t LIMIT 2"},
		{"SELECT * FROM t WHERE tenant = ${global.tenant}", "SELECT * FROM t WHERE tenant = 'acme'"},
		{"SELECT * FROM t WHERE device = ${node1.msg.device}", "SELECT * FROM t WHERE device = 'd1'"},
		{"SELECT * FROM t WHERE name = '${upper(msg.name)}'", "SELECT * FROM t WHERE name = 'SENSOR'"},
		{"SELECT * FROM t LIMIT ${int(metadata.n)}", "SELECT * FROM t LIMIT 5"},
		{"SELECT * FROM t WHERE id = ${string(metadata.id)}", "SELECT * FROM t WHERE id = '123'"},
		{"SELECT * FROM t WHERE flag = ${msg.active}", "SELECT * FROM t WHERE flag = TRUE"},
		{"SELECT * FROM t WHERE flag = ${!msg.active}", "SELECT * FROM t WHERE flag = FALSE"},
	}
	for _, tc := range cases {
		rendered, err := renderQueryTemplate(tc.query, env)
		require.NoError(t, err, tc.query)
		assert.Equal(t, tc.expected, rendered, tc.query)
	}
}

func TestRenderQueryTemplateMissingKeysFail(t *testing.T) {
	env := map[string]interface{}{
		"metadata": map[string]string{"deviceId": "d1"},
		"vars":     map[string]string{"site": "A"},
		"global":   map[string]string{"tenant": "acme"},
		"node1":    map[string]interface{}{"metadata": map[string]string{"id": "n1"}},
	}
	rendered, err := renderQueryTemplate(
		"SELECT * FROM t WHERE d = ${metadata.deviceId} AND s = ${vars.site} AND t = '${global.tenant}' AND n = ${node1.metadata.id}", env)
	require.NoError(t, err)
	assert.Equal(t, "SELECT * FROM t WHERE d = 'd1' AND s = 'A' AND t = 'acme' AND n = 'n1'", rendered)

	for _, query := range []string{
		"SELECT * FROM t WHERE d = ${metadata.devcieId}",
		"SELECT * FROM t WHERE d = '${metadata.devcieId}'",
		"SELECT * FROM t WHERE s = ${vars.missing}",
		"SELECT * FROM t WHERE t = ${global.missing}",
		"SELECT * FROM t WHERE n = ${node1.metadata.missing}",
	} {
		_, err := renderQueryTemplate(query, env)
		assert.ErrorContains(t, err, "not a scalar", query)
	}
	// The caller's environment is not modified.
	_, ok := env["metadata"].(map[string]string)
	assert.True(t, ok)
}

func TestCompileQueryTemplate(t *testing.T) {
	tmpl, err := compileQueryTemplate("SELECT * FROM t")
	require.NoError(t, err)
	assert.False(t, tmpl.hasVar())

	tmpl, err = compileQueryTemplate(`SELECT * FROM t WHERE n = ${"a}b" + msg.s} AND m = ${{"k": "v"}.k}`)
	require.NoError(t, err)
	assert.True(t, tmpl.hasVar())
	rendered, err := tmpl.render(map[string]interface{}{"msg": map[string]interface{}{"s": "c"}})
	require.NoError(t, err)
	assert.Equal(t, "SELECT * FROM t WHERE n = 'a}bc' AND m = 'v'", rendered)

	for _, invalid := range []string{
		"SELECT * FROM t WHERE id = ${msg",
		"SELECT * FROM t WHERE id = ${}",
		"SELECT * FROM t WHERE id = ${msg.a +}",
		`SELECT * FROM t WHERE id = ${"unterminated}`,
	} {
		_, err := compileQueryTemplate(invalid)
		assert.Error(t, err, invalid)
	}
}

func TestUniqueColumnNames(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, uniqueColumnNames([]string{"a", "b"}))
	assert.Equal(t, []string{"v", "v#2", "v#3"}, uniqueColumnNames([]string{"v", "v", "v"}))
	assert.Equal(t, []string{"v", "v#2", "v#3"}, uniqueColumnNames([]string{"v", "v#2", "v"}))
}

func TestPrecisionFromMagnitude(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	cases := map[int64]string{
		now.UnixMilli():                          precisionMS,
		now.UnixMicro():                          precisionUS,
		now.UnixNano():                           precisionNS,
		now.Add(-48 * time.Hour).UnixMicro():     precisionUS,
		now.Add(365 * 24 * time.Hour).UnixNano(): precisionNS,
	}
	for value, expected := range cases {
		got, err := precisionFromMagnitude(value, now)
		require.NoError(t, err)
		assert.Equal(t, expected, got, value)
	}
	_, err := precisionFromMagnitude(1, now)
	assert.Error(t, err)
}

func TestTimeAllocatorIsStrictlyIncreasing(t *testing.T) {
	clock := &timeAllocator{}
	previous := int64(0)
	for i := 0; i < 100; i++ {
		next, err := clock.next(precisionMS)
		require.NoError(t, err)
		assert.Greater(t, next, previous)
		previous = next
	}
	us, err := clock.next(precisionUS)
	require.NoError(t, err)
	assert.InDelta(t, time.Now().UnixMicro(), us, float64(time.Second/time.Microsecond))
}

func TestSchemaCache(t *testing.T) {
	assert.Nil(t, newSchemaCache(0))
	var disabled *schemaCache
	disabled.put("k", 1)
	_, ok := disabled.get("k")
	assert.False(t, ok)

	cache := newSchemaCache(20 * time.Millisecond)
	cache.put("k", 1)
	value, ok := cache.get("k")
	require.True(t, ok)
	assert.Equal(t, 1, value)
	cache.invalidate("k")
	_, ok = cache.get("k")
	assert.False(t, ok)

	cache.put("k", 2)
	time.Sleep(40 * time.Millisecond)
	_, ok = cache.get("k")
	assert.False(t, ok)

	cache.put("k", 3)
	cache.clear()
	_, ok = cache.get("k")
	assert.False(t, ok)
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

	duplicateColumns, duplicateRows, err := decodeTableRows(mustJSONObject(t, `{"column_names":["a","a"],"values":[[1,2]]}`))
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "a#2"}, duplicateColumns)
	assert.Equal(t, map[string]interface{}{"a": int64(1), "a#2": int64(2)}, duplicateRows[0])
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

func TestDecodeTreeFastLastAndAlignedResponses(t *testing.T) {
	fastLast := mustJSONObject(t, `{
		"expressions": ["Timeseries", "Value", "DataType"],
		"column_names": null,
		"data_types": ["TEXT", "TEXT", "TEXT"],
		"timestamps": [1767225601000],
		"values": [
			["root.sg.d1.voltage"],
			["2.5"],
			["DOUBLE"]
		]
	}`)
	result, err := decodeTreeQueryResponse(fastLast)
	require.NoError(t, err)
	assert.Equal(t, []string{"time", "Timeseries", "Value", "DataType"}, result.Columns)
	require.Len(t, result.Rows, 1)
	assert.Equal(t, int64(1767225601000), result.Rows[0]["time"])
	assert.Equal(t, "root.sg.d1.voltage", result.Rows[0]["Timeseries"])
	assert.Equal(t, "2.5", result.Rows[0]["Value"])
	assert.Equal(t, "DOUBLE", result.Rows[0]["DataType"])

	aligned := mustJSONObject(t, `{
		"expressions": ["Device", "voltage"],
		"column_names": null,
		"data_types": ["TEXT", "DOUBLE"],
		"timestamps": [1767225600000, 1767225601000],
		"values": [
			["root.sg.d1", "root.sg.d1"],
			[1.5, 2.5]
		]
	}`)
	result, err = decodeTreeQueryResponse(aligned)
	require.NoError(t, err)
	assert.Equal(t, []string{"time", "Device", "voltage"}, result.Columns)
	require.Len(t, result.Rows, 2)
	assert.Equal(t, "root.sg.d1", result.Rows[0]["Device"])
	assert.Equal(t, 1.5, result.Rows[0]["voltage"])
	assert.Equal(t, 2.5, result.Rows[1]["voltage"])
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
