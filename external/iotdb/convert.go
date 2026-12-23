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
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	modelTable = "table"
	modelTree  = "tree"

	precisionMS = "ms"
	precisionUS = "us"
	precisionNS = "ns"

	maxSafeInteger = float64(1<<53 - 1)
)

var writableDataTypes = map[string]struct{}{
	"BOOLEAN":   {},
	"INT32":     {},
	"INT64":     {},
	"FLOAT":     {},
	"DOUBLE":    {},
	"TEXT":      {},
	"STRING":    {},
	"TIMESTAMP": {},
	"DATE":      {},
}

func normalizeModel(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return modelTable, nil
	}
	switch value {
	case modelTable, modelTree:
		return value, nil
	default:
		return "", fmt.Errorf("iotdb: unsupported model %q, expected table or tree", value)
	}
}

func normalizeTimestampPrecision(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return precisionMS, nil
	}
	switch value {
	case precisionMS, precisionUS, precisionNS:
		return value, nil
	default:
		return "", fmt.Errorf("iotdb: unsupported timestampPrecision %q, expected ms, us or ns", value)
	}
}

func precisionScale(precision string) (int64, error) {
	switch precision {
	case precisionMS:
		return int64(time.Millisecond), nil
	case precisionUS:
		return int64(time.Microsecond), nil
	case precisionNS:
		return 1, nil
	default:
		return 0, fmt.Errorf("iotdb: unsupported timestamp precision %q", precision)
	}
}

// convertTimestamp converts a RuleGo nanosecond timestamp into the configured
// IoTDB timestamp precision. Zero means the current time.
func convertTimestamp(timestamp int64, precision string) (int64, error) {
	if timestamp == 0 {
		timestamp = time.Now().UnixNano()
	}
	scale, err := precisionScale(precision)
	if err != nil {
		return 0, err
	}
	if scale == 1 {
		return timestamp, nil
	}
	result := timestamp / scale
	if timestamp < 0 && timestamp%scale != 0 {
		result--
	}
	return result, nil
}

func normalizeDataType(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}

func isWritableDataType(value string) bool {
	_, ok := writableDataTypes[normalizeDataType(value)]
	return ok
}

// coerceFieldValue converts a field value to the JSON value expected by the REST
// API for dataType. precision is the server timestamp precision.
func coerceFieldValue(value interface{}, dataType, precision string) (interface{}, error) {
	dataType = normalizeDataType(dataType)
	if !isWritableDataType(dataType) {
		return nil, fmt.Errorf("data type %s is not writable", dataType)
	}
	switch dataType {
	case "BOOLEAN":
		v, ok := value.(bool)
		if !ok {
			return nil, fmt.Errorf("expected BOOLEAN, got %T", value)
		}
		return v, nil
	case "INT32":
		n, err := coerceInteger(value, 32)
		if err != nil {
			return nil, err
		}
		return n, nil
	case "INT64":
		n, err := coerceInteger(value, 64)
		if err != nil {
			return nil, err
		}
		return n, nil
	case "FLOAT":
		return coerceFloat(value, 32)
	case "DOUBLE":
		return coerceFloat(value, 64)
	case "TEXT", "STRING":
		v, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("expected %s, got %T", dataType, value)
		}
		return v, nil
	case "TIMESTAMP":
		return coerceTimestampField(value, precision)
	case "DATE":
		return coerceDateField(value)
	default:
		return nil, fmt.Errorf("data type %s is not writable", dataType)
	}
}

func coerceInteger(value interface{}, bits int) (int64, error) {
	switch v := value.(type) {
	case int:
		return checkIntegerRange(int64(v), bits)
	case int8:
		return checkIntegerRange(int64(v), bits)
	case int16:
		return checkIntegerRange(int64(v), bits)
	case int32:
		return checkIntegerRange(int64(v), bits)
	case int64:
		return checkIntegerRange(v, bits)
	case uint:
		return checkUnsignedRange(uint64(v), bits)
	case uint8:
		return checkUnsignedRange(uint64(v), bits)
	case uint16:
		return checkUnsignedRange(uint64(v), bits)
	case uint32:
		return checkUnsignedRange(uint64(v), bits)
	case uint64:
		return checkUnsignedRange(v, bits)
	case float32:
		return integerFromFloat(float64(v), bits)
	case float64:
		return integerFromFloat(v, bits)
	case string:
		return parseIntegerString(v, bits)
	case json.Number:
		return parseIntegerString(v.String(), bits)
	default:
		return 0, fmt.Errorf("expected integer, got %T", value)
	}
}

func checkUnsignedRange(value uint64, bits int) (int64, error) {
	if value > math.MaxInt64 {
		return 0, fmt.Errorf("integer value %d is out of range", value)
	}
	return checkIntegerRange(int64(value), bits)
}

func checkIntegerRange(value int64, bits int) (int64, error) {
	if bits == 32 && (value < math.MinInt32 || value > math.MaxInt32) {
		return 0, fmt.Errorf("integer value %d is out of range for INT32", value)
	}
	return value, nil
}

func integerFromFloat(value float64, bits int) (int64, error) {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, fmt.Errorf("integer value must be finite")
	}
	if math.Trunc(value) != value {
		return 0, fmt.Errorf("integer value must not contain a fractional part")
	}
	if math.Abs(value) > maxSafeInteger {
		return 0, fmt.Errorf("integer value %v exceeds the safe float64 integer range; use a decimal string", value)
	}
	return checkIntegerRange(int64(value), bits)
}

func parseIntegerString(raw string, bits int) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, fmt.Errorf("integer value is empty")
	}
	value, err := strconv.ParseInt(raw, 10, bits)
	if err != nil {
		return 0, fmt.Errorf("invalid integer value %q: %w", raw, err)
	}
	return value, nil
}

func coerceFloat(value interface{}, bits int) (float64, error) {
	var f float64
	switch v := value.(type) {
	case int:
		f = float64(v)
	case int8:
		f = float64(v)
	case int16:
		f = float64(v)
	case int32:
		f = float64(v)
	case int64:
		f = float64(v)
	case uint:
		f = float64(v)
	case uint8:
		f = float64(v)
	case uint16:
		f = float64(v)
	case uint32:
		f = float64(v)
	case uint64:
		f = float64(v)
	case float32:
		f = float64(v)
	case float64:
		f = v
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid %s value %q: %w", floatTypeName(bits), v, err)
		}
		f = parsed
	case json.Number:
		parsed, err := strconv.ParseFloat(v.String(), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid %s value %q: %w", floatTypeName(bits), v.String(), err)
		}
		f = parsed
	default:
		return 0, fmt.Errorf("expected number, got %T", value)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%s value must be finite", floatTypeName(bits))
	}
	if bits == 32 {
		f32 := float32(f)
		if math.IsInf(float64(f32), 0) || math.IsNaN(float64(f32)) {
			return 0, fmt.Errorf("FLOAT value overflows the single-precision range")
		}
		if f != 0 && f32 == 0 {
			return 0, fmt.Errorf("FLOAT value underflows to zero")
		}
	}
	return f, nil
}

func floatTypeName(bits int) string {
	if bits == 32 {
		return "FLOAT"
	}
	return "DOUBLE"
}

func stringList(value interface{}) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	switch list := value.(type) {
	case []string:
		return append([]string(nil), list...), nil
	case []interface{}:
		result := make([]string, len(list))
		for i, item := range list {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("column name at index %d is not a string", i)
			}
			result[i] = s
		}
		return result, nil
	default:
		return nil, fmt.Errorf("expected string array, got %T", value)
	}
}

func anyList(value interface{}) ([]interface{}, error) {
	if value == nil {
		return nil, nil
	}
	list, ok := value.([]interface{})
	if !ok {
		return nil, fmt.Errorf("expected array, got %T", value)
	}
	return list, nil
}

// uniqueColumnNames keeps the first occurrence of a result column name and
// renames later duplicates to name#2, name#3, ... so that every value stays
// addressable in the row maps.
func uniqueColumnNames(columns []string) []string {
	seen := make(map[string]struct{}, len(columns))
	for _, column := range columns {
		seen[column] = struct{}{}
	}
	if len(seen) == len(columns) {
		return columns
	}
	result := make([]string, len(columns))
	used := make(map[string]struct{}, len(columns))
	for i, column := range columns {
		if _, duplicate := used[column]; !duplicate {
			used[column] = struct{}{}
			result[i] = column
			continue
		}
		for n := 2; ; n++ {
			candidate := column + "#" + strconv.Itoa(n)
			if _, taken := used[candidate]; taken {
				continue
			}
			if _, original := seen[candidate]; original {
				continue
			}
			used[candidate] = struct{}{}
			result[i] = candidate
			break
		}
	}
	return result
}

// coerceTimestampField accepts an integer epoch value in the server precision
// or an RFC 3339 string, which is converted to the server precision.
func coerceTimestampField(value interface{}, precision string) (int64, error) {
	if text, ok := value.(string); ok {
		trimmed := strings.TrimSpace(text)
		if parsed, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
			return convertTimestamp(parsed.UnixNano(), precision)
		}
		return parseIntegerString(trimmed, 64)
	}
	return coerceInteger(value, 64)
}

// coerceDateField accepts "YYYY-MM-DD" or the integer form YYYYMMDD and
// returns the YYYYMMDD integer used by the REST API.
func coerceDateField(value interface{}) (int64, error) {
	var year, month, day int
	switch v := value.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if parsed, err := time.Parse("2006-01-02", trimmed); err == nil {
			year, month, day = parsed.Year(), int(parsed.Month()), parsed.Day()
			break
		}
		n, err := parseIntegerString(trimmed, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid DATE value %q, expected YYYY-MM-DD", v)
		}
		year, month, day = int(n/10000), int(n/100%100), int(n%100)
	default:
		n, err := coerceInteger(value, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid DATE value: %w", err)
		}
		year, month, day = int(n/10000), int(n/100%100), int(n%100)
	}
	date := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	if year < 1000 || year > 9999 || date.Year() != year || int(date.Month()) != month || date.Day() != day {
		return 0, fmt.Errorf("invalid DATE value %04d-%02d-%02d", year, month, day)
	}
	return int64(year*10000 + month*100 + day), nil
}

func decodeTableRows(response map[string]interface{}) ([]string, []map[string]interface{}, error) {
	columns, err := stringList(response["column_names"])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid column_names: %w", err)
	}
	if columns == nil {
		return nil, nil, fmt.Errorf("missing column_names")
	}
	columns = uniqueColumnNames(columns)
	dataTypes, err := stringList(response["data_types"])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid data_types: %w", err)
	}
	if len(dataTypes) != 0 && len(dataTypes) != len(columns) {
		return nil, nil, fmt.Errorf("data_types length %d does not match columns length %d", len(dataTypes), len(columns))
	}
	values, err := anyList(response["values"])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid values: %w", err)
	}
	rows := make([]map[string]interface{}, 0, len(values))
	for rowIndex, rawRow := range values {
		rowValues, ok := rawRow.([]interface{})
		if !ok {
			return nil, nil, fmt.Errorf("row %d is not an array", rowIndex)
		}
		if len(rowValues) != len(columns) {
			return nil, nil, fmt.Errorf("row %d has %d values, expected %d", rowIndex, len(rowValues), len(columns))
		}
		row := make(map[string]interface{}, len(columns))
		for i, name := range columns {
			value, err := convertQueryValue(rowValues[i], dataTypeAt(dataTypes, i))
			if err != nil {
				return nil, nil, fmt.Errorf("column %q: %w", name, err)
			}
			row[name] = value
		}
		rows = append(rows, row)
	}
	return columns, rows, nil
}

func decodeColumnarRows(response map[string]interface{}) ([]string, []map[string]interface{}, error) {
	columns, err := stringList(response["column_names"])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid column_names: %w", err)
	}
	if columns == nil {
		return nil, nil, fmt.Errorf("missing column_names")
	}
	columns = uniqueColumnNames(columns)
	dataTypes, err := stringList(response["data_types"])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid data_types: %w", err)
	}
	if len(dataTypes) != 0 && len(dataTypes) != len(columns) {
		return nil, nil, fmt.Errorf("data_types length %d does not match columns length %d", len(dataTypes), len(columns))
	}
	values, err := anyList(response["values"])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid values: %w", err)
	}
	if len(values) != 0 && len(values) != len(columns) {
		return nil, nil, fmt.Errorf("values has %d columns, expected %d", len(values), len(columns))
	}
	columnValues := make([][]interface{}, len(columns))
	rowCount := 0
	for i := range columns {
		if i >= len(values) {
			columnValues[i] = []interface{}{}
			continue
		}
		items, ok := values[i].([]interface{})
		if !ok {
			return nil, nil, fmt.Errorf("values column %d is not an array", i)
		}
		columnValues[i] = items
		if i == 0 {
			rowCount = len(items)
		} else if len(items) != rowCount {
			return nil, nil, fmt.Errorf("values columns have different row counts")
		}
	}
	rows := make([]map[string]interface{}, 0, rowCount)
	for rowIndex := 0; rowIndex < rowCount; rowIndex++ {
		row := make(map[string]interface{}, len(columns))
		for i, name := range columns {
			value, err := convertQueryValue(columnValues[i][rowIndex], dataTypeAt(dataTypes, i))
			if err != nil {
				return nil, nil, fmt.Errorf("column %q: %w", name, err)
			}
			row[name] = value
		}
		rows = append(rows, row)
	}
	return columns, rows, nil
}

func dataTypeAt(dataTypes []string, index int) string {
	if index < len(dataTypes) {
		return dataTypes[index]
	}
	return ""
}

func convertQueryValue(value interface{}, dataType string) (interface{}, error) {
	if value == nil {
		return nil, nil
	}
	switch normalizeDataType(dataType) {
	case "BOOLEAN":
		switch v := value.(type) {
		case bool:
			return v, nil
		case string:
			parsed, err := strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("invalid BOOLEAN value %q", v)
			}
			return parsed, nil
		default:
			return nil, fmt.Errorf("expected BOOLEAN, got %T", value)
		}
	case "INT32":
		n, err := queryInteger(value)
		if err != nil {
			return nil, err
		}
		if n < math.MinInt32 || n > math.MaxInt32 {
			return nil, fmt.Errorf("INT32 value %d is out of range", n)
		}
		return n, nil
	case "INT64", "TIMESTAMP":
		return queryInteger(value)
	case "FLOAT", "DOUBLE":
		return queryFloat(value)
	case "TEXT", "STRING":
		v, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("expected %s, got %T", normalizeDataType(dataType), value)
		}
		return v, nil
	default:
		return genericJSONValue(value)
	}
}

func queryInteger(value interface{}) (int64, error) {
	switch v := value.(type) {
	case json.Number:
		return parseIntegerString(v.String(), 64)
	case string:
		return parseIntegerString(v, 64)
	case int:
		return int64(v), nil
	case int32:
		return int64(v), nil
	case int64:
		return v, nil
	case float64:
		if math.Trunc(v) != v || math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, fmt.Errorf("invalid integer value %v", v)
		}
		return int64(v), nil
	default:
		return 0, fmt.Errorf("expected integer, got %T", value)
	}
}

func queryFloat(value interface{}) (float64, error) {
	switch v := value.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(v.String(), 64)
		if err != nil {
			return 0, fmt.Errorf("invalid floating-point value %q", v.String())
		}
		return f, nil
	case string:
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid floating-point value %q", v)
		}
		return f, nil
	case float32:
		return float64(v), nil
	case float64:
		return v, nil
	case int:
		return float64(v), nil
	case int32:
		return float64(v), nil
	case int64:
		return float64(v), nil
	default:
		return 0, fmt.Errorf("expected number, got %T", value)
	}
}

func genericJSONValue(value interface{}) (interface{}, error) {
	switch v := value.(type) {
	case json.Number:
		if n, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return n, nil
		}
		if f, err := strconv.ParseFloat(v.String(), 64); err == nil {
			return f, nil
		}
		return nil, fmt.Errorf("invalid JSON number %q", v.String())
	case map[string]interface{}:
		result := make(map[string]interface{}, len(v))
		for key, item := range v {
			converted, err := genericJSONValue(item)
			if err != nil {
				return nil, err
			}
			result[key] = converted
		}
		return result, nil
	case []interface{}:
		result := make([]interface{}, len(v))
		for i, item := range v {
			converted, err := genericJSONValue(item)
			if err != nil {
				return nil, err
			}
			result[i] = converted
		}
		return result, nil
	default:
		return value, nil
	}
}

func quoteTableIdentifier(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}

func quoteTreeNode(value string) string {
	return "`" + strings.ReplaceAll(value, "`", "``") + "`"
}

func quoteSQLLiteral(value string) (string, error) {
	if strings.IndexByte(value, 0) >= 0 {
		return "", fmt.Errorf("SQL string literal must not contain a NUL byte")
	}
	return "'" + strings.ReplaceAll(value, "'", "''") + "'", nil
}

func encodeKeyParts(parts ...string) string {
	var builder strings.Builder
	for _, part := range parts {
		builder.WriteString(strconv.Itoa(len(part)))
		builder.WriteByte(':')
		builder.WriteString(part)
	}
	return builder.String()
}
