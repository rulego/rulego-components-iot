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
	"sort"
	"strconv"
	"strings"

	"github.com/rulego/rulego-components-iot/pkg/tsdb"
)

type pathTemplatePart struct {
	text string
	tag  string
}

type pathTemplateSegment []pathTemplatePart

type devicePathTemplate struct {
	segments []pathTemplateSegment
}

func compileDevicePathTemplate(raw string) (*devicePathTemplate, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("iotdb: devicePath is required for the tree model")
	}
	var segments []pathTemplateSegment
	var current pathTemplateSegment
	var literal strings.Builder
	flushLiteral := func() {
		if literal.Len() == 0 {
			return
		}
		current = append(current, pathTemplatePart{text: literal.String()})
		literal.Reset()
	}

	for i := 0; i < len(raw); {
		if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			rel := strings.IndexByte(raw[i+2:], '}')
			if rel < 0 {
				return nil, fmt.Errorf("iotdb: unterminated placeholder in devicePath")
			}
			end := i + 2 + rel
			content := strings.TrimSpace(raw[i+2 : end])
			if !strings.HasPrefix(content, "tags.") {
				return nil, fmt.Errorf("iotdb: devicePath placeholder %q must use tags.<name>", content)
			}
			name := strings.TrimSpace(strings.TrimPrefix(content, "tags."))
			if name == "" {
				return nil, fmt.Errorf("iotdb: devicePath placeholder has an empty tag name")
			}
			flushLiteral()
			current = append(current, pathTemplatePart{tag: name})
			i = end + 1
			continue
		}
		if raw[i] == '.' {
			flushLiteral()
			if len(current) == 0 {
				return nil, fmt.Errorf("iotdb: devicePath contains an empty path node")
			}
			segments = append(segments, current)
			current = nil
			i++
			continue
		}
		literal.WriteByte(raw[i])
		i++
	}
	flushLiteral()
	if len(current) == 0 {
		return nil, fmt.Errorf("iotdb: devicePath contains an empty path node")
	}
	segments = append(segments, current)
	if len(segments) == 0 {
		return nil, fmt.Errorf("iotdb: devicePath is empty")
	}
	if len(segments[0]) != 1 || segments[0][0].tag != "" || segments[0][0].text != "root" {
		return nil, fmt.Errorf("iotdb: devicePath must start with root")
	}
	return &devicePathTemplate{segments: segments}, nil
}

func (t *devicePathTemplate) render(tags map[string]string) (string, []string, error) {
	if t == nil || len(t.segments) == 0 {
		return "", nil, fmt.Errorf("iotdb: devicePath is not initialized")
	}
	quoted := "root"
	components := []string{"root"}
	for _, segment := range t.segments[1:] {
		var node strings.Builder
		for _, part := range segment {
			if part.tag != "" {
				value, ok := tags[part.tag]
				if !ok || value == "" {
					return "", nil, fmt.Errorf("iotdb: missing or empty tag %q for devicePath", part.tag)
				}
				if strings.IndexByte(value, 0) >= 0 {
					return "", nil, fmt.Errorf("iotdb: tag %q contains a NUL byte", part.tag)
				}
				node.WriteString(value)
				continue
			}
			if strings.IndexByte(part.text, 0) >= 0 {
				return "", nil, fmt.Errorf("iotdb: devicePath literal contains a NUL byte")
			}
			node.WriteString(part.text)
		}
		if node.Len() == 0 {
			return "", nil, fmt.Errorf("iotdb: devicePath contains an empty path node")
		}
		components = append(components, node.String())
		quoted += "." + quoteTreeNode(node.String())
	}
	return quoted, components, nil
}

func splitTreePath(path string) ([]string, error) {
	var parts []string
	var current strings.Builder
	inQuote := false
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '`':
			if inQuote && i+1 < len(path) && path[i+1] == '`' {
				current.WriteByte('`')
				i++
				continue
			}
			inQuote = !inQuote
		case '.':
			if inQuote {
				current.WriteByte('.')
				continue
			}
			part := current.String()
			if part == "" {
				return nil, fmt.Errorf("iotdb: invalid path %q", path)
			}
			parts = append(parts, part)
			current.Reset()
		default:
			current.WriteByte(path[i])
		}
	}
	if inQuote {
		return nil, fmt.Errorf("iotdb: unterminated quoted path node in %q", path)
	}
	part := current.String()
	if part == "" {
		return nil, fmt.Errorf("iotdb: invalid path %q", path)
	}
	parts = append(parts, part)
	return parts, nil
}

type treeDeviceSchema struct {
	aligned bool
	types   map[string]string
}

type treeWritePoint struct {
	device     string
	components []string
	aligned    bool
	timestamp  int64
	fields     map[string]interface{}
	fieldNames []string
}

func (d *driver) queryTreeMetadata(ctx context.Context, sql string) ([]string, []map[string]interface{}, error) {
	response, err := d.rest.post(ctx, pathTreeQuery, map[string]interface{}{"sql": sql}, false)
	if err != nil {
		return nil, nil, err
	}
	return decodeColumnarRows(response)
}

func (d *driver) loadTreeDeviceSchema(ctx context.Context, quotedPath string, components []string) (*treeDeviceSchema, error) {
	columns, rows, err := d.queryTreeMetadata(ctx, "SHOW DEVICES "+quotedPath)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, schemaMismatch("device %q does not exist", strings.Join(components, "."))
	}
	alignedIndex := findColumn(columns, "IsAligned")
	if alignedIndex < 0 {
		return nil, fmt.Errorf("SHOW DEVICES response is missing IsAligned")
	}
	aligned, err := parseBoolValue(rows[0][columns[alignedIndex]])
	if err != nil {
		return nil, fmt.Errorf("invalid IsAligned value: %w", err)
	}

	columns, rows, err = d.queryTreeMetadata(ctx, "SHOW TIMESERIES "+quotedPath+".*")
	if err != nil {
		return nil, err
	}
	seriesIndex := findColumn(columns, "Timeseries")
	typeIndex := findColumn(columns, "DataType")
	if seriesIndex < 0 || typeIndex < 0 {
		return nil, fmt.Errorf("SHOW TIMESERIES response is missing Timeseries or DataType")
	}
	types := make(map[string]string)
	for _, row := range rows {
		seriesPath, ok := row[columns[seriesIndex]].(string)
		if !ok || seriesPath == "" {
			return nil, fmt.Errorf("SHOW TIMESERIES response contains an invalid Timeseries value")
		}
		seriesParts, err := splitTreePath(seriesPath)
		if err != nil {
			return nil, err
		}
		if len(seriesParts) != len(components)+1 {
			continue
		}
		match := true
		for i := range components {
			if seriesParts[i] != components[i] {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		dataType, ok := row[columns[typeIndex]].(string)
		if !ok || dataType == "" {
			return nil, fmt.Errorf("SHOW TIMESERIES response contains an invalid DataType value")
		}
		types[seriesParts[len(components)]] = normalizeDataType(dataType)
	}
	return &treeDeviceSchema{aligned: aligned, types: types}, nil
}

func parseBoolValue(value interface{}) (bool, error) {
	switch v := value.(type) {
	case bool:
		return v, nil
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return false, fmt.Errorf("expected boolean, got %q", v)
		}
		return parsed, nil
	case json.Number:
		n, err := v.Int64()
		if err != nil || (n != 0 && n != 1) {
			return false, fmt.Errorf("expected boolean, got %q", v.String())
		}
		return n == 1, nil
	default:
		return false, fmt.Errorf("expected boolean, got %T", value)
	}
}

// treeSchemaFor returns the device schema, from the node cache when allowed.
// hits collects the cache keys that were served from the cache.
func (d *driver) treeSchemaFor(ctx context.Context, quotedPath string, components []string, useCache bool, hits map[string]struct{}) (*treeDeviceSchema, error) {
	key := deviceCacheKey(quotedPath)
	if useCache {
		if cached, ok := d.options.schemas.get(key); ok {
			hits[key] = struct{}{}
			return cached.(*treeDeviceSchema), nil
		}
	}
	schema, err := d.loadTreeDeviceSchema(ctx, quotedPath, components)
	if err != nil {
		return nil, err
	}
	d.options.schemas.put(key, schema)
	return schema, nil
}

func (d *driver) writeTreePoints(ctx context.Context, points []tsdb.SeriesPoint) error {
	if d.options.deviceTemplate == nil {
		return fmt.Errorf("iotdb: devicePath is required for the tree model")
	}
	times, err := d.pointTimes(points)
	if err != nil {
		return err
	}
	hits := make(map[string]struct{})
	err = d.writeTreeOnce(ctx, points, times, true, hits)
	if err != nil && len(hits) > 0 && shouldRefreshSchema(err) {
		d.options.schemas.invalidate(mapKeys(hits)...)
		err = d.writeTreeOnce(ctx, points, times, false, make(map[string]struct{}))
	}
	return err
}

func (d *driver) writeTreeOnce(ctx context.Context, points []tsdb.SeriesPoint, times []int64, useCache bool, hits map[string]struct{}) error {
	schemas := make(map[string]*treeDeviceSchema)
	seenKeys := make(map[string]struct{})
	writePoints := make([]treeWritePoint, 0, len(points))
	devices := make(map[string]struct{})

	for i, point := range points {
		quotedPath, components, err := d.options.deviceTemplate.render(point.Tags)
		if err != nil {
			return fmt.Errorf("iotdb: point %d: %w", i, err)
		}
		schema := schemas[quotedPath]
		if schema == nil {
			loaded, err := d.treeSchemaFor(ctx, quotedPath, components, useCache, hits)
			if err != nil {
				return fmt.Errorf("iotdb: devicePath %q: %w", strings.Join(components, "."), err)
			}
			schemas[quotedPath] = loaded
			schema = loaded
		}

		fields := make(map[string]interface{})
		fieldNames := make([]string, 0, len(point.Fields))
		for name, value := range point.Fields {
			if value == nil {
				continue
			}
			dataType, ok := schema.types[name]
			if !ok {
				return schemaMismatch("iotdb: point %d has unknown measurement %q for device %q", i, name, strings.Join(components, "."))
			}
			converted, err := coerceFieldValue(value, dataType, d.precision)
			if err != nil {
				return fmt.Errorf("iotdb: device %q measurement %q: %w", strings.Join(components, "."), name, err)
			}
			fields[name] = converted
			fieldNames = append(fieldNames, name)
		}
		if len(fieldNames) == 0 {
			return fmt.Errorf("iotdb: point %d for device %q has no writable fields", i, strings.Join(components, "."))
		}
		sort.Strings(fieldNames)

		timestamp := times[i]
		// Tree series are keyed by (device, measurement, time); different
		// measurements of the same device at the same time are allowed.
		for _, name := range fieldNames {
			key := encodeKeyParts(quotedPath, name, strconv.FormatInt(timestamp, 10))
			if _, duplicate := seenKeys[key]; duplicate {
				return fmt.Errorf("iotdb: duplicate primary key for device %q measurement %q at timestamp %d after conversion to %s precision", strings.Join(components, "."), name, timestamp, d.precision)
			}
			seenKeys[key] = struct{}{}
		}

		devices[quotedPath] = struct{}{}
		writePoints = append(writePoints, treeWritePoint{
			device:     quotedPath,
			components: components,
			aligned:    schema.aligned,
			timestamp:  timestamp,
			fields:     fields,
			fieldNames: fieldNames,
		})
	}

	batchSize := d.options.batchSize
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}
	if len(devices) == 1 {
		return d.writeTreeTablets(ctx, writePoints, schemas, batchSize)
	}
	return d.writeTreeRecords(ctx, writePoints, schemas, batchSize)
}

func (d *driver) writeTreeTablets(ctx context.Context, points []treeWritePoint, schemas map[string]*treeDeviceSchema, batchSize int) error {
	groups := make(map[string][]treeWritePoint)
	var keys []string
	for _, point := range points {
		key := encodeKeyParts(append([]string{point.device}, point.fieldNames...)...)
		if _, ok := groups[key]; !ok {
			keys = append(keys, key)
		}
		groups[key] = append(groups[key], point)
	}
	sort.Strings(keys)
	for _, key := range keys {
		group := groups[key]
		schema := schemas[group[0].device]
		fieldNames := group[0].fieldNames
		measurements := make([]string, len(fieldNames))
		dataTypes := make([]string, len(fieldNames))
		for i, name := range fieldNames {
			measurements[i] = quoteTreeNode(name)
			dataTypes[i] = schema.types[name]
		}
		for start := 0; start < len(group); start += batchSize {
			end := start + batchSize
			if end > len(group) {
				end = len(group)
			}
			timestamps := make([]int64, 0, end-start)
			values := make([][]interface{}, len(fieldNames))
			for _, point := range group[start:end] {
				timestamps = append(timestamps, point.timestamp)
			}
			for column, name := range fieldNames {
				columnValues := make([]interface{}, 0, end-start)
				for _, point := range group[start:end] {
					columnValues = append(columnValues, point.fields[name])
				}
				values[column] = columnValues
			}
			payload := map[string]interface{}{
				"device":       group[0].device,
				"measurements": measurements,
				"data_types":   dataTypes,
				"timestamps":   timestamps,
				"values":       values,
				"is_aligned":   group[0].aligned,
			}
			if _, err := d.rest.post(ctx, pathTreeInsertTablet, payload, true); err != nil {
				return fmt.Errorf("iotdb: device %q rows %d-%d: %w", strings.Join(group[0].components, "."), start, end-1, err)
			}
		}
	}
	return nil
}

func (d *driver) writeTreeRecords(ctx context.Context, points []treeWritePoint, schemas map[string]*treeDeviceSchema, batchSize int) error {
	byAlignment := map[bool][]treeWritePoint{}
	for _, point := range points {
		byAlignment[point.aligned] = append(byAlignment[point.aligned], point)
	}
	for _, aligned := range []bool{false, true} {
		group := byAlignment[aligned]
		for start := 0; start < len(group); start += batchSize {
			end := start + batchSize
			if end > len(group) {
				end = len(group)
			}
			chunk := group[start:end]
			devices := make([]string, 0, len(chunk))
			timestamps := make([]int64, 0, len(chunk))
			measurementsList := make([][]string, 0, len(chunk))
			dataTypesList := make([][]string, 0, len(chunk))
			valuesList := make([][]interface{}, 0, len(chunk))
			for _, point := range chunk {
				schema := schemas[point.device]
				measurements := make([]string, len(point.fieldNames))
				dataTypes := make([]string, len(point.fieldNames))
				values := make([]interface{}, len(point.fieldNames))
				for i, name := range point.fieldNames {
					measurements[i] = quoteTreeNode(name)
					dataTypes[i] = schema.types[name]
					values[i] = point.fields[name]
				}
				devices = append(devices, point.device)
				timestamps = append(timestamps, point.timestamp)
				measurementsList = append(measurementsList, measurements)
				dataTypesList = append(dataTypesList, dataTypes)
				valuesList = append(valuesList, values)
			}
			payload := map[string]interface{}{
				"devices":           devices,
				"timestamps":        timestamps,
				"measurements_list": measurementsList,
				"data_types_list":   dataTypesList,
				"values_list":       valuesList,
				"is_aligned":        aligned,
			}
			if _, err := d.rest.post(ctx, pathTreeInsertRecords, payload, true); err != nil {
				return fmt.Errorf("iotdb: tree batch %d-%d: %w", start, end-1, err)
			}
		}
	}
	return nil
}

func (d *driver) queryTree(ctx context.Context, sql string, rowLimit int) (*tsdb.QueryResult, error) {
	payload := map[string]interface{}{"sql": sql}
	if rowLimit > 0 {
		payload["row_limit"] = rowLimit
	}
	response, err := d.rest.post(ctx, pathTreeQuery, payload, false)
	if err != nil {
		return nil, err
	}
	return decodeTreeQueryResponse(response)
}

func decodeTreeQueryResponse(response map[string]interface{}) (*tsdb.QueryResult, error) {
	expressions, err := stringList(response["expressions"])
	if err != nil {
		return nil, fmt.Errorf("iotdb: invalid tree expressions: %w", err)
	}
	columnNames, err := stringList(response["column_names"])
	if err != nil {
		return nil, fmt.Errorf("iotdb: invalid tree column_names: %w", err)
	}
	if len(expressions) > 0 {
		return decodeTreeExpressionResponse(response, expressions)
	}
	if len(columnNames) > 0 {
		columns, rows, err := decodeColumnarRows(response)
		if err != nil {
			return nil, fmt.Errorf("iotdb: invalid tree query response: %w", err)
		}
		return &tsdb.QueryResult{Columns: columns, Rows: rows}, nil
	}
	if response["expressions"] == nil && response["column_names"] == nil {
		return nil, fmt.Errorf("iotdb: tree query response is missing expressions and column_names")
	}
	return &tsdb.QueryResult{Columns: []string{}, Rows: []map[string]interface{}{}}, nil
}

func decodeTreeExpressionResponse(response map[string]interface{}, expressions []string) (*tsdb.QueryResult, error) {
	dataTypes, err := stringList(response["data_types"])
	if err != nil {
		return nil, fmt.Errorf("iotdb: invalid tree data_types: %w", err)
	}
	if len(dataTypes) != 0 && len(dataTypes) != len(expressions) {
		return nil, fmt.Errorf("iotdb: data_types length %d does not match expressions length %d", len(dataTypes), len(expressions))
	}
	values, err := anyList(response["values"])
	if err != nil {
		return nil, fmt.Errorf("iotdb: invalid tree values: %w", err)
	}
	timestamps, err := anyList(response["timestamps"])
	if err != nil {
		return nil, fmt.Errorf("iotdb: invalid tree timestamps: %w", err)
	}
	hasValueRows := false
	for _, column := range values {
		items, ok := column.([]interface{})
		if !ok {
			return nil, fmt.Errorf("iotdb: tree values column is not an array")
		}
		if len(items) > 0 {
			hasValueRows = true
		}
	}
	withTime := timestamps != nil && (len(timestamps) > 0 || !hasValueRows)
	if withTime {
		columns := uniqueColumnNames(append([]string{"time"}, expressions...))
		if len(values) != 0 && len(values) != len(expressions) {
			return nil, fmt.Errorf("iotdb: tree values has %d columns, expected %d", len(values), len(expressions))
		}
		if len(values) == 0 && len(timestamps) > 0 {
			return nil, fmt.Errorf("iotdb: tree query response has timestamps but no value columns")
		}
		columnValues := make([][]interface{}, len(expressions))
		for i := range expressions {
			if i >= len(values) {
				columnValues[i] = []interface{}{}
				continue
			}
			items, ok := values[i].([]interface{})
			if !ok {
				return nil, fmt.Errorf("iotdb: tree values column %d is not an array", i)
			}
			if len(items) != len(timestamps) {
				return nil, fmt.Errorf("iotdb: tree value column %d has %d rows, expected %d", i, len(items), len(timestamps))
			}
			columnValues[i] = items
		}
		rows := make([]map[string]interface{}, 0, len(timestamps))
		for rowIndex, rawTime := range timestamps {
			timeValue, err := queryInteger(rawTime)
			if err != nil {
				return nil, fmt.Errorf("iotdb: tree timestamp at row %d: %w", rowIndex, err)
			}
			row := make(map[string]interface{}, len(columns))
			row[columns[0]] = timeValue
			for i := range expressions {
				name := columns[i+1]
				value, err := convertQueryValue(columnValues[i][rowIndex], dataTypeAt(dataTypes, i))
				if err != nil {
					return nil, fmt.Errorf("iotdb: tree column %q: %w", name, err)
				}
				row[name] = value
			}
			rows = append(rows, row)
		}
		return &tsdb.QueryResult{Columns: columns, Rows: rows}, nil
	}

	expressions = uniqueColumnNames(expressions)
	if len(values) != 0 && len(values) != len(expressions) {
		return nil, fmt.Errorf("iotdb: tree values has %d columns, expected %d", len(values), len(expressions))
	}
	columnValues := make([][]interface{}, len(expressions))
	rowCount := -1
	for i := range expressions {
		if i >= len(values) {
			columnValues[i] = []interface{}{}
		} else {
			items, ok := values[i].([]interface{})
			if !ok {
				return nil, fmt.Errorf("iotdb: tree values column %d is not an array", i)
			}
			columnValues[i] = items
		}
		if rowCount < 0 {
			rowCount = len(columnValues[i])
		} else if len(columnValues[i]) != rowCount {
			return nil, fmt.Errorf("iotdb: tree value columns have different row counts")
		}
	}
	if rowCount < 0 {
		rowCount = 0
	}
	rows := make([]map[string]interface{}, 0, rowCount)
	for rowIndex := 0; rowIndex < rowCount; rowIndex++ {
		row := make(map[string]interface{}, len(expressions))
		for i, name := range expressions {
			value, err := convertQueryValue(columnValues[i][rowIndex], dataTypeAt(dataTypes, i))
			if err != nil {
				return nil, fmt.Errorf("iotdb: tree column %q: %w", name, err)
			}
			row[name] = value
		}
		rows = append(rows, row)
	}
	return &tsdb.QueryResult{Columns: expressions, Rows: rows}, nil
}
