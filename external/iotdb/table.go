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
	"sort"
	"strconv"
	"strings"

	"github.com/rulego/rulego-components-iot/pkg/tsdb"
)

type tableSchema struct {
	tagNames   []string
	tagTypes   []string
	tagSet     map[string]struct{}
	fieldTypes map[string]string
}

type tableRow struct {
	timestamp   int64
	tagValues   []string
	fieldValues []interface{}
}

type tableWriteGroup struct {
	table      string
	schema     *tableSchema
	fieldNames []string
	rows       []tableRow
}

func (d *driver) loadTableSchema(ctx context.Context, db, table string) (*tableSchema, error) {
	if table == "" {
		return nil, fmt.Errorf("table name is empty")
	}
	response, err := d.rest.post(ctx, pathTableQuery, map[string]interface{}{
		"database": db,
		"sql":      "DESCRIBE " + quoteTableIdentifier(table),
	}, false)
	if err != nil {
		return nil, err
	}
	columns, rows, err := decodeTableRows(response)
	if err != nil {
		return nil, fmt.Errorf("invalid DESCRIBE response: %w", err)
	}
	nameIndex := findColumn(columns, "ColumnName")
	typeIndex := findColumn(columns, "DataType")
	categoryIndex := findColumn(columns, "Category")
	if nameIndex < 0 || typeIndex < 0 || categoryIndex < 0 {
		return nil, fmt.Errorf("DESCRIBE response is missing ColumnName, DataType or Category")
	}
	schema := &tableSchema{
		tagSet:     make(map[string]struct{}),
		fieldTypes: make(map[string]string),
	}
	tagTypes := make(map[string]string)
	seenTags := make(map[string]struct{})
	for _, row := range rows {
		name, ok := row[columns[nameIndex]].(string)
		if !ok || name == "" {
			return nil, fmt.Errorf("DESCRIBE response contains an invalid column name")
		}
		dataType, _ := row[columns[typeIndex]].(string)
		dataType = normalizeDataType(dataType)
		category, _ := row[columns[categoryIndex]].(string)
		switch strings.ToUpper(strings.TrimSpace(category)) {
		case "TIME":
			continue
		case "TAG":
			if dataType != "STRING" {
				return nil, fmt.Errorf("TAG column %q has unsupported data type %s", name, dataType)
			}
			seenTags[name] = struct{}{}
			tagTypes[name] = dataType
		case "FIELD":
			schema.fieldTypes[name] = dataType
		case "ATTRIBUTE":
			// Attributes are deliberately omitted from write requests so that
			// existing device attributes are preserved.
		default:
			// Ignore future or generated column categories unless they are
			// explicitly requested as tags or fields.
		}
	}
	schema.tagNames = make([]string, 0, len(seenTags))
	for name := range seenTags {
		schema.tagNames = append(schema.tagNames, name)
	}
	sort.Strings(schema.tagNames)
	schema.tagTypes = make([]string, 0, len(schema.tagNames))
	for _, name := range schema.tagNames {
		schema.tagSet[name] = struct{}{}
		schema.tagTypes = append(schema.tagTypes, tagTypes[name])
	}
	return schema, nil
}

func findColumn(columns []string, name string) int {
	for i, column := range columns {
		if strings.EqualFold(column, name) {
			return i
		}
	}
	return -1
}

func (d *driver) writeTablePoints(ctx context.Context, db string, points []tsdb.SeriesPoint) error {
	if strings.TrimSpace(db) == "" {
		return fmt.Errorf("iotdb: database is required for the table model")
	}
	schemas := make(map[string]*tableSchema)
	groups := make(map[string]*tableWriteGroup)
	seenKeys := make(map[string]struct{}, len(points))

	for i, point := range points {
		if point.Measurement == "" {
			return fmt.Errorf("iotdb: point %d has an empty measurement", i)
		}
		table := point.Measurement
		schema := schemas[table]
		if schema == nil {
			loaded, err := d.loadTableSchema(ctx, db, table)
			if err != nil {
				return fmt.Errorf("iotdb: describe table %q: %w", table, err)
			}
			schemas[table] = loaded
			schema = loaded
		}

		for name := range point.Tags {
			if _, ok := schema.tagSet[name]; !ok {
				return fmt.Errorf("iotdb: point %d has unknown TAG %q for table %q", i, name, table)
			}
		}
		tagValues := make([]string, len(schema.tagNames))
		for j, name := range schema.tagNames {
			value, ok := point.Tags[name]
			if !ok {
				return fmt.Errorf("iotdb: point %d is missing TAG %q for table %q", i, name, table)
			}
			tagValues[j] = value
		}

		fields := make([]string, 0, len(point.Fields))
		for name, value := range point.Fields {
			if _, ok := schema.fieldTypes[name]; !ok {
				return fmt.Errorf("iotdb: point %d has unknown FIELD %q for table %q", i, name, table)
			}
			if value == nil {
				continue
			}
			fields = append(fields, name)
		}
		sort.Strings(fields)
		if len(fields) == 0 {
			return fmt.Errorf("iotdb: point %d for table %q has no writable fields", i, table)
		}

		timestamp, err := convertTimestamp(point.Timestamp, d.options.timestampPrecision)
		if err != nil {
			return err
		}
		keyParts := []string{db, table, strconv.FormatInt(timestamp, 10)}
		keyParts = append(keyParts, schema.tagNames...)
		keyParts = append(keyParts, tagValues...)
		primaryKey := encodeKeyParts(keyParts...)
		if _, duplicate := seenKeys[primaryKey]; duplicate {
			return fmt.Errorf("iotdb: duplicate primary key for table %q at timestamp %d", table, timestamp)
		}
		seenKeys[primaryKey] = struct{}{}

		fieldValues := make([]interface{}, len(fields))
		for j, name := range fields {
			value, err := coerceFieldValue(point.Fields[name], schema.fieldTypes[name])
			if err != nil {
				return fmt.Errorf("iotdb: table %q FIELD %q: %w", table, name, err)
			}
			fieldValues[j] = value
		}

		groupKey := encodeKeyParts(append([]string{table}, fields...)...)
		group := groups[groupKey]
		if group == nil {
			group = &tableWriteGroup{
				table:      table,
				schema:     schema,
				fieldNames: append([]string(nil), fields...),
			}
			groups[groupKey] = group
		}
		group.rows = append(group.rows, tableRow{
			timestamp:   timestamp,
			tagValues:   tagValues,
			fieldValues: fieldValues,
		})
	}

	groupKeys := make([]string, 0, len(groups))
	for key := range groups {
		groupKeys = append(groupKeys, key)
	}
	sort.Strings(groupKeys)
	batchSize := d.options.batchSize
	if batchSize <= 0 {
		batchSize = 1024
	}
	for _, key := range groupKeys {
		group := groups[key]
		columnNames := append(append([]string(nil), group.schema.tagNames...), group.fieldNames...)
		columnCategories := make([]string, 0, len(columnNames))
		dataTypes := make([]string, 0, len(columnNames))
		for range group.schema.tagNames {
			columnCategories = append(columnCategories, "TAG")
		}
		dataTypes = append(dataTypes, group.schema.tagTypes...)
		for _, name := range group.fieldNames {
			columnCategories = append(columnCategories, "FIELD")
			dataTypes = append(dataTypes, group.schema.fieldTypes[name])
		}
		for start := 0; start < len(group.rows); start += batchSize {
			end := start + batchSize
			if end > len(group.rows) {
				end = len(group.rows)
			}
			timestamps := make([]int64, 0, end-start)
			values := make([][]interface{}, 0, end-start)
			for _, row := range group.rows[start:end] {
				timestamps = append(timestamps, row.timestamp)
				rowValues := make([]interface{}, 0, len(row.tagValues)+len(row.fieldValues))
				rowValues = append(rowValues, row.tagValuesToInterfaces()...)
				rowValues = append(rowValues, row.fieldValues...)
				values = append(values, rowValues)
			}
			payload := map[string]interface{}{
				"database":          db,
				"table":             group.table,
				"timestamps":        timestamps,
				"column_names":      columnNames,
				"column_categories": columnCategories,
				"data_types":        dataTypes,
				"values":            values,
			}
			if _, err := d.rest.post(ctx, pathTableInsertTablet, payload, true); err != nil {
				return fmt.Errorf("iotdb: table %q rows %d-%d: %w", group.table, start, end-1, err)
			}
		}
	}
	return nil
}

func (r tableRow) tagValuesToInterfaces() []interface{} {
	values := make([]interface{}, len(r.tagValues))
	for i, value := range r.tagValues {
		values[i] = value
	}
	return values
}

func (d *driver) queryTable(ctx context.Context, db, sql string, rowLimit int) (*tsdb.QueryResult, error) {
	if strings.TrimSpace(db) == "" {
		return nil, fmt.Errorf("iotdb: database is required for the table model")
	}
	payload := map[string]interface{}{
		"database": db,
		"sql":      sql,
	}
	if rowLimit > 0 {
		payload["row_limit"] = rowLimit
	}
	response, err := d.rest.post(ctx, pathTableQuery, payload, false)
	if err != nil {
		return nil, err
	}
	columns, rows, err := decodeTableRows(response)
	if err != nil {
		return nil, fmt.Errorf("iotdb: invalid table query response: %w", err)
	}
	return &tsdb.QueryResult{Columns: columns, Rows: rows}, nil
}
