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

// tableSchema holds the writable columns of a table. Table model identifiers
// are case-insensitive and DESCRIBE reports them in lower case, so all names
// are stored in lower case.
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
	for _, row := range rows {
		name, ok := row[columns[nameIndex]].(string)
		if !ok || name == "" {
			return nil, fmt.Errorf("DESCRIBE response contains an invalid column name")
		}
		name = foldIdentifier(name)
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
			tagTypes[name] = dataType
		case "FIELD":
			schema.fieldTypes[name] = dataType
		case "ATTRIBUTE":
			// Attributes are deliberately omitted from write requests so that
			// existing device attributes are preserved.
		default:
			// Ignore other column categories.
		}
	}
	schema.tagNames = make([]string, 0, len(tagTypes))
	for name := range tagTypes {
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

// foldIdentifier normalizes a table model identifier for matching.
func foldIdentifier(name string) string {
	return strings.ToLower(name)
}

func findColumn(columns []string, name string) int {
	for i, column := range columns {
		if strings.EqualFold(column, name) {
			return i
		}
	}
	return -1
}

// tableSchemaFor returns the table schema, from the node cache when allowed.
// hits collects the cache keys that were served from the cache.
func (d *driver) tableSchemaFor(ctx context.Context, db, table string, useCache bool, hits map[string]struct{}) (*tableSchema, error) {
	key := tableCacheKey(db, table)
	if useCache {
		if cached, ok := d.options.schemas.get(key); ok {
			hits[key] = struct{}{}
			return cached.(*tableSchema), nil
		}
	}
	schema, err := d.loadTableSchema(ctx, db, table)
	if err != nil {
		return nil, err
	}
	d.options.schemas.put(key, schema)
	return schema, nil
}

func (d *driver) writeTablePoints(ctx context.Context, db string, points []tsdb.SeriesPoint) error {
	if strings.TrimSpace(db) == "" {
		return fmt.Errorf("iotdb: database is required for the table model")
	}
	times, err := d.pointTimes(points)
	if err != nil {
		return err
	}
	hits := make(map[string]struct{})
	err = d.writeTableOnce(ctx, db, points, times, true, hits)
	if err != nil && len(hits) > 0 && shouldRefreshSchema(err) {
		d.options.schemas.invalidate(mapKeys(hits)...)
		err = d.writeTableOnce(ctx, db, points, times, false, make(map[string]struct{}))
	}
	return err
}

// foldNames lower-cases names and rejects names that collide after folding.
// The result maps the folded name to the original name.
func foldNames(kind string, index int, names []string) (map[string]string, error) {
	sort.Strings(names)
	folded := make(map[string]string, len(names))
	for _, name := range names {
		lower := foldIdentifier(name)
		if previous, ok := folded[lower]; ok {
			return nil, fmt.Errorf("iotdb: point %d has %s names %q and %q that refer to the same column", index, kind, previous, name)
		}
		folded[lower] = name
	}
	return folded, nil
}

func (d *driver) writeTableOnce(ctx context.Context, db string, points []tsdb.SeriesPoint, times []int64, useCache bool, hits map[string]struct{}) error {
	schemas := make(map[string]*tableSchema)
	groups := make(map[string]*tableWriteGroup)
	seenKeys := make(map[string]struct{}, len(points))

	for i, point := range points {
		if point.Measurement == "" {
			return fmt.Errorf("iotdb: point %d has an empty measurement", i)
		}
		table := foldIdentifier(point.Measurement)
		schema := schemas[table]
		if schema == nil {
			loaded, err := d.tableSchemaFor(ctx, db, table, useCache, hits)
			if err != nil {
				return fmt.Errorf("iotdb: describe table %q: %w", table, err)
			}
			schemas[table] = loaded
			schema = loaded
		}

		tags, err := foldNames("TAG", i, mapKeys(point.Tags))
		if err != nil {
			return err
		}
		for lower, name := range tags {
			if _, ok := schema.tagSet[lower]; !ok {
				return schemaMismatch("iotdb: point %d has unknown TAG %q for table %q", i, name, table)
			}
		}
		tagValues := make([]string, len(schema.tagNames))
		for j, lower := range schema.tagNames {
			name, ok := tags[lower]
			if !ok {
				return schemaMismatch("iotdb: point %d is missing TAG %q for table %q", i, lower, table)
			}
			tagValues[j] = point.Tags[name]
		}

		fieldsByName, err := foldNames("FIELD", i, mapKeys(point.Fields))
		if err != nil {
			return err
		}
		fields := make([]string, 0, len(fieldsByName))
		for lower, name := range fieldsByName {
			if _, ok := schema.fieldTypes[lower]; !ok {
				return schemaMismatch("iotdb: point %d has unknown FIELD %q for table %q", i, name, table)
			}
			if point.Fields[name] == nil {
				continue
			}
			fields = append(fields, lower)
		}
		sort.Strings(fields)
		if len(fields) == 0 {
			return fmt.Errorf("iotdb: point %d for table %q has no writable fields", i, table)
		}

		timestamp := times[i]
		keyParts := []string{db, table, strconv.FormatInt(timestamp, 10)}
		keyParts = append(keyParts, schema.tagNames...)
		keyParts = append(keyParts, tagValues...)
		primaryKey := encodeKeyParts(keyParts...)
		// Table rows are keyed by (time, tags). Reject duplicates instead of
		// silently merging rows that may carry different field sets.
		if _, duplicate := seenKeys[primaryKey]; duplicate {
			return fmt.Errorf("iotdb: duplicate primary key for table %q at timestamp %d after conversion to %s precision", table, timestamp, d.precision)
		}
		seenKeys[primaryKey] = struct{}{}

		fieldValues := make([]interface{}, len(fields))
		for j, lower := range fields {
			value, err := coerceFieldValue(point.Fields[fieldsByName[lower]], schema.fieldTypes[lower], d.precision)
			if err != nil {
				return fmt.Errorf("iotdb: table %q FIELD %q: %w", table, lower, err)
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
		batchSize = defaultBatchSize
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
