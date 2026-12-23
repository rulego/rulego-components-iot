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

// Package iotdb provides Apache IoTDB time-series database write and query
// nodes using the Table REST v1 and Tree REST v2 APIs.
package iotdb

import (
	"context"
	"fmt"

	"github.com/rulego/rulego-components-iot/pkg/tsdb"
)

type driverOptions struct {
	model string
	// timestampPrecision is the precision configured by the user. Empty means
	// the server precision is used; a non-empty value must match the server.
	timestampPrecision string
	batchSize          int
	deviceTemplate     *devicePathTemplate
	rowLimit           int
	// schemas is the node-level schema cache; nil disables caching.
	schemas *schemaCache
	// clock assigns unique write times to points without a timestamp; nil
	// uses a per-call allocator.
	clock *timeAllocator
}

// driver adapts tsdb.SeriesPoint and SQL queries to the IoTDB REST APIs.
type driver struct {
	options driverOptions
	rest    *restClient
	// precision is the resolved server precision for the current write.
	precision string
}

var _ tsdb.Driver = (*driver)(nil)

func newDriver(options driverOptions, rest *restClient) (*driver, error) {
	model, err := normalizeModel(options.model)
	if err != nil {
		return nil, err
	}
	if options.timestampPrecision != "" {
		precision, err := normalizeTimestampPrecision(options.timestampPrecision)
		if err != nil {
			return nil, err
		}
		options.timestampPrecision = precision
	}
	if options.batchSize < 0 {
		return nil, fmt.Errorf("iotdb: batchSize must not be negative")
	}
	if options.rowLimit < 0 {
		return nil, fmt.Errorf("iotdb: rowLimit must not be negative")
	}
	if rest == nil {
		return nil, fmt.Errorf("iotdb: REST client is not initialized")
	}
	options.model = model
	if options.batchSize == 0 {
		options.batchSize = defaultBatchSize
	}
	if options.clock == nil {
		options.clock = &timeAllocator{}
	}
	return &driver{options: options, rest: rest}, nil
}

// resolvePrecision reads the server timestamp precision and checks it against
// an explicitly configured value.
func (d *driver) resolvePrecision(ctx context.Context) (string, error) {
	server, err := d.rest.serverPrecision(ctx, d.options.model)
	if err != nil {
		return "", fmt.Errorf("iotdb: read server timestamp_precision: %w", err)
	}
	if configured := d.options.timestampPrecision; configured != "" && configured != server {
		return "", fmt.Errorf("iotdb: timestampPrecision %q does not match the server timestamp_precision %q; remove the setting or set it to %q", configured, server, server)
	}
	return server, nil
}

func (d *driver) WritePoints(ctx context.Context, db string, points []tsdb.SeriesPoint) error {
	if len(points) == 0 {
		return nil
	}
	precision, err := d.resolvePrecision(ctx)
	if err != nil {
		return err
	}
	d.precision = precision
	switch d.options.model {
	case modelTable:
		return d.writeTablePoints(ctx, db, points)
	case modelTree:
		return d.writeTreePoints(ctx, points)
	default:
		return fmt.Errorf("iotdb: unsupported model %q", d.options.model)
	}
}

func (d *driver) Query(ctx context.Context, db, sql string) (*tsdb.QueryResult, error) {
	switch d.options.model {
	case modelTable:
		return d.queryTable(ctx, db, sql, d.options.rowLimit)
	case modelTree:
		return d.queryTree(ctx, sql, d.options.rowLimit)
	default:
		return nil, fmt.Errorf("iotdb: unsupported model %q", d.options.model)
	}
}

// Close is a no-op because the REST client is owned by the RuleGo node.
func (d *driver) Close() error {
	return nil
}
