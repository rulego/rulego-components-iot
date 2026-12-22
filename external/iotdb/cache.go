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
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rulego/rulego-components-iot/pkg/tsdb"
)

const (
	defaultSchemaCacheTTL = time.Minute
	maxSchemaCacheEntries = 4096
)

// schemaCache is a node-level cache of table and device schemas with a TTL.
// Cached schema values are immutable after creation and may be shared between
// concurrent messages.
type schemaCache struct {
	ttl     time.Duration
	mu      sync.RWMutex
	entries map[string]schemaCacheEntry
}

type schemaCacheEntry struct {
	value   interface{}
	expires time.Time
}

func newSchemaCache(ttl time.Duration) *schemaCache {
	if ttl <= 0 {
		return nil
	}
	return &schemaCache{ttl: ttl, entries: make(map[string]schemaCacheEntry)}
}

func tableCacheKey(db, table string) string {
	return encodeKeyParts("table", db, table)
}

func deviceCacheKey(device string) string {
	return encodeKeyParts("device", device)
}

func (c *schemaCache) get(key string) (interface{}, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || time.Now().After(entry.expires) {
		return nil, false
	}
	return entry.value, true
}

func (c *schemaCache) put(key string, value interface{}) {
	if c == nil {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxSchemaCacheEntries {
		for k, entry := range c.entries {
			if now.After(entry.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxSchemaCacheEntries {
			c.entries = make(map[string]schemaCacheEntry)
		}
	}
	c.entries[key] = schemaCacheEntry{value: value, expires: now.Add(c.ttl)}
}

func (c *schemaCache) invalidate(keys ...string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, key := range keys {
		delete(c.entries, key)
	}
}

func (c *schemaCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]schemaCacheEntry)
}

// schemaMismatchError marks a validation failure against a schema that may be
// stale, such as an unknown column or a missing device.
type schemaMismatchError struct {
	err error
}

func (e *schemaMismatchError) Error() string {
	return e.err.Error()
}

func (e *schemaMismatchError) Unwrap() error {
	return e.err
}

func schemaMismatch(format string, args ...interface{}) error {
	return &schemaMismatchError{err: fmt.Errorf(format, args...)}
}

// shouldRefreshSchema reports whether a failed write should be retried once
// with freshly loaded schema.
func shouldRefreshSchema(err error) bool {
	var mismatch *schemaMismatchError
	return errors.As(err, &mismatch) || isSchemaError(err)
}

// timeAllocator assigns write times to points without a timestamp. Values are
// strictly increasing per node in the server precision, so several rows
// produced from one message (for example window outputs) keep their order
// and do not overwrite each other.
type timeAllocator struct {
	mu        sync.Mutex
	precision string
	last      int64
}

func (a *timeAllocator) next(precision string) (int64, error) {
	now, err := convertTimestamp(time.Now().UnixNano(), precision)
	if err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.precision != precision {
		a.precision = precision
		a.last = 0
	}
	if now <= a.last {
		now = a.last + 1
	}
	a.last = now
	return now, nil
}

// pointTime converts a RuleGo nanosecond timestamp to the server precision.
// Zero means "now" and is served by the allocator.
func (d *driver) pointTime(timestamp int64) (int64, error) {
	if timestamp == 0 {
		return d.options.clock.next(d.precision)
	}
	return convertTimestamp(timestamp, d.precision)
}

// pointTimes resolves the write time of every point once, so that a retry
// after a schema refresh writes the same rows.
func (d *driver) pointTimes(points []tsdb.SeriesPoint) ([]int64, error) {
	times := make([]int64, len(points))
	for i, point := range points {
		timestamp, err := d.pointTime(point.Timestamp)
		if err != nil {
			return nil, err
		}
		times[i] = timestamp
	}
	return times, nil
}

func mapKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	return keys
}
