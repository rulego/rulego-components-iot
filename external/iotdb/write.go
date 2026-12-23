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
	"net/http"
	"strings"
	"time"

	"github.com/rulego/rulego"
	"github.com/rulego/rulego-components-iot/pkg/iot_points"
	"github.com/rulego/rulego-components-iot/pkg/tsdb"
	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/components/base"
	"github.com/rulego/rulego/utils/maps"
)

const (
	defaultServer    = "http://127.0.0.1:18080"
	defaultUsername  = "root"
	defaultPassword  = "root"
	defaultTimeoutMs = 10000
	defaultBatchSize = 1024
	defaultRowLimit  = 0
	refPrefix        = "ref://"
)

func init() {
	_ = rulego.Registry.Register(&WriteNode{})
}

// WriteConfig Apache IoTDB write connection configuration.
type WriteConfig struct {
	Model              string `json:"model" label:"Model" desc:"IoTDB data model: table or tree" required:"true"`
	Server             string `json:"server" label:"Server" desc:"IoTDB REST server URL, format: http://host:port" required:"true" ref:"primary"`
	Username           string `json:"username" label:"Username" desc:"IoTDB username" required:"true" ref:"shared"`
	Password           string `json:"password" label:"Password" desc:"IoTDB password" required:"true" ref:"shared"`
	DB                 string `json:"db" label:"DB" desc:"Database name (required for the table model)"`
	TimestampPrecision string `json:"timestampPrecision" label:"Timestamp Precision" desc:"Expected server timestamp precision: ms, us or ns. Empty uses the server setting; a different value is rejected"`
	TimeoutMs          int    `json:"timeoutMs" label:"Timeout (ms)" desc:"HTTP request timeout in milliseconds" ref:"shared"`
	BatchSize          int    `json:"batchSize" label:"Batch Size" desc:"Maximum rows per write request"`
	SchemaCacheTtlMs   int    `json:"schemaCacheTtlMs" label:"Schema Cache TTL (ms)" desc:"How long table and device schemas are cached; 0 uses 60000, a negative value disables the cache"`
	DevicePath         string `json:"devicePath" label:"Device Path" desc:"Tree model device path template, for example root.factory.${tags.site}.${tags.device}"`
	// Acquisition point array → SeriesPoint optional mapping (after configuring measurement, directly receive x/iotRead output)
	tsdb.AcquisitionMapping `json:",squash"`
}

// WriteNode receives msg.Data (JSON SeriesPoint array, acquisition points or
// line protocol text) and writes to Apache IoTDB.
type WriteNode struct {
	base.SharedNode[*restClient]
	Config         WriteConfig
	driverOptions  driverOptions
	deviceTemplate *devicePathTemplate
	schemas        *schemaCache
	clock          *timeAllocator
}

func (x *WriteNode) New() types.Node {
	return &WriteNode{
		Config: WriteConfig{
			Model:     modelTable,
			Server:    defaultServer,
			Username:  defaultUsername,
			Password:  defaultPassword,
			TimeoutMs: defaultTimeoutMs,
			BatchSize: defaultBatchSize,
		},
	}
}

func (x *WriteNode) Type() string {
	return "x/iotdbWrite"
}

func (x *WriteNode) Init(ruleConfig types.Config, configuration types.Configuration) error {
	if err := maps.Map2Struct(configuration, &x.Config); err != nil {
		return err
	}
	if err := normalizeWriteConfig(&x.Config); err != nil {
		return err
	}
	if x.Config.Model == modelTree {
		template, err := compileDevicePathTemplate(x.Config.DevicePath)
		if err != nil {
			return err
		}
		x.deviceTemplate = template
	}
	ttl := defaultSchemaCacheTTL
	if x.Config.SchemaCacheTtlMs > 0 {
		ttl = time.Duration(x.Config.SchemaCacheTtlMs) * time.Millisecond
	} else if x.Config.SchemaCacheTtlMs < 0 {
		ttl = 0
	}
	x.schemas = newSchemaCache(ttl)
	x.clock = &timeAllocator{}
	x.driverOptions = driverOptions{
		model:              x.Config.Model,
		timestampPrecision: x.Config.TimestampPrecision,
		batchSize:          x.Config.BatchSize,
		deviceTemplate:     x.deviceTemplate,
		schemas:            x.schemas,
		clock:              x.clock,
	}
	return initRESTClient(&x.SharedNode, ruleConfig, x.Type(), connectionConfig{
		server:    x.Config.Server,
		username:  x.Config.Username,
		password:  x.Config.Password,
		timeoutMs: x.Config.TimeoutMs,
	}, configuration)
}

func normalizeWriteConfig(config *WriteConfig) error {
	model, err := normalizeModel(config.Model)
	if err != nil {
		return err
	}
	config.Model = model
	connection := connectionConfig{
		server:    config.Server,
		username:  config.Username,
		password:  config.Password,
		timeoutMs: config.TimeoutMs,
	}
	if err := normalizeConnectionConfig(&connection); err != nil {
		return err
	}
	config.Server = connection.server
	config.TimeoutMs = connection.timeoutMs
	if strings.TrimSpace(config.TimestampPrecision) != "" {
		precision, err := normalizeTimestampPrecision(config.TimestampPrecision)
		if err != nil {
			return err
		}
		config.TimestampPrecision = precision
	} else {
		config.TimestampPrecision = ""
	}
	if config.BatchSize < 0 {
		return fmt.Errorf("iotdb: batchSize must not be negative")
	}
	if config.BatchSize == 0 {
		config.BatchSize = defaultBatchSize
	}
	switch model {
	case modelTable:
		if strings.TrimSpace(config.DB) == "" {
			return fmt.Errorf("iotdb: db is required for the table model")
		}
	}
	return nil
}

func (x *WriteNode) OnMsg(ctx types.RuleContext, msg types.RuleMsg) {
	client, err := x.SharedNode.GetSafely()
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	env := base.NodeUtils.GetEvnAndMetadata(ctx, msg)
	mapped, ok := x.mapData(msg.GetData(), env)
	if ok {
		msg.SetDataType(types.JSON)
		msg.SetData(mapped)
	}
	points, err := tsdb.ParsePoints(msg.GetData(), msg.DataType == types.JSON)
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	driver, err := newDriver(x.driverOptions, client)
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	if err := driver.WritePoints(ctx.GetContext(), x.Config.DB, points); err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	ctx.TellSuccess(msg)
}

// mapData applies the acquisition mapping. Flat rows without a timestamp are
// emitted with timestamp 0 so that the driver assigns each of them a unique
// write time in the server precision.
func (x *WriteNode) mapData(data string, env map[string]interface{}) (string, bool) {
	mapping := x.Config.AcquisitionMapping
	if x.Config.Model == modelTree {
		// Tree mapping is activated by devicePath rather than measurement.
		// SeriesPoint input (an object with a "fields" object) is written as
		// is; other input is mapped with a synthetic measurement, which the
		// tree writer ignores.
		if isSeriesPointInput(data) {
			return data, false
		}
		if mapping.Measurement == "" {
			mapping.Measurement = modelTree
		}
	}
	if !mapping.Enabled() {
		return data, false
	}
	if isAcquisitionPointArray(data) {
		return mapping.MapData(data, env)
	}
	rows, ok := flatRows(data)
	if !ok {
		return mapping.MapData(data, env)
	}
	if batch, ok := batchFlatRows(rows, mapping); ok {
		encoded, err := json.Marshal(batch)
		if err != nil {
			return data, false
		}
		mapped, ok := mapping.MapData(string(encoded), env)
		if !ok {
			return data, false
		}
		return mapped, true
	}
	points := make([]tsdb.SeriesPoint, 0, len(rows))
	for _, row := range rows {
		encoded, err := json.Marshal(row)
		if err != nil {
			return data, false
		}
		mapped, ok := mapping.MapData(string(encoded), env)
		if !ok {
			// Rows without business fields are skipped, as in MapData.
			continue
		}
		var rowPoints []tsdb.SeriesPoint
		if err := json.Unmarshal([]byte(mapped), &rowPoints); err != nil {
			return data, false
		}
		if !hasNumericTimestamp(row) {
			for i := range rowPoints {
				rowPoints[i].Timestamp = 0
			}
		}
		points = append(points, rowPoints...)
	}
	if len(points) == 0 {
		return data, false
	}
	encoded, err := json.Marshal(points)
	if err != nil {
		return data, false
	}
	return string(encoded), true
}

// batchFlatRows sets a zero timestamp on flat rows that have none so one
// MapData call can process the whole batch. Rows with a non-numeric timestamp,
// SeriesPoint-format rows, or field mappings that explicitly refer to the
// reserved timestamp key use the per-row fallback to preserve MapData behavior.
func batchFlatRows(rows []map[string]interface{}, mapping tsdb.AcquisitionMapping) ([]map[string]interface{}, bool) {
	for _, field := range mapping.Fields {
		if field.Key == "timestamp" || field.Source == "timestamp" {
			return nil, false
		}
	}
	normalized := make([]map[string]interface{}, len(rows))
	for i, row := range rows {
		if _, hasMeasurement := row["measurement"]; hasMeasurement {
			if _, hasFields := row["fields"]; hasFields {
				return nil, false
			}
		}
		if value, ok := row["timestamp"]; ok {
			if _, numeric := value.(float64); !numeric {
				return nil, false
			}
			normalized[i] = row
			continue
		}
		clone := make(map[string]interface{}, len(row)+1)
		for key, value := range row {
			clone[key] = value
		}
		clone["timestamp"] = float64(0)
		normalized[i] = clone
	}
	return normalized, true
}

func isAcquisitionPointArray(data string) bool {
	var datas []iot_points.Data
	return json.Unmarshal([]byte(data), &datas) == nil && len(datas) > 0 && datas[0].Name != ""
}

// flatRows parses a flat map or map array that is not already a SeriesPoint.
func flatRows(data string) ([]map[string]interface{}, bool) {
	var rows []map[string]interface{}
	if err := json.Unmarshal([]byte(data), &rows); err != nil {
		var row map[string]interface{}
		if err := json.Unmarshal([]byte(data), &row); err != nil || len(row) == 0 {
			return nil, false
		}
		rows = []map[string]interface{}{row}
	}
	if len(rows) == 0 || isSeriesPointRow(rows[0]) {
		return nil, false
	}
	return rows, true
}

func hasNumericTimestamp(row map[string]interface{}) bool {
	_, ok := row["timestamp"].(float64)
	return ok
}

func isSeriesPointRow(row map[string]interface{}) bool {
	fields, hasFields := row["fields"]
	if !hasFields {
		return false
	}
	_, hasMeasurement := row["measurement"]
	_, fieldsIsObject := fields.(map[string]interface{})
	return hasMeasurement || fieldsIsObject
}

// isSeriesPointInput reports whether data is a SeriesPoint object or array.
func isSeriesPointInput(data string) bool {
	var rows []map[string]interface{}
	if err := json.Unmarshal([]byte(data), &rows); err == nil {
		return len(rows) > 0 && isSeriesPointRow(rows[0])
	}
	var row map[string]interface{}
	if err := json.Unmarshal([]byte(data), &row); err == nil {
		return isSeriesPointRow(row)
	}
	return false
}

// connectionConfig holds the settings that define a shared REST client.
type connectionConfig struct {
	server    string
	username  string
	password  string
	timeoutMs int
}

func isRefServer(server string) bool {
	return strings.HasPrefix(strings.TrimSpace(server), refPrefix)
}

func normalizeConnectionConfig(config *connectionConfig) error {
	if config.timeoutMs < 0 {
		return fmt.Errorf("iotdb: timeoutMs must not be negative")
	}
	if config.timeoutMs == 0 {
		config.timeoutMs = defaultTimeoutMs
	}
	if isRefServer(config.server) {
		// The referenced node owns the endpoint and credentials.
		config.server = strings.TrimSpace(config.server)
		return nil
	}
	server, err := normalizeServerURL(config.server)
	if err != nil {
		return err
	}
	config.server = server
	if strings.TrimSpace(config.username) == "" {
		return fmt.Errorf("iotdb: username is required")
	}
	if config.password == "" {
		return fmt.Errorf("iotdb: password is required")
	}
	return nil
}

// initRESTClient registers the REST client as the shared resource of a node.
// The endpoint, credentials and timeout live in the shared client, so nodes
// that borrow it through ref:// use the connection settings of its owner.
func initRESTClient(shared *base.SharedNode[*restClient], ruleConfig types.Config, nodeType string, config connectionConfig, configuration types.Configuration) error {
	if err := shared.InitWithClose(ruleConfig, nodeType, config.server, ruleConfig.NodeClientInitNow, func() (*restClient, error) {
		transport := http.DefaultTransport
		if defaultTransport, ok := http.DefaultTransport.(*http.Transport); ok {
			transport = defaultTransport.Clone()
		}
		return newRESTClient(config.server, config.username, config.password, &http.Client{
			Timeout:   time.Duration(config.timeoutMs) * time.Millisecond,
			Transport: transport,
		})
	}, func(client *restClient) error {
		client.client.CloseIdleConnections()
		return nil
	}); err != nil {
		return err
	}
	shared.BindChain(configuration)
	return nil
}

func (x *WriteNode) GetInstance() (interface{}, error) {
	return x.SharedNode.GetInstance()
}

func (x *WriteNode) Destroy() {
	x.schemas.clear()
	_ = x.SharedNode.Close()
}

func (x *WriteNode) Desc() string {
	return "Apache IoTDB client for writing time-series data. Supports the table and tree models."
}
