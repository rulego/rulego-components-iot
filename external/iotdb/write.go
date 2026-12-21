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
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rulego/rulego"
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
)

func init() {
	_ = rulego.Registry.Register(&WriteNode{})
}

// WriteConfig Apache IoTDB write connection configuration.
type WriteConfig struct {
	Model              string `json:"model" label:"Model" desc:"IoTDB data model: table or tree" required:"true"`
	Server             string `json:"server" label:"Server" desc:"IoTDB REST server URL, format: http://host:port" required:"true" ref:"primary"`
	Username           string `json:"username" label:"Username" desc:"IoTDB username" required:"true"`
	Password           string `json:"password" label:"Password" desc:"IoTDB password" required:"true" ref:"shared"`
	DB                 string `json:"db" label:"DB" desc:"Database name (required for the table model)"`
	TimestampPrecision string `json:"timestampPrecision" label:"Timestamp Precision" desc:"IoTDB server timestamp precision: ms, us or ns"`
	TimeoutMs          int    `json:"timeoutMs" label:"Timeout (ms)" desc:"HTTP request timeout in milliseconds"`
	BatchSize          int    `json:"batchSize" label:"Batch Size" desc:"Maximum rows per write request"`
	DevicePath         string `json:"devicePath" label:"Device Path" desc:"Tree model device path template, for example root.factory.${tags.site}.${tags.device}"`
	// Acquisition point array → SeriesPoint optional mapping (after configuring measurement, directly receive x/iotRead output)
	tsdb.AcquisitionMapping `json:",squash"`
}

// WriteNode receives msg.Data (JSON SeriesPoint array, acquisition points or
// line protocol text) and writes to Apache IoTDB.
type WriteNode struct {
	base.SharedNode[*http.Client]
	Config         WriteConfig
	driverOptions  driverOptions
	deviceTemplate *devicePathTemplate
}

func (x *WriteNode) New() types.Node {
	return &WriteNode{
		Config: WriteConfig{
			Model:              modelTable,
			Server:             defaultServer,
			Username:           defaultUsername,
			Password:           defaultPassword,
			TimestampPrecision: precisionMS,
			TimeoutMs:          defaultTimeoutMs,
			BatchSize:          defaultBatchSize,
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
	x.driverOptions = driverOptions{
		model:              x.Config.Model,
		server:             x.Config.Server,
		username:           x.Config.Username,
		password:           x.Config.Password,
		timestampPrecision: x.Config.TimestampPrecision,
		batchSize:          x.Config.BatchSize,
		deviceTemplate:     x.deviceTemplate,
	}
	if err := initHTTPClient(&x.SharedNode, ruleConfig, x.Type(), x.Config.Server, x.Config.TimeoutMs, configuration); err != nil {
		return err
	}
	return nil
}

func normalizeWriteConfig(config *WriteConfig) error {
	model, err := normalizeModel(config.Model)
	if err != nil {
		return err
	}
	config.Model = model
	server, err := normalizeServerURL(config.Server)
	if err != nil {
		return err
	}
	config.Server = server
	if strings.TrimSpace(config.Username) == "" {
		return fmt.Errorf("iotdb: username is required")
	}
	if config.Password == "" {
		return fmt.Errorf("iotdb: password is required")
	}
	precision, err := normalizeTimestampPrecision(config.TimestampPrecision)
	if err != nil {
		return err
	}
	config.TimestampPrecision = precision
	if config.TimeoutMs < 0 {
		return fmt.Errorf("iotdb: timeoutMs must not be negative")
	}
	if config.TimeoutMs == 0 {
		config.TimeoutMs = defaultTimeoutMs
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
	case modelTree:
		if _, err := compileDevicePathTemplate(config.DevicePath); err != nil {
			return err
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

func (x *WriteNode) mapData(data string, env map[string]interface{}) (string, bool) {
	if x.Config.Model == modelTable {
		return x.Config.MapData(data, env)
	}
	// Tree mapping is activated by devicePath rather than measurement. A
	// synthetic measurement enables the shared AcquisitionMapping converter;
	// the resulting measurement is ignored by the tree writer, while the
	// mapped tags and fields feed the device path and measurements.
	mapping := x.Config.AcquisitionMapping
	if mapping.Measurement == "" {
		mapping.Measurement = modelTree
	}
	return mapping.MapData(data, env)
}

func initHTTPClient(shared *base.SharedNode[*http.Client], ruleConfig types.Config, nodeType, server string, timeoutMs int, configuration types.Configuration) error {
	if err := shared.InitWithClose(ruleConfig, nodeType, server, ruleConfig.NodeClientInitNow, func() (*http.Client, error) {
		transport := http.DefaultTransport
		if defaultTransport, ok := http.DefaultTransport.(*http.Transport); ok {
			transport = defaultTransport.Clone()
		}
		return &http.Client{
			Timeout:   time.Duration(timeoutMs) * time.Millisecond,
			Transport: transport,
		}, nil
	}, func(client *http.Client) error {
		client.CloseIdleConnections()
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
	_ = x.SharedNode.Close()
}

func (x *WriteNode) Desc() string {
	return "Apache IoTDB client for writing time-series data. Supports the table and tree models."
}
