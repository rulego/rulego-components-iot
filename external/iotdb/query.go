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
	"regexp"
	"strconv"
	"strings"

	"github.com/rulego/rulego"
	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/components/base"
	"github.com/rulego/rulego/utils/maps"
)

func init() {
	_ = rulego.Registry.Register(&QueryNode{})
}

// QueryConfig Apache IoTDB query configuration.
type QueryConfig struct {
	Model     string `json:"model" label:"Model" desc:"IoTDB data model: table or tree" required:"true"`
	Server    string `json:"server" label:"Server" desc:"IoTDB REST server URL, format: http://host:port" required:"true" ref:"primary"`
	Username  string `json:"username" label:"Username" desc:"IoTDB username" required:"true" ref:"shared"`
	Password  string `json:"password" label:"Password" desc:"IoTDB password" required:"true" ref:"shared"`
	DB        string `json:"db" label:"DB" desc:"Database name (required for the table model)"`
	TimeoutMs int    `json:"timeoutMs" label:"Timeout (ms)" desc:"HTTP request timeout in milliseconds" ref:"shared"`
	Query     string `json:"query" label:"Query" desc:"SQL query; ${metadata.key} and ${msg.path} are rendered as escaped literals, ${str:...} forces a string and ${num:...} a number" required:"true"`
	RowLimit  int    `json:"rowLimit" label:"Row Limit" desc:"Maximum rows a query may return; larger results fail with error 708. 0 uses the server default"`
}

// QueryNode executes SQL against Apache IoTDB and writes the unified
// tsdb.QueryResult to msg.Data.
type QueryNode struct {
	base.SharedNode[*restClient]
	Config        QueryConfig
	driverOptions driverOptions
}

func (x *QueryNode) New() types.Node {
	return &QueryNode{
		Config: QueryConfig{
			Model:     modelTable,
			Server:    defaultServer,
			Username:  defaultUsername,
			Password:  defaultPassword,
			TimeoutMs: defaultTimeoutMs,
			RowLimit:  defaultRowLimit,
		},
	}
}

func (x *QueryNode) Type() string {
	return "x/iotdbQuery"
}

func (x *QueryNode) Init(ruleConfig types.Config, configuration types.Configuration) error {
	if err := maps.Map2Struct(configuration, &x.Config); err != nil {
		return err
	}
	if err := normalizeQueryConfig(&x.Config); err != nil {
		return err
	}
	x.driverOptions = driverOptions{
		model:    x.Config.Model,
		rowLimit: x.Config.RowLimit,
	}
	return initRESTClient(&x.SharedNode, ruleConfig, x.Type(), connectionConfig{
		server:    x.Config.Server,
		username:  x.Config.Username,
		password:  x.Config.Password,
		timeoutMs: x.Config.TimeoutMs,
	}, configuration)
}

func normalizeQueryConfig(config *QueryConfig) error {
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
	if config.RowLimit < 0 {
		return fmt.Errorf("iotdb: rowLimit must not be negative")
	}
	if strings.TrimSpace(config.Query) == "" {
		return fmt.Errorf("iotdb: query is required")
	}
	if model == modelTable && strings.TrimSpace(config.DB) == "" {
		return fmt.Errorf("iotdb: db is required for the table model")
	}
	return nil
}

func (x *QueryNode) OnMsg(ctx types.RuleContext, msg types.RuleMsg) {
	client, err := x.SharedNode.GetSafely()
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	env := base.NodeUtils.GetEvnAndMetadata(ctx, msg)
	sql, err := renderQueryTemplate(x.Config.Query, env)
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	driver, err := newDriver(x.driverOptions, client)
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	result, err := driver.Query(ctx.GetContext(), x.Config.DB, sql)
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	data, err := json.Marshal(result)
	if err != nil {
		ctx.TellFailure(msg, fmt.Errorf("iotdb: encode query result: %w", err))
		return
	}
	msg.DataType = types.JSON
	msg.SetData(string(data))
	ctx.TellSuccess(msg)
}

func (x *QueryNode) GetInstance() (interface{}, error) {
	return x.SharedNode.GetInstance()
}

func (x *QueryNode) Destroy() {
	_ = x.SharedNode.Close()
}

func (x *QueryNode) Desc() string {
	return "Apache IoTDB client for querying time-series data. Supports the table and tree models."
}

// Placeholder rendering modes. ${str:...} always renders a string literal and
// ${num:...} requires a numeric value; an unprefixed placeholder renders native
// numbers and canonical decimal strings as numbers and other strings as
// string literals.
const (
	placeholderAuto   = ""
	placeholderString = "str"
	placeholderNumber = "num"
)

var (
	autoNumberPattern   = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	strictNumberPattern = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
)

// renderQueryTemplate substitutes ${metadata.key} and ${msg.path}
// placeholders. Placeholders inside a quoted SQL string, double-quoted
// identifier or backquoted tree node are escaped for that context; outside
// quotes, values are rendered as escaped literals (see the placeholder modes).
func renderQueryTemplate(query string, env map[string]interface{}) (string, error) {
	var builder strings.Builder
	var quote byte
	for i := 0; i < len(query); {
		c := query[i]
		if c == '$' && i+1 < len(query) && query[i+1] == '{' {
			relativeEnd := strings.IndexByte(query[i+2:], '}')
			if relativeEnd < 0 {
				return "", fmt.Errorf("iotdb: unterminated query template placeholder")
			}
			end := i + 2 + relativeEnd
			expression := strings.TrimSpace(query[i+2 : end])
			rendered, err := renderPlaceholder(expression, env, quote)
			if err != nil {
				return "", err
			}
			builder.WriteString(rendered)
			i = end + 1
			continue
		}
		switch {
		case quote == 0 && (c == '\'' || c == '"' || c == '`'):
			quote = c
		case quote != 0 && c == quote:
			// A doubled quote is an escaped quote and toggles twice.
			quote = 0
		}
		builder.WriteByte(c)
		i++
	}
	return builder.String(), nil
}

func renderPlaceholder(expression string, env map[string]interface{}, quote byte) (string, error) {
	mode := placeholderAuto
	if prefix, rest, ok := strings.Cut(expression, ":"); ok {
		if typed := strings.TrimSpace(prefix); typed == placeholderString || typed == placeholderNumber {
			mode = typed
			expression = strings.TrimSpace(rest)
		}
	}
	value, err := resolveTemplateValue(expression, env)
	if err != nil {
		return "", err
	}
	if quote != 0 {
		text, err := placeholderText(value)
		if err != nil {
			return "", fmt.Errorf("iotdb: placeholder %q: %w", expression, err)
		}
		if mode == placeholderNumber && !strictNumberPattern.MatchString(text) {
			return "", fmt.Errorf("iotdb: placeholder %q: %q is not a number", expression, text)
		}
		quoteText := string(quote)
		return strings.ReplaceAll(text, quoteText, quoteText+quoteText), nil
	}
	var literal string
	switch mode {
	case placeholderString:
		text, err := placeholderText(value)
		if err == nil {
			literal, err = quoteSQLLiteral(text)
		}
		if err != nil {
			return "", fmt.Errorf("iotdb: placeholder %q: %w", expression, err)
		}
	case placeholderNumber:
		text, err := placeholderText(value)
		if err != nil {
			return "", fmt.Errorf("iotdb: placeholder %q: %w", expression, err)
		}
		if _, isBool := value.(bool); isBool || !strictNumberPattern.MatchString(text) {
			return "", fmt.Errorf("iotdb: placeholder %q: %q is not a number", expression, text)
		}
		literal = text
	default:
		if text, ok := value.(string); ok && autoNumberPattern.MatchString(text) {
			literal = text
			break
		}
		literal, err = sqlLiteral(value)
		if err != nil {
			return "", fmt.Errorf("iotdb: placeholder %q: %w", expression, err)
		}
	}
	return literal, nil
}

// placeholderText returns the unquoted text form of a scalar value.
func placeholderText(value interface{}) (string, error) {
	switch v := value.(type) {
	case string:
		if strings.IndexByte(v, 0) >= 0 {
			return "", fmt.Errorf("value must not contain a NUL byte")
		}
		return v, nil
	case bool:
		return strconv.FormatBool(v), nil
	default:
		return sqlLiteral(value)
	}
}

func resolveTemplateValue(expression string, env map[string]interface{}) (interface{}, error) {
	if strings.HasPrefix(expression, "metadata.") {
		key := strings.TrimPrefix(expression, "metadata.")
		if key == "" {
			return nil, fmt.Errorf("iotdb: metadata placeholder has an empty key")
		}
		metadata, ok := env["metadata"]
		if !ok {
			return nil, fmt.Errorf("iotdb: metadata placeholder %q has no metadata", expression)
		}
		switch values := metadata.(type) {
		case map[string]string:
			value, ok := values[key]
			if !ok {
				return nil, fmt.Errorf("iotdb: metadata key %q is missing", key)
			}
			return value, nil
		case map[string]interface{}:
			value, ok := values[key]
			if !ok || value == nil {
				return nil, fmt.Errorf("iotdb: metadata key %q is missing", key)
			}
			return value, nil
		default:
			return nil, fmt.Errorf("iotdb: unsupported metadata container %T", metadata)
		}
	}
	if strings.HasPrefix(expression, "msg.") {
		path := strings.TrimPrefix(expression, "msg.")
		if path == "" {
			return nil, fmt.Errorf("iotdb: msg placeholder has an empty path")
		}
		root, ok := env["msg"]
		if !ok {
			return nil, fmt.Errorf("iotdb: msg placeholder %q has no message data", expression)
		}
		current := root
		for _, part := range strings.Split(path, ".") {
			if part == "" {
				return nil, fmt.Errorf("iotdb: msg path %q contains an empty segment", path)
			}
			switch object := current.(type) {
			case map[string]interface{}:
				value, ok := object[part]
				if !ok {
					return nil, fmt.Errorf("iotdb: msg path %q is missing", path)
				}
				current = value
			case map[string]string:
				value, ok := object[part]
				if !ok {
					return nil, fmt.Errorf("iotdb: msg path %q is missing", path)
				}
				current = value
			default:
				return nil, fmt.Errorf("iotdb: msg path %q does not exist", path)
			}
		}
		if current == nil {
			return nil, fmt.Errorf("iotdb: msg path %q is null", path)
		}
		return current, nil
	}
	return nil, fmt.Errorf("iotdb: unsupported query placeholder %q", expression)
}

func sqlLiteral(value interface{}) (string, error) {
	switch v := value.(type) {
	case string:
		return quoteSQLLiteral(v)
	case bool:
		if v {
			return "TRUE", nil
		}
		return "FALSE", nil
	case int:
		return strconv.FormatInt(int64(v), 10), nil
	case int8:
		return strconv.FormatInt(int64(v), 10), nil
	case int16:
		return strconv.FormatInt(int64(v), 10), nil
	case int32:
		return strconv.FormatInt(int64(v), 10), nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	case uint:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint8:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint16:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint32:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint64:
		return strconv.FormatUint(v, 10), nil
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return "", fmt.Errorf("value must be finite")
		}
		return strconv.FormatFloat(f, 'f', -1, 32), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", fmt.Errorf("value must be finite")
		}
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case json.Number:
		if _, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return v.String(), nil
		}
		f, err := strconv.ParseFloat(v.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return "", fmt.Errorf("invalid numeric value %q", v.String())
		}
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	default:
		return "", fmt.Errorf("value of type %T is not a scalar", value)
	}
}
