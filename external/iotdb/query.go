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

	"github.com/rulego/rulego"
	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/components/base"
	"github.com/rulego/rulego/utils/el"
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
	Query     string `json:"query" label:"Query" desc:"SQL query; ${...} uses expr-lang expressions over the RuleGo environment and is rendered as a SQL-safe literal" required:"true"`
	RowLimit  int    `json:"rowLimit" label:"Row Limit" desc:"Maximum rows a query may return; larger results fail with error 708. 0 uses the server default"`
}

// QueryNode executes SQL against Apache IoTDB and writes the unified
// tsdb.QueryResult to msg.Data.
type QueryNode struct {
	base.SharedNode[*restClient]
	Config        QueryConfig
	driverOptions driverOptions
	queryTemplate *queryTemplate
	queryHasVar   bool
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
	queryTemplate, err := compileQueryTemplate(x.Config.Query)
	if err != nil {
		return err
	}
	x.queryTemplate = queryTemplate
	x.queryHasVar = queryTemplate.hasVar()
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
	sql := x.Config.Query
	if x.queryHasVar {
		env := base.NodeUtils.GetEvnAndMetadata(ctx, msg)
		sql, err = x.queryTemplate.render(env)
		if err != nil {
			ctx.TellFailure(msg, err)
			return
		}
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

// queryTemplate is a SQL query split into literal text and ${...}
// placeholders. Each placeholder is compiled once at Init with RuleGo's
// utils/el expression engine and remembers the SQL quote context it appears in.
type queryTemplate struct {
	segments []querySegment
}

type querySegment struct {
	text       string
	expression string
	program    *el.ExprTemplate
	quote      byte
}

// compileQueryTemplate parses ${...} placeholders. Placeholders inside a quoted
// SQL string, double-quoted identifier or backquoted tree node are escaped for
// that context at render time; outside quotes, values are rendered as SQL
// literals.
func compileQueryTemplate(query string) (*queryTemplate, error) {
	tmpl := &queryTemplate{}
	var text strings.Builder
	var quote byte
	for i := 0; i < len(query); {
		c := query[i]
		if c == '$' && i+1 < len(query) && query[i+1] == '{' {
			end, err := placeholderEnd(query, i+2)
			if err != nil {
				return nil, err
			}
			expression := strings.TrimSpace(query[i+2 : end])
			if expression == "" {
				return nil, fmt.Errorf("iotdb: empty query template placeholder")
			}
			program, err := el.NewExprTemplate(expression)
			if err != nil {
				return nil, fmt.Errorf("iotdb: placeholder %q: %w", expression, err)
			}
			if text.Len() > 0 {
				tmpl.segments = append(tmpl.segments, querySegment{text: text.String()})
				text.Reset()
			}
			tmpl.segments = append(tmpl.segments, querySegment{
				expression: expression,
				program:    program,
				quote:      quote,
			})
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
		text.WriteByte(c)
		i++
	}
	if text.Len() > 0 {
		tmpl.segments = append(tmpl.segments, querySegment{text: text.String()})
	}
	return tmpl, nil
}

// placeholderEnd returns the index of the '}' that closes a placeholder whose
// expression starts at start. Braces inside expression string literals or
// nested map literals do not close the placeholder.
func placeholderEnd(query string, start int) (int, error) {
	var quote byte
	depth := 0
	for i := start; i < len(query); i++ {
		c := query[i]
		if quote != 0 {
			switch {
			case c == '\\' && quote != '`':
				i++
			case c == quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '{':
			depth++
		case '}':
			if depth == 0 {
				return i, nil
			}
			depth--
		}
	}
	return 0, fmt.Errorf("iotdb: unterminated query template placeholder")
}

func (t *queryTemplate) hasVar() bool {
	for _, segment := range t.segments {
		if segment.program != nil {
			return true
		}
	}
	return false
}

func (t *queryTemplate) render(env map[string]interface{}) (string, error) {
	env = strictQueryEnv(env)
	var builder strings.Builder
	for _, segment := range t.segments {
		if segment.program == nil {
			builder.WriteString(segment.text)
			continue
		}
		value, err := segment.program.Execute(env)
		if err != nil {
			return "", fmt.Errorf("iotdb: placeholder %q: %w", segment.expression, err)
		}
		rendered, err := renderPlaceholderValue(value, segment.quote)
		if err != nil {
			return "", fmt.Errorf("iotdb: placeholder %q: %w", segment.expression, err)
		}
		builder.WriteString(rendered)
	}
	return builder.String(), nil
}

// renderQueryTemplate compiles and renders query in one step.
func renderQueryTemplate(query string, env map[string]interface{}) (string, error) {
	tmpl, err := compileQueryTemplate(query)
	if err != nil {
		return "", err
	}
	return tmpl.render(env)
}

// strictQueryEnv widens map[string]string values (metadata, vars, global and
// upstream node metadata) to map[string]interface{} so that a missing key
// evaluates to nil and fails rendering instead of silently becoming an empty
// string literal.
func strictQueryEnv(env map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(env))
	for key, value := range env {
		switch v := value.(type) {
		case map[string]string:
			out[key] = widenStringMap(v)
		case map[string]interface{}:
			out[key] = widenNestedStringMaps(v)
		default:
			out[key] = value
		}
	}
	return out
}

func widenStringMap(m map[string]string) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for key, value := range m {
		out[key] = value
	}
	return out
}

// widenNestedStringMaps widens direct map[string]string children, copying the
// outer map only when one is present.
func widenNestedStringMaps(m map[string]interface{}) map[string]interface{} {
	var out map[string]interface{}
	for key, value := range m {
		inner, ok := value.(map[string]string)
		if !ok {
			continue
		}
		if out == nil {
			out = make(map[string]interface{}, len(m))
			for k, v := range m {
				out[k] = v
			}
		}
		out[key] = widenStringMap(inner)
	}
	if out == nil {
		return m
	}
	return out
}

func renderPlaceholderValue(value interface{}, quote byte) (string, error) {
	if quote != 0 {
		text, err := placeholderText(value)
		if err != nil {
			return "", err
		}
		quoteText := string(quote)
		return strings.ReplaceAll(text, quoteText, quoteText+quoteText), nil
	}
	return sqlLiteral(value)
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
