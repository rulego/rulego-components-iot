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

package timescaledb

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"

	"github.com/rulego/rulego"
	"github.com/rulego/rulego-components-iot/pkg/tsdb"
	"github.com/rulego/rulego/api/types"
	"github.com/rulego/rulego/components/base"
	"github.com/rulego/rulego/utils/el"
	"github.com/rulego/rulego/utils/maps"
)

func init() {
	_ = rulego.Registry.Register(&WriteNode{})
}

// initPingTimeout bounds the connection validation during init.
var initPingTimeout = 10 * time.Second

// withConnectTimeout appends pq connect_timeout to the DSN when absent.
// lib/pq has no context cancel during TCP dial, so the dial timeout must be set via DSN.
func withConnectTimeout(dsn string, timeout time.Duration) string {
	if strings.Contains(dsn, "connect_timeout") {
		return dsn
	}
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		return dsn + sep + "connect_timeout=" + strconv.Itoa(secs)
	}
	return dsn + " connect_timeout=" + strconv.Itoa(secs)
}

// WriteConfig TimescaleDB write connection configuration.
type WriteConfig struct {
	DSN string `json:"dsn" label:"DSN" desc:"PostgreSQL DSN, format: host=localhost port=5432 user=postgres dbname=ts sslmode=disable" required:"true" ref:"primary"`
	DB  string `json:"db" label:"DB" desc:"Schema name" required:"true"`
	// Acquisition point array → SeriesPoint optional mapping (after configuring measurement, directly receive x/iotRead output)
	tsdb.AcquisitionMapping `json:",squash"`
}

// WriteNode receives msg.Data (JSON SeriesPoint array or line protocol text) and writes to TimescaleDB.
type WriteNode struct {
	base.SharedNode[*sql.DB]
	Config     WriteConfig
	dbTemplate el.Template
}

func (x *WriteNode) New() types.Node {
	return &WriteNode{
		Config: WriteConfig{
			DSN: "host=localhost port=5432 user=postgres dbname=ts sslmode=disable",
			DB:  "public",
		},
	}
}

func (x *WriteNode) Type() string {
	return "x/timescaledbWrite"
}

func (x *WriteNode) Init(ruleConfig types.Config, configuration types.Configuration) error {
	if err := maps.Map2Struct(configuration, &x.Config); err != nil {
		return err
	}
	x.dbTemplate, _ = el.NewTemplate(x.Config.DB)
	_ = x.SharedNode.InitWithClose(ruleConfig, x.Type(), x.Config.DSN, ruleConfig.NodeClientInitNow, func() (*sql.DB, error) {
		db, err := sql.Open("postgres", withConnectTimeout(x.Config.DSN, initPingTimeout))
		if err != nil {
			return nil, err
		}
		// Test the connection
		ctx, cancel := context.WithTimeout(context.Background(), initPingTimeout)
		defer cancel()
		if err := db.PingContext(ctx); err != nil {
			_ = db.Close()
			return nil, err
		}
		return db, nil
	}, func(db *sql.DB) error {
		return db.Close()
	})
	// Enable same-chain connection pool
	x.SharedNode.BindChain(configuration)
	return nil
}

func (x *WriteNode) OnMsg(ctx types.RuleContext, msg types.RuleMsg) {
	dbConn, err := x.SharedNode.GetSafely()
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	db := x.Config.DB
	env := base.NodeUtils.GetEvnAndMetadata(ctx, msg)
	if x.dbTemplate.HasVar() {
		db = x.dbTemplate.ExecuteAsString(env)
	}
	if mapped, ok := x.Config.MapData(msg.GetData(), env); ok {
		msg.SetDataType(types.JSON)
		msg.SetData(mapped)
	}
	points, err := tsdb.ParsePoints(msg.GetData(), msg.DataType == types.JSON)
	if err != nil {
		ctx.TellFailure(msg, err)
		return
	}
	if err = newDriver(dbConn).WritePoints(ctx.GetContext(), db, points); err != nil {
		ctx.TellFailure(msg, err)
	} else {
		ctx.TellSuccess(msg)
	}
}

func (x *WriteNode) GetInstance() (interface{}, error) {
	return x.SharedNode.GetInstance()
}

func (x *WriteNode) Destroy() {
	_ = x.SharedNode.Close()
}

func (x *WriteNode) Desc() string {
	return "TimescaleDB client for writing time-series data. Routes to Success/Failure"
}
