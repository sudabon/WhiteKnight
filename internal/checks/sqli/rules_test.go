package sqli_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/checks/sqli"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
)

func mustNewCheck(t *testing.T, cfg config.SQLi) *sqli.Check {
	t.Helper()
	chk, err := sqli.New(cfg)
	if err != nil {
		t.Fatalf("sqli.New: %v", err)
	}
	return chk
}

func TestStaticRulesProvided(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())
	files := chk.StaticRules()
	if len(files) < 3 {
		t.Fatalf("StaticRules() returned %d files, want at least 3 (go, js, python)", len(files))
	}

	compiled, err := static.CompileBuiltinAndProviders([]static.ProviderRules{
		{Class: model.ClassInjection, Files: files},
	})
	if err != nil {
		t.Fatalf("CompileBuiltinAndProviders: %v", err)
	}
	if len(compiled.CheckIDs) < 5 {
		t.Fatalf("compiled CheckIDs = %v, want at least 5 rules", compiled.CheckIDs)
	}

	for _, rf := range files {
		var doc struct {
			Rules []struct {
				ID       string `yaml:"id"`
				Mode     string `yaml:"mode"`
				Metadata struct {
					WhiteKnight struct {
						Class string `yaml:"class"`
					} `yaml:"whiteknight"`
				} `yaml:"metadata"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(rf.Content, &doc); err != nil {
			t.Fatalf("unmarshal %s: %v", rf.Name, err)
		}
		if len(doc.Rules) == 0 {
			t.Errorf("%s defines no rules", rf.Name)
		}
		for _, r := range doc.Rules {
			if r.Metadata.WhiteKnight.Class != string(model.ClassInjection) {
				t.Errorf("%s rule %s class = %q, want %q", rf.Name, r.ID, r.Metadata.WhiteKnight.Class, model.ClassInjection)
			}
			if r.Mode != "taint" {
				t.Errorf("%s rule %s mode = %q, want taint", rf.Name, r.ID, r.Mode)
			}
		}
	}
}

func TestStaticRulesValidate(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())
	if err := statictest.ValidateWithSemgrep(t, chk.StaticRules()); err != nil {
		t.Fatalf("ValidateWithSemgrep: %v", err)
	}
}

func TestRulesDetectAndIgnore(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())
	rules := chk.StaticRules()

	type fixtureCase struct {
		name      string
		filename  string
		code      string
		wantLines []int
	}

	cases := []fixtureCase{
		{
			name:     "go_databasesql_concat_and_sprintf_detected",
			filename: "main.go",
			code: `package main

import (
	"database/sql"
	"fmt"
	"github.com/labstack/echo/v4"
)

func search(c echo.Context, db *sql.DB) error {
	cat := c.QueryParam("category")
	_, err := db.QueryContext(c.Request().Context(), "SELECT id FROM products WHERE category = '"+cat+"'")
	if err != nil {
		return err
	}
	q := fmt.Sprintf("SELECT id FROM products WHERE name = '%s'", cat)
	_, err = db.Query(q)
	return err
}
`,
			wantLines: []int{11, 16},
		},
		{
			name:     "go_databasesql_safe_bind_int_const_ignored",
			filename: "main.go",
			code: `package main

import (
	"database/sql"
	"fmt"
	"strconv"
	"github.com/labstack/echo/v4"
)

func safe(c echo.Context, db *sql.DB) error {
	cat := c.QueryParam("category")
	_, _ = db.QueryContext(c.Request().Context(), "SELECT id FROM products WHERE category = $1", cat)
	_, _ = db.QueryContext(c.Request().Context(), "SELECT id FROM products")
	rawID := c.Param("id")
	id, _ := strconv.ParseInt(rawID, 10, 64)
	_, _ = db.Query(fmt.Sprintf("SELECT id FROM orders WHERE id = %d", id))
	return nil
}
`,
			wantLines: nil,
		},
		{
			name:     "go_gorm_raw_where_detected_and_safe_ignored",
			filename: "gorm_handler.go",
			code: `package main

import (
	"fmt"
	"net/http"
	"gorm.io/gorm"
)

func handler(w http.ResponseWriter, r *http.Request, db *gorm.DB) {
	cat := r.URL.Query().Get("category")
	_ = db.Raw("SELECT id FROM products WHERE category = '" + cat + "'")
	_ = db.Where(fmt.Sprintf("category = '%s'", cat))
	_ = db.Where("category = ?", cat)
	_ = db.Raw("SELECT id FROM products WHERE category = ?", cat)
}
`,
			wantLines: []int{11, 12},
		},
		{
			name:     "node_pg_mysql2_sequelize_detected_and_safe_ignored",
			filename: "server.ts",
			code: `import { Request, Response } from 'express';

async function handler(req: Request, res: Response, pool: any, conn: any, sequelize: any) {
  const cat = req.query.category;
  await pool.query(` + "`SELECT id FROM products WHERE category = '${cat}'`" + `);
  await conn.execute('SELECT id FROM products WHERE category = ' + cat);
  await sequelize.query(` + "`SELECT id FROM products WHERE name = '${cat}'`" + `);

  await pool.query('SELECT id FROM products WHERE category = $1', [cat]);
  await conn.execute('SELECT id FROM products WHERE category = ?', [cat]);
  await pool.query('SELECT id FROM products');
  const id = Number(req.params.id);
  await pool.query(` + "`SELECT id FROM orders WHERE id = ${id}`" + `);
}
`,
			wantLines: []int{5, 6, 7},
		},
		{
			name:     "python_dbapi_sqlalchemy_detected_and_safe_ignored",
			filename: "app.py",
			code: `from flask import Flask, request
from sqlalchemy import text

app = Flask(__name__)

@app.get("/search")
def search():
    cur = get_cursor()
    conn = get_conn()
    cat = request.args.get("category", "")
    cur.execute(f"SELECT id FROM products WHERE category = '{cat}'")
    cur.execute("SELECT id FROM products WHERE category = '%s'" % cat)
    cur.execute("SELECT id FROM products WHERE category = '{}'".format(cat))
    conn.execute(text(f"SELECT id FROM products WHERE category = '{cat}'"))

    cur.execute("SELECT id FROM products WHERE category = %s", (cat,))
    cur.execute("SELECT id FROM products")
    conn.execute(text("SELECT id FROM products WHERE category = :cat"), {"cat": cat})
    n = int(request.args.get("id", "0"))
    cur.execute(f"SELECT id FROM orders WHERE id = {n}")
`,
			wantLines: []int{11, 12, 13, 14},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.filename), []byte(tc.code), 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			flows := statictest.Run(t, rules, dir)
			var gotLines []int
			for _, df := range flows {
				if df.Class != model.ClassInjection {
					t.Errorf("unexpected flow class %q at %s:%d", df.Class, df.Sink.File, df.Sink.Line)
					continue
				}
				gotLines = append(gotLines, df.Sink.Line)
			}
			slices.Sort(gotLines)
			if !slices.Equal(gotLines, tc.wantLines) {
				t.Errorf("detected sink lines = %v, want %v (flows: %+v)", gotLines, tc.wantLines, flows)
			}
		})
	}
}
