// pgcage v0.7.0 wire-contract conformance for Go (`pgx/v5`).
//
// `go test -race ./...` always runs the pure tests (subject_key codec vectors, matcher self-check).
// The live tests run when PGCAGE_CONF_MODE selects them and read the same environment as the
// TypeScript runner:
//
//	PGCAGE_CONF_MODE      vectors | race | prepared | example | recovery
//	PGCAGE_CONF_VECTORS   path to vectors.json (default: ../../conformance/vectors.json)
//	PGCAGE_CONF_DSN_EXEC | _APPROVER | _WORKER | _PROJECTOR | _AGENT_ISSUER | _ADMIN | _JOURNAL_OWNER   postgres://
//	                      URIs, one per role (vectors mode: a role no selected vector uses may be unset)
//	PGCAGE_CONF_VARS      JSON object with the harness-provisioned fixture variables
//	PGCAGE_CONF_RACE      JSON spec for the concurrent spend race (mode=race)
//	PGCAGE_CONF_PREPARED  JSON spec for the prepared-statement probe (mode=prepared)
//	PGCAGE_CONF_EXAMPLE   JSON spec for the main.go end-to-end flow (mode=example)
//	PGCAGE_CONF_REPORT    file to write the JSON report to
//
// Every live statement goes through pgx.QueryExecModeExec: one self-contained statement,
// no server-side prepared statement, no session state. That is safe behind PgBouncer
// `pool_mode = transaction` regardless of `max_prepared_statements`.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

var conformanceRoles = []string{"exec", "approver", "worker", "projector", "journal_owner", "agent_issuer", "admin"}

// knownProfiles are the vector profiles this runner knows. A misspelled profile must fail the run, never
// select fewer vectors (every tagged vector would be skipped and the run would still pass).
var knownProfiles = map[string]bool{"legacy": true, "v07": true}

// activeProfile is PGCAGE_CONF_PROFILE (default legacy), refused unless it is a known profile.
func activeProfile() (string, error) {
	profile, set := os.LookupEnv("PGCAGE_CONF_PROFILE")
	if !set {
		profile = "legacy"
	}
	if !knownProfiles[profile] {
		return "", fmt.Errorf("unknown PGCAGE_CONF_PROFILE %q (expected legacy or v07)", profile)
	}
	return profile, nil
}

// vectorSelected: untagged vectors run in every profile, a tagged one only in its own; a tag must name a
// known profile (the TypeScript runner applies the same rule).
func vectorSelected(vec map[string]any, profile string) (bool, error) {
	raw, tagged := vec["profile"]
	if !tagged {
		return true, nil
	}
	tag, ok := raw.(string)
	if !ok || !knownProfiles[tag] {
		return false, fmt.Errorf("vector %v: unknown profile tag %v", vec["id"], raw)
	}
	return tag == profile, nil
}

// ---------------------------------------------------------------------------------------------
// Vector file + environment
// ---------------------------------------------------------------------------------------------

type vectorDoc struct {
	CanonicalizationSpec CageSpec         `json:"canonicalization_spec"`
	Format               string           `json:"format"`
	Vectors              []map[string]any `json:"vectors"`
}

func loadVectors(t *testing.T) vectorDoc {
	t.Helper()
	path := os.Getenv("PGCAGE_CONF_VECTORS")
	if path == "" {
		path = "../../conformance/vectors.json"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc vectorDoc
	var exact any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if err := decodeExact(raw, &exact); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if doc.Format != "pgcage.conformance/v1" || len(doc.Vectors) == 0 {
		t.Fatalf("unexpected vectors file (format %q, %d vectors)", doc.Format, len(doc.Vectors))
	}
	for i, v := range exact.(map[string]any)["vectors"].([]any) {
		doc.Vectors[i] = v.(map[string]any)
	}
	return doc
}

// decodeExact is json.Unmarshal that keeps an integer float64 cannot hold exactly (|n| > 2^53) as its
// json.Number digits, so a full-width int8 is never compared through a rounded float64; every other number
// stays the float64 the runner compares.
func decodeExact(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if p, ok := v.(*any); ok {
		*p = exactNumbers(*p)
	}
	return nil
}

func exactNumbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		if s := x.String(); !strings.ContainsAny(s, ".eE") {
			if i, err := strconv.ParseInt(s, 10, 64); err != nil || i > 1<<53 || i < -(1<<53) {
				return x
			}
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i := range x {
			x[i] = exactNumbers(x[i])
		}
	case map[string]any:
		for k, e := range x {
			x[k] = exactNumbers(e)
		}
	}
	return v
}

func requireMode(t *testing.T, mode string) {
	t.Helper()
	if os.Getenv("PGCAGE_CONF_MODE") != mode {
		t.Skipf("live test: set PGCAGE_CONF_MODE=%s and the PGCAGE_CONF_DSN_* variables", mode)
	}
}

func dsnFor(t *testing.T, role string) string {
	t.Helper()
	name := "PGCAGE_CONF_DSN_" + strings.ToUpper(role)
	dsn := os.Getenv(name)
	if dsn == "" {
		t.Fatalf("missing environment variable %s", name)
	}
	return dsn
}

func envJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(os.Getenv(name)), &out); err != nil {
		t.Fatalf("%s is not a JSON object: %v", name, err)
	}
	return out
}

func writeReport(t *testing.T, report any) {
	t.Helper()
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if path := os.Getenv("PGCAGE_CONF_REPORT"); path != "" {
		if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
			t.Fatalf("write report: %v", err)
		}
		return
	}
	t.Logf("report:\n%s", raw)
}

// connectUnnamed uses unnamed extended statements with bind parameters.
func connectUnnamed(ctx context.Context, dsn string) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	// JSON replies decoded like the vectors (decodeExact): a full-width int8 keeps its digits.
	conn.TypeMap().RegisterType(&pgtype.Type{Name: "json", OID: pgtype.JSONOID,
		Codec: &pgtype.JSONCodec{Marshal: json.Marshal, Unmarshal: decodeExact}})
	conn.TypeMap().RegisterType(&pgtype.Type{Name: "jsonb", OID: pgtype.JSONBOID,
		Codec: &pgtype.JSONBCodec{Marshal: json.Marshal, Unmarshal: decodeExact}})
	return conn, nil
}

type sqlError struct {
	SQLState   string `json:"sqlstate"`
	Message    string `json:"message"`
	Constraint string `json:"constraint,omitempty"`
}

func asSQLError(err error) *sqlError {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return &sqlError{SQLState: pgErr.Code, Message: pgErr.Message, Constraint: pgErr.ConstraintName}
	}
	return nil
}

func callSQL(call string) string {
	return "SELECT " + call + " AS res, pg_catalog.pg_backend_pid() AS pid"
}

// queryCall runs one `SELECT <call> AS res, pid` statement and returns the decoded result and backend PID.
func queryCall(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, sql string, args []any) (any, int64, error) {
	rows, err := conn.Query(ctx, sql, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var res any
	var pid int64
	seen := false
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, 0, err
		}
		if len(vals) != 2 {
			return nil, 0, fmt.Errorf("expected 2 columns, got %d", len(vals))
		}
		res = vals[0]
		if n, ok := res.(int32); ok {
			res = float64(n)
		}
		switch p := vals[1].(type) {
		case int32:
			pid = int64(p)
		case int64:
			pid = p
		default:
			return nil, 0, fmt.Errorf("unexpected pid type %T", vals[1])
		}
		seen = true
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if !seen {
		return nil, 0, errors.New("call returned no row")
	}
	return res, pid, nil
}

// ---------------------------------------------------------------------------------------------
// Substitution + matchers (runner_contract.substitution / runner_contract.matchers)
// ---------------------------------------------------------------------------------------------

var (
	varGlobal      = regexp.MustCompile(`\$\{([A-Za-z0-9_]+)\}`)
	varWhole       = regexp.MustCompile(`^\$\{([A-Za-z0-9_]+)\}$`)
	placeholderPat = regexp.MustCompile(`\$(\d+)`)
)

func asText(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	case json.Number:
		return x.String(), nil
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < float64(1<<53) {
			return strconv.FormatFloat(x, 'f', 0, 64), nil
		}
		return strconv.FormatFloat(x, 'g', -1, 64), nil
	default:
		return "", fmt.Errorf("cannot interpolate %s into text", jsonType(v))
	}
}

func substitute(v any, vars map[string]any) (any, error) {
	switch x := v.(type) {
	case string:
		if m := varWhole.FindStringSubmatch(x); m != nil {
			val, ok := vars[m[1]]
			if !ok {
				return nil, fmt.Errorf("unknown variable ${%s}", m[1])
			}
			return val, nil
		}
		var firstErr error
		out := varGlobal.ReplaceAllStringFunc(x, func(ref string) string {
			name := varGlobal.FindStringSubmatch(ref)[1]
			val, ok := vars[name]
			if !ok {
				if firstErr == nil {
					firstErr = fmt.Errorf("unknown variable ${%s}", name)
				}
				return ""
			}
			text, err := asText(val)
			if err != nil && firstErr == nil {
				firstErr = err
			}
			return text
		})
		return out, firstErr
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			sub, err := substitute(item, vars)
			if err != nil {
				return nil, err
			}
			out[i] = sub
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			if k == "$regex" {
				out[k] = item
				continue
			}
			sub, err := substitute(item, vars)
			if err != nil {
				return nil, err
			}
			out[k] = sub
		}
		return out, nil
	default:
		return v, nil
	}
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64, int32, int64, json.Number:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", v)
	}
}

func show(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	if len(raw) > 300 {
		raw = raw[:300]
	}
	return string(raw)
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// match returns nil when `actual` satisfies the matcher `expected`.
func match(expected, actual any, path string) error {
	fail := func(msg string) error {
		return fmt.Errorf("%s: %s (expected %s, got %s)", path, msg, show(expected), show(actual))
	}
	switch exp := expected.(type) {
	case map[string]any:
		keys := sortedKeys(exp)
		ops := 0
		for _, k := range keys {
			if strings.HasPrefix(k, "$") {
				ops++
			}
		}
		if ops > 0 {
			if ops != len(keys) {
				return fail("matcher object mixes operators and plain keys")
			}
			for _, op := range keys {
				arg := exp[op]
				switch op {
				case "$exact":
					want, ok1 := arg.(map[string]any)
					got, ok2 := actual.(map[string]any)
					if !ok1 || !ok2 {
						return fail("not an object")
					}
					if !reflect.DeepEqual(sortedKeys(want), sortedKeys(got)) {
						return fail(fmt.Sprintf("key set differs: want %v got %v", sortedKeys(want), sortedKeys(got)))
					}
					for _, k := range sortedKeys(want) {
						if err := match(want[k], got[k], path+"."+k); err != nil {
							return err
						}
					}
				case "$regex":
					pattern, ok1 := arg.(string)
					text, ok2 := actual.(string)
					if !ok1 || !ok2 {
						return fail("regex mismatch")
					}
					if matched, err := regexp.MatchString(pattern, text); err != nil || !matched {
						return fail("regex mismatch")
					}
				case "$type":
					if jsonType(actual) != arg {
						return fail("type is " + jsonType(actual))
					}
				case "$len":
					arr, ok := actual.([]any)
					n, okN := arg.(float64)
					if !ok || !okN || float64(len(arr)) != n {
						return fail("array length mismatch")
					}
				case "$contains":
					wants, ok1 := arg.([]any)
					arr, ok2 := actual.([]any)
					if !ok1 || !ok2 {
						return fail("not an array")
					}
					for i, want := range wants {
						found := false
						for _, got := range arr {
							if match(want, got, fmt.Sprintf("%s[contains %d]", path, i)) == nil {
								found = true
								break
							}
						}
						if !found {
							return fail("no element matches " + show(want))
						}
					}
				default:
					return fail("unknown matcher operator " + op)
				}
			}
			return nil
		}
		got, ok := actual.(map[string]any)
		if !ok {
			return fail("not an object")
		}
		for _, k := range keys {
			val, present := got[k]
			if !present {
				return fail(fmt.Sprintf("missing key %q", k))
			}
			if err := match(exp[k], val, path+"."+k); err != nil {
				return err
			}
		}
		return nil
	case []any:
		got, ok := actual.([]any)
		if !ok || len(got) != len(exp) {
			return fail("array mismatch")
		}
		for i := range exp {
			if err := match(exp[i], got[i], fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	case nil:
		if actual != nil {
			return fail("not null")
		}
		return nil
	case bool:
		if got, ok := actual.(bool); !ok || got != exp {
			return fail("boolean mismatch")
		}
		return nil
	case float64:
		if got, ok := actual.(float64); !ok || got != exp {
			return fail("number mismatch")
		}
		return nil
	case json.Number:
		if got, ok := actual.(json.Number); !ok || got != exp {
			return fail("number mismatch")
		}
		return nil
	case string:
		if got, ok := actual.(string); !ok || got != exp {
			return fail("string mismatch")
		}
		return nil
	default:
		return fail(fmt.Sprintf("unsupported expectation type %T", expected))
	}
}

func dig(v any, dotted string) (any, error) {
	if dotted == "" {
		return v, nil
	}
	cur := v
	for _, part := range strings.Split(dotted, ".") {
		switch x := cur.(type) {
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(x) {
				return nil, fmt.Errorf("capture path %q: bad index %q", dotted, part)
			}
			cur = x[i]
		case map[string]any:
			next, ok := x[part]
			if !ok {
				return nil, fmt.Errorf("capture path %q: missing %q", dotted, part)
			}
			cur = next
		default:
			return nil, fmt.Errorf("capture path %q: cannot descend into %s", dotted, jsonType(cur))
		}
	}
	return cur, nil
}

// ---------------------------------------------------------------------------------------------
// Pure tests (always run)
// ---------------------------------------------------------------------------------------------

func runSubjectKeyVector(vec map[string]any) error {
	framed, _ := vec["framed"].(string)
	expect, _ := vec["expect"].(map[string]any)
	wantErr, _ := expect["error"].(bool)
	parts, err := DecodeSubjectKey(framed)
	if err != nil {
		if wantErr {
			return nil
		}
		return fmt.Errorf("decode failed: %w", err)
	}
	if wantErr {
		return fmt.Errorf("decoder accepted malformed key as %v", parts)
	}
	got := make([]any, len(parts))
	for i, p := range parts {
		got[i] = []any{p.Tag, p.Value}
	}
	return match(expect["parts"], got, "$")
}

func TestSubjectKeyCodecVectors(t *testing.T) {
	n := 0
	for _, vec := range loadVectors(t).Vectors {
		if vec["kind"] != "subject_key" {
			continue
		}
		n++
		if err := runSubjectKeyVector(vec); err != nil {
			t.Errorf("%v: %v", vec["id"], err)
		}
	}
	if n < 5 {
		t.Fatalf("expected the shared vectors to contain subject_key codec cases, found %d", n)
	}
}

func runCanonicalVector(spec CageSpec, vec map[string]any) (string, error) {
	want := vec["expect"].(map[string]any)
	args, _ := vec["args"].(map[string]any)
	if vec["repeat_x"] == true {
		for name, count := range args {
			args[name] = strings.Repeat("x", int(count.(float64)))
		}
	}
	var canonical, digest string
	var err error
	if vec["render_only"] == true {
		canonical, err = renderPGJSON(args)
		sum := sha256.Sum256([]byte(canonical))
		digest = hex.EncodeToString(sum[:])
	} else {
		verb := vec["verb"].(string)
		canonical, err = CanonicalArgsJSON(spec, verb, args)
		if err == nil {
			digest, err = ArgsSHA256Hex(spec, verb, args)
		}
	}
	if reason, ok := want["error"].(string); ok {
		if err == nil || err.Error() != reason {
			return "", fmt.Errorf("expected %s, got %v", reason, err)
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if expected, ok := want["canonical"].(string); ok && canonical != expected {
		return "", fmt.Errorf("canonical JSON mismatch: got %q, expected %q", canonical, expected)
	}
	if digest != want["sha256"] {
		return "", fmt.Errorf("SHA-256 %s != %s", digest, want["sha256"])
	}
	return digest, nil
}

func TestCanonicalArgsVectors(t *testing.T) {
	doc := loadVectors(t)
	for _, vec := range doc.Vectors {
		if vec["kind"] == "canonical_args" {
			t.Run(vec["id"].(string), func(t *testing.T) {
				if _, err := runCanonicalVector(doc.CanonicalizationSpec, vec); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

// W15 CD-8e: every safe integer (|x| < 2^53, like JavaScript's Number.isSafeInteger) interpolates as plain
// decimal digits, as the Python and TypeScript runners print it; 1e15 and above used to come out as 1e+15.
func TestAsTextPrintsSafeIntegersAsDecimal(t *testing.T) {
	for in, want := range map[float64]string{
		1e15: "1000000000000000", 9007199254740991: "9007199254740991", -9007199254740991: "-9007199254740991",
		42: "42", 1.5: "1.5",
	} {
		if got, err := asText(in); err != nil || got != want {
			t.Fatalf("asText(%v) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestMatcherSelfCheck(t *testing.T) {
	var actual any
	if err := decodeExact([]byte(`{"ok":true,"n":3,"s":"pgcage_v1_ab","xs":["a","b"],"nil":null,"big":9007199254740993}`), &actual); err != nil {
		t.Fatal(err)
	}
	accept := []string{
		`{"ok":true}`,
		`{"n":3,"xs":["a","b"],"nil":null}`,
		`{"s":{"$regex":"^pgcage_v1_[0-9a-f]+$"}}`,
		`{"xs":{"$len":2,"$contains":["b"]}}`,
		`{"$exact":{"ok":true,"n":{"$type":"number"},"s":{"$type":"string"},"xs":{"$type":"array"},"nil":null,"big":{"$type":"number"}}}`,
		`{"big":9007199254740993}`,
	}
	reject := []string{
		`{"ok":false}`,
		`{"n":"3"}`,
		`{"missing":1}`,
		`{"xs":["a"]}`,
		`{"xs":{"$contains":["z"]}}`,
		`{"$exact":{"ok":true}}`,
		`{"s":{"$regex":"^nope"}}`,
		`{"nil":{"$type":"string"}}`,
		`{"big":9007199254740992}`, // the same float64, another int8: compared by its digits
	}
	for _, raw := range accept {
		var exp any
		if err := decodeExact([]byte(raw), &exp); err != nil {
			t.Fatal(err)
		}
		if err := match(exp, actual, "$"); err != nil {
			t.Errorf("matcher %s should accept: %v", raw, err)
		}
	}
	for _, raw := range reject {
		var exp any
		if err := decodeExact([]byte(raw), &exp); err != nil {
			t.Fatal(err)
		}
		if match(exp, actual, "$") == nil {
			t.Errorf("matcher %s should reject", raw)
		}
	}
	vars := map[string]any{"uid": "abc", "gen": float64(2), "cursor": map[string]any{"id": "x"}}
	got, err := substitute(map[string]any{"a": "${gen}", "b": "op_${uid}_${gen}", "c": "${cursor}"}, vars)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"a": float64(2), "b": "op_abc_2", "c": map[string]any{"id": "x"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("substitute = %v, want %v", got, want)
	}
	if _, err := substitute("${nope}", vars); err == nil {
		t.Error("unknown variable must fail")
	}
}

// ---------------------------------------------------------------------------------------------
// mode = vectors
// ---------------------------------------------------------------------------------------------

type vectorResult struct {
	ID    string  `json:"id"`
	OK    bool    `json:"ok"`
	Error *string `json:"error"`
}

type vectorRunner struct {
	spec  CageSpec
	ctx   context.Context
	dsns  map[string]string
	conns map[string]*pgx.Conn
	vars  map[string]any
	pids  map[string][]int64
}

func (r *vectorRunner) conn(role string) (*pgx.Conn, error) {
	if c, ok := r.conns[role]; ok {
		return c, nil
	}
	dsn, ok := r.dsns[role]
	if !ok {
		return nil, fmt.Errorf("unknown role %q", role)
	}
	if dsn == "" {
		return nil, fmt.Errorf("missing environment variable PGCAGE_CONF_DSN_%s", strings.ToUpper(role))
	}
	c, err := connectUnnamed(r.ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", role, err)
	}
	r.conns[role] = c
	return c, nil
}

func (r *vectorRunner) params(raw any) ([]any, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, errors.New("params must be an array")
	}
	out := make([]any, len(list))
	for i, p := range list {
		switch x := p.(type) {
		case nil:
			out[i] = nil
		case map[string]any:
			body, ok := x["json"]
			if !ok || len(x) != 1 {
				return nil, fmt.Errorf("unsupported param %s", show(p))
			}
			sub, err := substitute(body, r.vars)
			if err != nil {
				return nil, err
			}
			enc, err := json.Marshal(sub)
			if err != nil {
				return nil, err
			}
			out[i] = string(enc)
		default:
			sub, err := substitute(p, r.vars)
			if err != nil {
				return nil, err
			}
			text, err := asText(sub)
			if err != nil {
				return nil, err
			}
			out[i] = text
		}
	}
	return out, nil
}

func checkPlaceholders(sql string, nparams int) error {
	seen := placeholderPat.FindAllStringSubmatch(sql, -1)
	if len(seen) != nparams {
		return fmt.Errorf("%d placeholders do not match %d params", len(seen), nparams)
	}
	for i, m := range seen {
		if m[1] != strconv.Itoa(i+1) {
			return fmt.Errorf("placeholder $%s out of order (must be $1..$n, once, ascending)", m[1])
		}
	}
	return nil
}

func (r *vectorRunner) step(step map[string]any) error {
	role, _ := step["role"].(string)
	conn, err := r.conn(role)
	if err != nil {
		return err
	}
	args, err := r.params(step["params"])
	if err != nil {
		return err
	}
	expect, _ := step["expect"].(map[string]any)
	wantErr, _ := expect["error"].(map[string]any)
	call, isCall := step["call"].(string)
	sql, isExec := step["exec"].(string)
	if isCall {
		sql = callSQL(call)
	} else if !isExec {
		return errors.New("step has neither call nor exec")
	}
	if err := checkPlaceholders(sql, len(args)); err != nil {
		return err
	}

	var result any
	var pid, affected int64
	if isCall {
		result, pid, err = queryCall(r.ctx, conn, sql, args)
	} else {
		var tag pgconn.CommandTag
		tag, err = conn.Exec(r.ctx, sql, args...)
		affected = tag.RowsAffected()
	}
	if err != nil {
		got := asSQLError(err)
		if got == nil {
			return fmt.Errorf("driver error: %w", err)
		}
		if wantErr == nil {
			return fmt.Errorf("unexpected error %s %q", got.SQLState, got.Message)
		}
		if got.SQLState != wantErr["sqlstate"] {
			return fmt.Errorf("SQLSTATE %s (%q) != %v", got.SQLState, got.Message, wantErr["sqlstate"])
		}
		for name, actual := range map[string]string{"message": got.Message, "constraint": got.Constraint} {
			if want, ok := wantErr[name]; ok {
				sub, err := substitute(want, r.vars)
				if err != nil {
					return err
				}
				if err := match(sub, actual, "$error."+name); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if _, acceptsResult := expect["result"]; wantErr != nil && !acceptsResult {
		return fmt.Errorf("expected SQLSTATE %v but the statement succeeded", wantErr["sqlstate"])
	}
	if !isCall {
		if want, ok := expect["rowcount"].(float64); ok && float64(affected) != want {
			return fmt.Errorf("rowcount %d != %v", affected, want)
		}
		return nil
	}
	r.pids[role] = append(r.pids[role], pid)
	wantResult, ok := expect["result"]
	if !ok {
		return errors.New("call step without expect.result")
	}
	sub, err := substitute(wantResult, r.vars)
	if err != nil {
		return err
	}
	if err := match(sub, result, "$"); err != nil {
		return err
	}
	if capture, ok := step["capture"].(map[string]any); ok {
		for name, dotted := range capture {
			path, _ := dotted.(string)
			val, err := dig(result, path)
			if err != nil {
				return err
			}
			r.vars[name] = val
		}
	}
	return nil
}

func (r *vectorRunner) vector(vec map[string]any) error {
	switch vec["kind"] {
	case "subject_key":
		return runSubjectKeyVector(vec)
	case "canonical_args":
		digest, err := runCanonicalVector(r.spec, vec)
		if name, ok := vec["capture_sha256"].(string); ok && err == nil {
			r.vars[name] = digest
		}
		return err
	}
	if names, ok := vec["generate_tokens"].([]any); ok {
		for _, name := range names {
			bearer, err := NewBearer()
			if err != nil {
				return err
			}
			key := name.(string)
			r.vars[key], r.vars[key+"_sha"] = bearer.Token, hex.EncodeToString(bearer.Digest[:])
		}
	}
	steps, ok := vec["steps"].([]any)
	if !ok {
		return errors.New("vector without steps")
	}
	for i, raw := range steps {
		step, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("step %d is not an object", i)
		}
		if err := r.step(step); err != nil {
			return fmt.Errorf("step %d: %w", i, err)
		}
	}
	return nil
}

func TestWireContractConformance(t *testing.T) {
	requireMode(t, "vectors")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	doc := loadVectors(t)
	runner := &vectorRunner{
		spec:  doc.CanonicalizationSpec,
		ctx:   ctx,
		dsns:  map[string]string{},
		conns: map[string]*pgx.Conn{},
		vars:  envJSON(t, "PGCAGE_CONF_VARS"),
		pids:  map[string][]int64{},
	}
	for _, role := range conformanceRoles {
		runner.dsns[role] = os.Getenv("PGCAGE_CONF_DSN_" + strings.ToUpper(role)) // checked when a vector uses it
		runner.pids[role] = []int64{}
	}
	defer func() {
		for _, c := range runner.conns {
			_ = c.Close(context.Background())
		}
	}()

	results := make([]vectorResult, 0, len(doc.Vectors))
	passed := 0
	profile, err := activeProfile()
	if err != nil {
		t.Fatal(err)
	}
	for _, vec := range doc.Vectors {
		selected, err := vectorSelected(vec, profile)
		if err != nil {
			t.Fatal(err)
		}
		if !selected {
			continue
		}
		id, _ := vec["id"].(string)
		entry := vectorResult{ID: id, OK: true}
		if err := runner.vector(vec); err != nil {
			msg := err.Error()
			entry.OK, entry.Error = false, &msg
			t.Errorf("vector %s: %v", id, err)
			// Never let one failed vector leave an open transaction behind for the next one.
			for _, c := range runner.conns {
				_, _ = c.Exec(ctx, "ROLLBACK")
			}
		} else {
			passed++
		}
		results = append(results, entry)
	}
	writeReport(t, map[string]any{
		"language": "go",
		"driver":   "pgx/v5 (unnamed extended protocol)",
		"mode":     "vectors",
		"profile":  profile,
		"total":    len(results),
		"passed":   passed,
		"failed":   len(results) - passed,
		"results":  results,
		"pids":     runner.pids,
	})
}

// ---------------------------------------------------------------------------------------------
// mode = race: N concurrent submit_v1 calls against one tight tenant cap
// ---------------------------------------------------------------------------------------------

const submitCall = "pgcage_api.submit_v1($1::pg_catalog.text, $2::pg_catalog.text, $3::pg_catalog.text, $4::pg_catalog.jsonb)"

func specString(t *testing.T, spec map[string]any, key string) string {
	t.Helper()
	val, ok := spec[key].(string)
	if !ok {
		t.Fatalf("spec: %s must be a string", key)
	}
	return val
}

func specInt(t *testing.T, spec map[string]any, key string) int {
	t.Helper()
	val, ok := spec[key].(float64)
	if !ok || val != math.Trunc(val) {
		t.Fatalf("spec: %s must be an integer", key)
	}
	return int(val)
}

func TestConcurrentSpendRace(t *testing.T) {
	requireMode(t, "race")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	spec := envJSON(t, "PGCAGE_CONF_RACE")
	token := specString(t, spec, "token")
	prefix := specString(t, spec, "op_prefix")
	amount := specInt(t, spec, "amount_cents")
	attempts := specInt(t, spec, "attempts")
	concurrency := specInt(t, spec, "concurrency")
	readyFile := specString(t, spec, "ready_file")
	goFile := specString(t, spec, "go_file")
	rawInvoices, _ := spec["invoices"].([]any)
	invoices := make([]string, 0, len(rawInvoices))
	for _, v := range rawInvoices {
		if s, ok := v.(string); ok {
			invoices = append(invoices, s)
		}
	}
	if len(invoices) == 0 {
		t.Fatal("spec: invoices must be a non-empty string array")
	}

	cfg, err := pgxpool.ParseConfig(dsnFor(t, "exec"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	cfg.MaxConns = int32(concurrency)
	cfg.MinConns = int32(concurrency)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// Open every pooled connection, report ready, then wait for the harness's start signal so that all
	// languages fire together.
	warm := make([]*pgxpool.Conn, 0, concurrency)
	for i := 0; i < concurrency; i++ {
		c, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatalf("warm up: %v", err)
		}
		warm = append(warm, c)
	}
	for _, c := range warm {
		c.Release()
	}
	if err := os.WriteFile(readyFile, []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("ready file: %v", err)
	}
	for {
		if _, err := os.Stat(goFile); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("timed out waiting for the start signal")
		}
		time.Sleep(time.Millisecond)
	}
	firstMs := time.Now().UnixMilli()

	var (
		next        atomic.Int64
		mu          sync.Mutex
		approvedOps []string
		rejected    int
		sqlErrors   = []sqlError{}
		pids        = map[int64]struct{}{}
		wg          sync.WaitGroup
	)
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= attempts {
					return
				}
				op := fmt.Sprintf("%s%04d", prefix, i)
				request, err := json.Marshal(map[string]any{
					"subject": map[string]any{"id": invoices[i%len(invoices)]},
					"args":    map[string]any{"amount_cents": amount, "reason": "race"},
				})
				if err != nil {
					t.Errorf("marshal: %v", err)
					return
				}
				res, pid, err := queryCall(ctx, pool, callSQL(submitCall), []any{token, "refund_invoice", op, string(request)})
				mu.Lock()
				switch {
				case err == nil:
					pids[pid] = struct{}{}
					if obj, ok := res.(map[string]any); ok && obj["status"] == "APPROVED" {
						approvedOps = append(approvedOps, op)
					} else {
						sqlErrors = append(sqlErrors, sqlError{SQLState: "00000", Message: "unexpected result " + show(res)})
					}
				case asSQLError(err) != nil && asSQLError(err).SQLState == "P0402":
					rejected++
				case asSQLError(err) != nil:
					sqlErrors = append(sqlErrors, *asSQLError(err))
				default:
					sqlErrors = append(sqlErrors, sqlError{SQLState: "XXXXX", Message: err.Error()})
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	lastMs := time.Now().UnixMilli()
	sort.Strings(approvedOps)
	if approvedOps == nil {
		approvedOps = []string{}
	}
	if len(sqlErrors) > 0 {
		t.Errorf("unexpected outcomes: %+v", sqlErrors)
	}
	writeReport(t, map[string]any{
		"language":       "go",
		"mode":           "race",
		"attempts":       attempts,
		"approved":       len(approvedOps),
		"approved_ops":   approvedOps,
		"rejected_p0402": rejected,
		"errors":         sqlErrors,
		"distinct_pids":  len(pids),
		"first_ms":       firstMs,
		"last_ms":        lastMs,
	})
}

// ---------------------------------------------------------------------------------------------
// mode = prepared: pgx statement cache vs unnamed extended protocol across forced backend hops
// ---------------------------------------------------------------------------------------------

func backendPID(ctx context.Context, conn *pgx.Conn) (int64, error) {
	var pid int64
	err := conn.QueryRow(ctx, "SELECT pg_catalog.pg_backend_pid()::pg_catalog.int8").Scan(&pid)
	return pid, err
}

// holdBackend occupies backend `pid` of a 2-backend pool with one of two helper sessions and returns
// the holder, so the session under test can only be served by the other backend (deterministic hop).
func holdBackend(ctx context.Context, h1, h2 *pgx.Conn, pid int64) (*pgx.Conn, error) {
	if _, err := h1.Exec(ctx, "BEGIN"); err != nil {
		return nil, err
	}
	got, err := backendPID(ctx, h1)
	if err != nil {
		return nil, err
	}
	if got == pid {
		return h1, nil
	}
	if _, err := h2.Exec(ctx, "BEGIN"); err != nil { // the only backend h1 does not hold
		return nil, err
	}
	if got, err = backendPID(ctx, h2); err != nil {
		return nil, err
	}
	if got != pid {
		return nil, errors.New("pool has more than two backends")
	}
	if _, err := h1.Exec(ctx, "COMMIT"); err != nil {
		return nil, err
	}
	return h2, nil
}

func TestPreparedStatementProbe(t *testing.T) {
	requireMode(t, "prepared")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	spec := envJSON(t, "PGCAGE_CONF_PREPARED")
	strategy := specString(t, spec, "strategy")
	token := specString(t, spec, "token")
	calls := specInt(t, spec, "calls")
	variants := specInt(t, spec, "variants")
	modes := map[string]pgx.QueryExecMode{
		"cache_statement": pgx.QueryExecModeCacheStatement, // pgx default: named server-side statements
		"exec":            pgx.QueryExecModeExec,           // extended protocol, unnamed statement
	}
	mode, ok := modes[strategy]
	if !ok {
		t.Fatalf("unknown strategy %q", strategy)
	}
	helpers := make([]*pgx.Conn, 2)
	for i := range helpers {
		h, err := connectUnnamed(ctx, dsnFor(t, "exec"))
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close(context.Background())
		helpers[i] = h
	}
	// Learn the two pooled backends: while helper 0 holds one, helper 1 necessarily gets the other.
	var backends [2]int64
	for i, h := range helpers {
		if _, err := h.Exec(ctx, "BEGIN"); err != nil {
			t.Fatal(err)
		}
		pid, err := backendPID(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		backends[i] = pid
	}
	for _, h := range helpers {
		if _, err := h.Exec(ctx, "COMMIT"); err != nil {
			t.Fatal(err)
		}
	}

	cfg, err := pgx.ParseConfig(dsnFor(t, "exec"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = mode
	main, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer main.Close(context.Background())

	outcomes := make([]map[string]any, 0, calls)
	baseSQL := callSQL("agent_api.describe_v1($1::pg_catalog.text)")
	for i := 0; i < calls; i++ {
		// Call i is forced onto backend i % 2: consecutive calls always hop.
		holder, err := holdBackend(ctx, helpers[0], helpers[1], backends[(i+1)%2])
		if err != nil {
			t.Fatalf("hold backend: %v", err)
		}
		text := fmt.Sprintf("%s /* variant %d */", baseSQL, i/2%variants)
		_, pid, err := queryCall(ctx, main, text, []any{token})
		if err == nil {
			outcomes = append(outcomes, map[string]any{"ok": true, "pid": pid})
		} else if got := asSQLError(err); got != nil {
			outcomes = append(outcomes, map[string]any{"ok": false, "sqlstate": got.SQLState, "message": got.Message})
		} else {
			outcomes = append(outcomes, map[string]any{"ok": false, "sqlstate": "XXXXX", "message": err.Error()})
		}
		if _, err := holder.Exec(ctx, "COMMIT"); err != nil {
			t.Fatalf("release backend: %v", err)
		}
	}
	writeReport(t, map[string]any{"language": "go", "mode": "prepared", "strategy": strategy, "outcomes": outcomes})
}

// ---------------------------------------------------------------------------------------------
// mode = example: the copy-paste example code (main.go) end to end
// ---------------------------------------------------------------------------------------------

func TestExampleAgentAndWorkerFlow(t *testing.T) {
	requireMode(t, "example")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	spec := envJSON(t, "PGCAGE_CONF_EXAMPLE")
	tenant := specString(t, spec, "tenant")
	invoice := specString(t, spec, "invoice")
	op := specString(t, spec, "op")
	amount := specInt(t, spec, "amount_cents")

	pools := map[string]*pgxpool.Pool{}
	for _, role := range []string{"exec", "worker", "projector", "agent_issuer", "admin"} {
		pool, err := NewPoolerSafePool(ctx, dsnFor(t, role))
		if err != nil {
			t.Fatalf("pool %s: %v", role, err)
		}
		defer pool.Close()
		pools[role] = pool
	}

	tooHigh := int64(70001)
	_, err := SetTenantLimits(ctx, pools["admin"], tenant, "money_out", TenantLimits{CapUnits: &tooHigh})
	if got := asSQLError(err); got == nil || got.SQLState != "22023" || got.Message != "BAD_ARGS:OVERRIDE_MAX" {
		t.Fatalf("expected override_max refusal, got %v", err)
	}
	exact := int64(math.MaxInt64)
	raw, err := SetTenantLimits(ctx, pools["admin"], tenant, "webhooks", TenantLimits{CapUnits: &exact})
	if err != nil {
		t.Fatal(err)
	}
	var limits struct {
		CapUnits int64 `json:"cap_units"`
	}
	if err := json.Unmarshal(raw, &limits); err != nil || limits.CapUnits != exact {
		t.Fatalf("int8 limit failed round trip: %v %v", limits, err)
	}
	if _, err := SetTenantLimits(ctx, pools["admin"], tenant, "webhooks", TenantLimits{Clear: true}); err != nil {
		t.Fatal(err)
	}

	scopes := []string{"verb:refund_invoice", "read:get_invoice"}
	root, err := MintAgentGrant(ctx, pools["agent_issuer"], MintAgentGrantOptions{
		TenantID: tenant, Actor: "agent_alpha", OnBehalfOf: "user_alice", Label: "polyglot example",
		Scopes: scopes, TTLSeconds: 300, Delegable: true, MaxDepth: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := ArgsSHA256Hex(loadVectors(t).CanonicalizationSpec, "refund_invoice",
		map[string]any{"amount_cents": amount, "reason": "example flow"})
	if err != nil {
		t.Fatal(err)
	}
	verb := "refund_invoice"
	child, err := Delegate(ctx, pools["exec"], root.Token, DelegationCaveats{
		Scopes: scopes, Subject: map[string]any{"id": invoice}, Verb: &verb, ArgsSHA256: &digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	childDigest := sha256.Sum256([]byte(child.Token))
	childHex := hex.EncodeToString(childDigest[:])
	var delegation struct {
		GrantSHA256 string `json:"grant_sha256"`
	}
	if err := json.Unmarshal(child.Info, &delegation); err != nil || delegation.GrantSHA256 != childHex ||
		child.GrantSHA256 != childHex || strings.Contains(string(child.Info), "pgc1_") {
		t.Fatal("delegation reply must carry the child digest and no bearer")
	}
	// An explicitly empty scope list reaches PostgreSQL and is refused; it never means "inherit every scope".
	_, err = Delegate(ctx, pools["exec"], root.Token, DelegationCaveats{Scopes: []string{}})
	if got := asSQLError(err); got == nil || got.SQLState != "22023" || got.Message != "BAD_CAVEAT:scopes" {
		t.Fatalf("expected an empty scope list to be refused, got %v", err)
	}
	// So does an empty pin: it must never mint a child that is not pinned at all.
	empty := ""
	for reason, caveats := range map[string]DelegationCaveats{
		"BAD_CAVEAT:subject_key": {Scopes: scopes, SubjectKey: &empty},
		"BAD_CAVEAT:args_sha256": {Scopes: scopes, ArgsSHA256: &empty},
	} {
		_, err = Delegate(ctx, pools["exec"], root.Token, caveats)
		if got := asSQLError(err); got == nil || got.SQLState != "22023" || got.Message != reason {
			t.Fatalf("expected an empty pin to be refused with %s, got %v", reason, err)
		}
	}
	// A pool with no free connection: the wait for one times out before anything is sent, so it is an
	// ordinary error, not a grant outcome nobody knows.
	busyCfg, err := pgxpool.ParseConfig(dsnFor(t, "exec"))
	if err != nil {
		t.Fatal(err)
	}
	busyCfg.MaxConns = 1
	busy, err := pgxpool.NewWithConfig(ctx, busyCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	taken, err := busy.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Release()
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	_, err = Delegate(short, busy, root.Token, DelegationCaveats{Scopes: scopes})
	cancel()
	var unknown *GrantOutcomeUnknownError
	if err == nil || errors.As(err, &unknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a pool acquisition timeout must not be an unknown grant outcome, got %v", err)
	}
	raw, err = ListDelegations(ctx, pools["exec"], root.Token)
	if err != nil {
		t.Fatal(err)
	}
	var listed struct{ Count int }
	if err := json.Unmarshal(raw, &listed); err != nil || listed.Count != 2 {
		t.Fatalf("list_delegations_v1: expected root and child, got %v (%v)", listed, err)
	}

	submitted, err := AgentSubmitRefund(ctx, pools["exec"], child.Token, op, invoice, int64(amount), "example flow")
	if err != nil {
		t.Fatalf("AgentSubmitRefund: %v", err)
	}
	providerCalls := []map[string]any{}
	uid := submitted["action_uid"].(string)
	provider := func(ctx context.Context, idemKey string, amountCents int64) (string, error) {
		ref := "re_go_" + idemKey[len(idemKey)-12:]
		err := ProjectAndRecord(ctx, pools["projector"], uid, 1, ref, func(context.Context, pgx.Tx, ProjectionTuple) error { return nil })
		if got := asSQLError(err); got == nil || got.SQLState != "23503" ||
			got.Constraint != "pgcage_receipt_has_journal_invoices" || !strings.HasPrefix(err.Error(), "commit projection:") {
			t.Fatalf("expected deferred orphan-receipt violation, got %v", err)
		}
		providerCalls = append(providerCalls, map[string]any{"idem_key": idemKey, "amount_cents": amountCents})
		return ref, nil
	}
	tick1, err := RunOneWorkerTick(ctx, pools["worker"], pools["projector"], provider)
	if spec["expect_lost_commit"] == true {
		if err == nil || asSQLError(err) != nil || !strings.HasPrefix(err.Error(), "commit projection:") {
			t.Fatalf("expected projection COMMIT transport error, got %v", err)
		}
		writeReport(t, map[string]any{"submitted": submitted, "provider_calls": providerCalls, "commit_reply_lost": true})
		return
	}
	if err != nil {
		t.Fatalf("RunOneWorkerTick #1: %v", err)
	}
	tick2, err := RunOneWorkerTick(ctx, pools["worker"], pools["projector"], provider)
	if err != nil {
		t.Fatalf("RunOneWorkerTick #2: %v", err)
	}
	if _, err := RevokeSubtree(ctx, pools["exec"], root.Token, childDigest); err != nil {
		t.Fatal(err)
	}
	_, err = ListDelegations(ctx, pools["exec"], child.Token)
	if got := asSQLError(err); got == nil || got.SQLState != "28000" || got.Message != "GRANT_INVALID" {
		t.Fatalf("revoked bearer still usable: %v", err)
	}
	writeReport(t, map[string]any{
		"language":       "go",
		"mode":           "example",
		"child_sha256":   childHex,
		"submitted":      submitted,
		"tick1":          tick1,
		"tick2":          tick2,
		"provider_calls": providerCalls,
	})
}

func TestWorkerRecovery(t *testing.T) {
	requireMode(t, "recovery")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	worker, err := NewPoolerSafePool(ctx, dsnFor(t, "worker"))
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	projector, err := NewPoolerSafePool(ctx, dsnFor(t, "projector"))
	if err != nil {
		t.Fatal(err)
	}
	defer projector.Close()
	held, err := projector.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	err = ProjectAndRecord(short, projector, "", 0, "", nil)
	stop()
	held.Release()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected local projector acquire deadline, got %v", err)
	}
	providerCalls := 0
	provider := func(context.Context, string, int64) (string, error) {
		providerCalls++
		return "", errors.New("recovery dispatched to provider again")
	}
	first, err := RunOneWorkerTick(ctx, worker, projector, provider)
	if err != nil {
		t.Fatal(err)
	}
	second, err := RunOneWorkerTick(ctx, worker, projector, provider)
	if err != nil {
		t.Fatal(err)
	}
	writeReport(t, map[string]any{"tick1": first, "tick2": second, "provider_calls": providerCalls})
}
