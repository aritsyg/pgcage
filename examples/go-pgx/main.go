// pgcage v0.7.0 Go (`pgx/v5`) agent + worker + atomic projector example.
// Zero Python runtime required in production: calls frozen `*_v1` SQL entrypoints
// directly with 1-statement `::pg_catalog.*` casts.
//
// Transaction-pooler safe (PgBouncer `pool_mode = transaction`): pools are created with
// NewPoolerSafePool (pgx.QueryExecModeExec), so every call is one self-contained
// statement with no server-side prepared statement and no session state.
// conformance_test.go proves the same wire contract against conformance/vectors.json.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// KeyPart represents one decoded component from a v1 length-framed pgcage subject_key
// (`1|<tag>:<bytelen>:<utf8_bytes>|...`, tags: i2, i4, i8, u, t).
type KeyPart struct {
	Tag   string
	Value string
}

// DecodeSubjectKey strictly parses pgcage's v1 UTF-8 byte-length-framed subject_key.
func DecodeSubjectKey(framed string) ([]KeyPart, error) {
	if !strings.HasPrefix(framed, "1|") {
		return nil, fmt.Errorf("invalid subject_key framing: %q", framed)
	}
	if len(framed) > 1100 || !utf8.ValidString(framed) {
		return nil, errors.New("invalid subject_key length or UTF-8")
	}
	raw := []byte(framed)
	var out []KeyPart
	pos := 2
	for pos < len(raw) {
		c1 := strings.IndexByte(string(raw[pos:]), ':')
		if c1 < 0 {
			return nil, fmt.Errorf("malformed subject_key tag at byte %d", pos)
		}
		tag := string(raw[pos : pos+c1])
		switch tag {
		case "i2", "i4", "i8", "u", "t":
		default:
			return nil, fmt.Errorf("unknown subject_key tag %q", tag)
		}
		pos += c1 + 1

		c2 := strings.IndexByte(string(raw[pos:]), ':')
		if c2 < 0 {
			return nil, fmt.Errorf("malformed subject_key length at byte %d", pos)
		}
		lenStr := string(raw[pos : pos+c2])
		// Exactly PostgreSQL's `pgcage._decode_subject_parts`: canonical decimal, no leading zero.
		if lenStr == "" || len(lenStr) > 3 || strings.Trim(lenStr, "0123456789") != "" || (len(lenStr) > 1 && lenStr[0] == '0') {
			return nil, fmt.Errorf("non-numeric subject_key length at byte %d", pos)
		}
		n, err := strconv.Atoi(lenStr)
		if err != nil {
			return nil, fmt.Errorf("invalid subject_key length at byte %d", pos)
		}
		pos += c2 + 1

		if n > len(raw)-pos {
			return nil, fmt.Errorf("truncated subject_key value at byte %d", pos)
		}
		val := string(raw[pos : pos+n])
		if !utf8.ValidString(val) {
			return nil, fmt.Errorf("malformed UTF-8 component at byte %d", pos)
		}
		pos += n
		out = append(out, KeyPart{Tag: tag, Value: val})

		if pos < len(raw) {
			if raw[pos] != '|' {
				return nil, fmt.Errorf("expected '|' separator at byte %d", pos)
			}
			pos++
			if pos == len(raw) {
				return nil, errors.New("trailing '|' in subject_key")
			}
		}
	}
	if len(out) == 0 || len(out) > 4 {
		return nil, errors.New("subject_key requires 1..4 components")
	}
	return out, nil
}

// NewPoolerSafePool opens a pgx pool that is safe behind PgBouncer `pool_mode = transaction`
// and against PostgreSQL directly. QueryExecModeExec binds arguments using unnamed
// extended queries, with no prepared statement state across transactions. Never use
// simple protocol for bearer-token calls: it interpolates the token into SQL text.
func NewPoolerSafePool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	return pgxpool.NewWithConfig(ctx, cfg)
}

// AgentSubmitRefund submits a refund against saas_support's billing.invoices.
// Note: org_id is derived strictly from the grant token; subject contains only non-tenant key columns ({"id": invoiceID}).
func AgentSubmitRefund(
	ctx context.Context,
	execPool *pgxpool.Pool,
	grantToken, operationID, invoiceID string,
	amountCents int64,
	reason string,
) (map[string]any, error) {
	reqJSON, err := json.Marshal(map[string]any{
		"subject": map[string]any{"id": invoiceID},
		"args": map[string]any{
			"amount_cents": amountCents,
			"reason":       reason,
		},
	})
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = execPool.QueryRow(
		ctx,
		`SELECT pgcage_api.submit_v1(
			$1::pg_catalog.text,
			'refund_invoice'::pg_catalog.text,
			$2::pg_catalog.text,
			$3::pg_catalog.jsonb
		)`,
		pgx.QueryExecModeExec, grantToken, operationID, string(reqJSON),
	).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// ProjectAndRecord executes `pgcage_api.record_projection_v1` FIRST inside the projector transaction
// so sequential or concurrent retries see `REPLAY` and skip app DML (zero duplicate writes), while any
// error in applyDML rolls back both the receipt and app DML atomically.
func ProjectAndRecord(
	ctx context.Context,
	projectorPool *pgxpool.Pool,
	actionUID string,
	claimGeneration int32,
	providerRef string,
	applyDML func(ctx context.Context, tx pgx.Tx, tup ProjectionTuple) error,
) error {
	conn, err := projectorPool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire projector connection: %w", err)
	}
	defer conn.Release()
	// Pinned: record_projection_v1 refuses a stricter isolation (55000), whatever the role or database default.
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("begin projection: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	var tupBytes []byte
	if err := tx.QueryRow(
		ctx,
		`SELECT pgcage_api.projection_tuple_v1($1::pg_catalog.uuid)`,
		actionUID,
	).Scan(&tupBytes); err != nil {
		return fmt.Errorf("projection_tuple_v1: %w", err)
	}
	var tup ProjectionTuple
	if err := json.Unmarshal(tupBytes, &tup); err != nil {
		return err
	}
	var recBytes []byte
	if err := tx.QueryRow(
		ctx,
		`SELECT pgcage_api.record_projection_v1($1::pg_catalog.uuid, $2::pg_catalog.int4, $3::pg_catalog.text)`,
		actionUID, claimGeneration, providerRef,
	).Scan(&recBytes); err != nil {
		return fmt.Errorf("record_projection_v1: %w", err)
	}
	var rec struct{ Status string }
	if err := json.Unmarshal(recBytes, &rec); err != nil {
		return err
	}
	if rec.Status == "REPLAY" {
		return commitProjection(ctx, tx)
	}
	if rec.Status != "RECORDED" {
		return fmt.Errorf("unexpected projection status %q", rec.Status)
	}
	if err := applyDML(ctx, tx, tup); err != nil {
		return fmt.Errorf("post projection: %w", err)
	}
	return commitProjection(ctx, tx)
}

func commitProjection(ctx context.Context, tx pgx.Tx) error {
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit projection: %w", err)
	}
	return nil
}

func RunOneWorkerTick(
	ctx context.Context,
	workerPool *pgxpool.Pool,
	projectorPool *pgxpool.Pool,
	executeProvider func(ctx context.Context, idemKey string, amount int64) (string, error),
) (string, error) {
	var raw []byte
	if err := workerPool.QueryRow(
		ctx,
		`SELECT pgcage_api.claim_v1('refund_invoice'::pg_catalog.text, 30::pg_catalog.int4)`,
	).Scan(&raw); err != nil {
		return "ERROR", err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return "EMPTY", nil
	}
	var item struct {
		UID                   string `json:"action_uid"`
		Generation            int32  `json:"claim_generation"`
		IdempotencyKey        string `json:"provider_idem_key"`
		Amount                int64  `json:"amount"`
		RecoveryOnly          bool   `json:"recovery_only"`
		HasReceipt            bool   `json:"has_projection_receipt"`
		ProjectionProviderRef string `json:"projection_provider_ref"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return "ERROR", err
	}
	uid, gen := item.UID, item.Generation

	// A committed receipt can be finished without dispatching to the provider again.
	if item.RecoveryOnly {
		if item.HasReceipt && item.ProjectionProviderRef != "" {
			return finishRefund(ctx, workerPool, uid, gen, item.ProjectionProviderRef)
		}
		return failRefund(ctx, workerPool, uid, gen, "reclaimed_uncertain_needs_reconcile", true, true)
	}

	var chkRaw []byte
	if err := workerPool.QueryRow(
		ctx,
		`SELECT pgcage_api.recheck_v1($1::pg_catalog.uuid, $2::pg_catalog.int4)`,
		uid, gen,
	).Scan(&chkRaw); err != nil {
		return "ERROR", err
	}
	var chk map[string]any
	if err := json.Unmarshal(chkRaw, &chk); err != nil {
		return "ERROR", err
	}
	if ok, _ := chk["ok"].(bool); !ok {
		return failRefund(ctx, workerPool, uid, gen, "recheck_blocked", false, false)
	}

	providerRef, err := executeProvider(ctx, item.IdempotencyKey, item.Amount)
	if err != nil {
		status, failErr := failRefund(ctx, workerPool, uid, gen, "provider outcome uncertain", false, true)
		return status, errors.Join(err, failErr)
	}

	err = ProjectAndRecord(ctx, projectorPool, uid, gen, providerRef, func(ctx context.Context, tx pgx.Tx, tup ProjectionTuple) error {
		return postRefund(ctx, tx, tup, gen, providerRef)
	})
	if err != nil {
		return "ERROR", err
	}
	return finishRefund(ctx, workerPool, uid, gen, providerRef)
}

type ProjectionTuple struct {
	ActionUID  string `json:"action_uid"`
	TenantID   string `json:"tenant_id"`
	SubjectKey string `json:"subject_key"`
	Amount     int64  `json:"amount"`
}

func postRefund(ctx context.Context, tx pgx.Tx, tup ProjectionTuple, generation int32, providerRef string) error {
	parts, err := DecodeSubjectKey(tup.SubjectKey)
	if err != nil {
		return err
	}
	if len(parts) != 2 || parts[0].Tag != "u" || parts[1].Tag != "u" || parts[0].Value != tup.TenantID {
		return errors.New("expected invoice subject with authoritative tenant UUID")
	}
	tag, err := tx.Exec(ctx,
		`UPDATE billing.invoices SET refunded_cents = refunded_cents + $1::pg_catalog.int8
		  WHERE org_id = $2::pg_catalog.uuid AND id = $3::pg_catalog.uuid`,
		tup.Amount, tup.TenantID, parts[1].Value)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("expected 1 updated invoice row, got %d", tag.RowsAffected())
	}
	tag, err = tx.Exec(ctx,
		`INSERT INTO billing.invoice_refunds
		  (action_uid, org_id, invoice_id, tenant_id, subject_key, amount_cents, claim_generation, provider_ref)
		  VALUES ($1::pg_catalog.uuid, $2::pg_catalog.uuid, $3::pg_catalog.uuid, $4::pg_catalog.text,
		          $5::pg_catalog.text, $6::pg_catalog.int8, $7::pg_catalog.int4, $8::pg_catalog.text)`,
		tup.ActionUID, tup.TenantID, parts[1].Value, tup.TenantID, tup.SubjectKey, tup.Amount, generation, providerRef)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("expected 1 journal row, got %d", tag.RowsAffected())
	}
	return nil
}

func failRefund(ctx context.Context, pool *pgxpool.Pool, uid string, gen int32, reason string, permanent, uncertain bool) (string, error) {
	var status *string
	err := pool.QueryRow(ctx,
		`SELECT pgcage_api.fail_v1($1::pg_catalog.uuid, $2::pg_catalog.int4, $3::pg_catalog.text, $4::pg_catalog.bool, $5::pg_catalog.bool)`,
		uid, gen, reason, permanent, uncertain).Scan(&status)
	if err != nil {
		return "ERROR", err
	}
	if status == nil {
		return "STALE_LEASE", nil
	}
	return *status, nil
}

func finishRefund(ctx context.Context, pool *pgxpool.Pool, uid string, gen int32, providerRef string) (string, error) {
	var done bool
	if err := pool.QueryRow(ctx,
		`SELECT pgcage_api.finish_v1($1::pg_catalog.uuid, $2::pg_catalog.int4, $3::pg_catalog.text)`,
		uid, gen, providerRef).Scan(&done); err != nil {
		return "ERROR", err
	}
	if done {
		return "EXECUTED", nil
	}
	return "STALE_LEASE", nil
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	workerDSN := os.Getenv("PGCAGE_WORKER_DSN")
	projectorDSN := os.Getenv("PGCAGE_PROJECTOR_DSN")
	if workerDSN == "" || projectorDSN == "" {
		log.Fatal("set PGCAGE_WORKER_DSN and PGCAGE_PROJECTOR_DSN")
	}
	workerPool, err := NewPoolerSafePool(ctx, workerDSN)
	if err != nil {
		log.Fatal(err)
	}
	defer workerPool.Close()

	projectorPool, err := NewPoolerSafePool(ctx, projectorDSN)
	if err != nil {
		log.Fatal(err)
	}
	defer projectorPool.Close()

	outcome, err := RunOneWorkerTick(ctx, workerPool, projectorPool, func(_ context.Context, idem string, amount int64) (string, error) {
		return fmt.Sprintf("re_sim_%s_%d", idem[:8], amount), nil
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("outcome=%s", outcome)
}
