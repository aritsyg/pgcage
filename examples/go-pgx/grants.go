package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type grantQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Grant keeps the bearer local and separates it from the database's reply. GrantSHA256 is not a
// secret: it is the grant's id in listings and the target RevokeSubtree takes.
type Grant struct {
	Token       string `json:"-"`
	GrantSHA256 string
	Info        json.RawMessage
}

// PendingBearer is a bearer generated (and retained) by the caller before the mint or delegation is
// sent, so even a lost reply leaves the caller holding the token of a grant that may exist.
type PendingBearer struct {
	Token  string
	Digest [32]byte
}

func (b PendingBearer) String() string {
	return "PendingBearer{" + hex.EncodeToString(b.Digest[:]) + "}"
}

// GrantOutcomeUnknownError: the mint or delegation was sent but no answer from PostgreSQL arrived, so
// the grant may or may not exist. GrantSHA256 names it without being a secret: look it up in the
// subtree (ListDelegations) and revoke an orphan (RevokeSubtree) instead of blindly minting another
// grant that takes another child slot. A refusal PostgreSQL answered (*pgconn.PgError), or an error
// raised before anything was sent, is returned unchanged instead.
type GrantOutcomeUnknownError struct {
	GrantSHA256 string
	Err         error
}

func (e *GrantOutcomeUnknownError) Error() string {
	return fmt.Sprintf("grant outcome unknown (grant_sha256 %s): %v", e.GrantSHA256, e.Err)
}

func (e *GrantOutcomeUnknownError) Unwrap() error { return e.Err }

// MintAgentGrantOptions: an empty TenantID, OnBehalfOf or Label is sent as SQL NULL (no tenant, no human
// principal, no label); the server never accepts an empty string there.
type MintAgentGrantOptions struct {
	TenantID, Actor, OnBehalfOf, Label string
	Scopes                             []string
	TTLSeconds, MaxDepth               int32
	PoolCaps                           map[string]int64
	Delegable                          bool
}

// DelegationCaveats uses pointer numerics and booleans to preserve explicit zero and false.
//
// Scopes, PoolCaps and Subject use omitzero: nil means "not narrowed" (the child inherits), while an
// explicitly EMPTY value is sent as such ([] / {}) and PostgreSQL judges it. With omitempty an empty
// scope list computed by the caller (an intersection that came out empty) would silently vanish and
// the child would inherit every scope of its parent; delegate_v1 refuses `"scopes": []` instead
// (22023 BAD_CAVEAT:scopes). The string pins and the label are pointers for the same reason: nil is
// "not pinned", while a pointer to "" is sent and refused (22023 BAD_CAVEAT:subject_key ...), never
// dropped into an unpinned child as omitempty on a plain string would.
type DelegationCaveats struct {
	Scopes     []string         `json:"scopes,omitzero"`
	TTLSeconds *int32           `json:"ttl_seconds,omitempty"`
	AmountMax  *int64           `json:"amount_max,omitempty"`
	MaxUses    *int32           `json:"max_uses,omitempty"`
	PoolCaps   map[string]int64 `json:"pool_caps,omitzero"`
	ForceHuman *bool            `json:"force_human,omitempty"`
	SubjectKey *string          `json:"subject_key,omitempty"`
	Subject    map[string]any   `json:"subject,omitzero"`
	Verb       *string          `json:"verb,omitempty"`
	ArgsSHA256 *string          `json:"args_sha256,omitempty"`
	Delegable  *bool            `json:"delegable,omitempty"`
	MaxDepth   *int32           `json:"max_depth,omitempty"`
	Label      *string          `json:"label,omitempty"`
}

// NewBearer generates a 256-bit bearer and its SHA-256 digest (the only part PostgreSQL ever sees).
func NewBearer() (PendingBearer, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return PendingBearer{}, err
	}
	token := "pgc1_" + base64.RawURLEncoding.EncodeToString(random[:])
	return PendingBearer{Token: token, Digest: sha256.Sum256([]byte(token))}, nil
}

func grantRPC(ctx context.Context, db grantQuerier, sql string, args ...any) (json.RawMessage, error) {
	var raw []byte
	err := db.QueryRow(ctx, sql, append([]any{pgx.QueryExecModeExec}, args...)...).Scan(&raw)
	return raw, err
}

// issueGrant sends one grant RPC for bearer and classifies a failure: answered by PostgreSQL, or never
// sent, is returned as it is; anything else leaves the outcome unknown. A pool's connection is acquired
// first, so a full pool or a context that expired while waiting for one (nothing was sent) is returned
// as it is too, never as an unknown outcome.
func issueGrant(ctx context.Context, db grantQuerier, bearer PendingBearer, sql string, args ...any) (Grant, error) {
	grantSHA := hex.EncodeToString(bearer.Digest[:])
	if pool, ok := db.(*pgxpool.Pool); ok {
		conn, err := pool.Acquire(ctx)
		if err != nil {
			return Grant{}, err
		}
		defer conn.Release()
		db = conn
	}
	info, err := grantRPC(ctx, db, sql, args...)
	if err != nil {
		var pgErr *pgconn.PgError
		if pgconn.SafeToRetry(err) || (errors.As(err, &pgErr) && !connectionLost(pgErr.Code)) {
			return Grant{}, err
		}
		return Grant{}, &GrantOutcomeUnknownError{GrantSHA256: grantSHA, Err: err}
	}
	return Grant{Token: bearer.Token, GrantSHA256: grantSHA, Info: info}, nil
}

// connectionLost reports a SQLSTATE that means the connection was lost mid-statement (class 08 - PgBouncer's
// `08P01 server conn crashed?` included - or 57P01-57P03): the statement may have committed, as Python's
// connection_lost.
func connectionLost(code string) bool {
	return strings.HasPrefix(code, "08") || code == "57P01" || code == "57P02" || code == "57P03"
}

// MintAgentGrant calls the ten-argument signature as the agent issuer.
func MintAgentGrant(ctx context.Context, db grantQuerier, opts MintAgentGrantOptions) (Grant, error) {
	bearer, err := NewBearer()
	if err != nil {
		return Grant{}, err
	}
	return MintAgentGrantWith(ctx, db, opts, bearer)
}

// MintAgentGrantWith is MintAgentGrant for a bearer the caller generated (NewBearer) and keeps.
func MintAgentGrantWith(ctx context.Context, db grantQuerier, opts MintAgentGrantOptions, bearer PendingBearer) (Grant, error) {
	var caps any
	if opts.PoolCaps != nil {
		body, err := json.Marshal(opts.PoolCaps)
		if err != nil {
			return Grant{}, err
		}
		caps = string(body)
	}
	return issueGrant(ctx, db, bearer, `SELECT pgcage_api.mint_agent_grant_v1(
		$1::pg_catalog.bytea, $2::pg_catalog.text, $3::pg_catalog.text, $4::pg_catalog.text[],
		$5::pg_catalog.int4, $6::pg_catalog.jsonb, $7::pg_catalog.text, $8::pg_catalog.text,
		$9::pg_catalog.bool, $10::pg_catalog.int4)`,
		bearer.Digest[:], nullIfEmpty(opts.TenantID), opts.Actor, opts.Scopes, opts.TTLSeconds, caps,
		nullIfEmpty(opts.OnBehalfOf), nullIfEmpty(opts.Label), opts.Delegable, opts.MaxDepth)
}

// nullIfEmpty binds "" as SQL NULL.
func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Delegate binds the parent bearer and sends only the SHA-256 digest of the new bearer.
func Delegate(ctx context.Context, db grantQuerier, parentToken string, caveats DelegationCaveats) (Grant, error) {
	bearer, err := NewBearer()
	if err != nil {
		return Grant{}, err
	}
	return DelegateWith(ctx, db, parentToken, caveats, bearer)
}

// DelegateWith is Delegate for a bearer the caller generated (NewBearer) and keeps.
func DelegateWith(ctx context.Context, db grantQuerier, parentToken string, caveats DelegationCaveats, bearer PendingBearer) (Grant, error) {
	body, err := json.Marshal(caveats)
	if err != nil {
		return Grant{}, err
	}
	return issueGrant(ctx, db, bearer,
		`SELECT pgcage_api.delegate_v1($1::pg_catalog.text, $2::pg_catalog.bytea, $3::pg_catalog.jsonb)`,
		parentToken, bearer.Digest[:], string(body))
}

func ListDelegations(ctx context.Context, db grantQuerier, token string) (json.RawMessage, error) {
	return grantRPC(ctx, db, `SELECT pgcage_api.list_delegations_v1($1::pg_catalog.text)`, token)
}

func RevokeSubtree(ctx context.Context, db grantQuerier, token string, targetSHA256 [32]byte) (json.RawMessage, error) {
	return grantRPC(ctx, db, `SELECT pgcage_api.revoke_subtree_v1($1::pg_catalog.text, $2::pg_catalog.bytea)`, token, targetSHA256[:])
}

type TenantLimits struct {
	CapUnits *int64
	CapCount *int32
	Paused   *bool
	Reason   string
	Clear    bool
}

// SetTenantLimits preserves SQLSTATE and the primary reason, including 22023 BAD_ARGS:OVERRIDE_MAX.
// Decode the raw reply into typed int64 fields when full-width values are possible.
func SetTenantLimits(ctx context.Context, db grantQuerier, tenant, pool string, opts TenantLimits) (json.RawMessage, error) {
	return grantRPC(ctx, db, `SELECT pgcage_api.set_tenant_limits_v1(
		$1::pg_catalog.text, $2::pg_catalog.text, $3::pg_catalog.int8, $4::pg_catalog.int4,
		$5::pg_catalog.bool, $6::pg_catalog.text, $7::pg_catalog.bool)`,
		tenant, pool, opts.CapUnits, opts.CapCount, opts.Paused, opts.Reason, opts.Clear)
}
