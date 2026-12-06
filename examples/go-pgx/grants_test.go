package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Offline unit tests for the grant helpers and the subject-key decoder (no database needed).

var emptyPin = ""

func TestDelegationCaveatsKeepAnExplicitEmptyScopeList(t *testing.T) {
	cases := []struct {
		name    string
		caveats DelegationCaveats
		want    string
	}{
		// nil: not narrowed, the child inherits; the key is absent.
		{"nil scopes are omitted", DelegationCaveats{}, `{}`},
		// An empty list the caller computed must reach PostgreSQL (which refuses it: BAD_CAVEAT:scopes),
		// never vanish and leave the child with every scope of its parent.
		{"empty scopes are sent", DelegationCaveats{Scopes: []string{}}, `{"scopes":[]}`},
		{"empty subject is sent", DelegationCaveats{Subject: map[string]any{}}, `{"subject":{}}`},
		{"empty pool caps are sent", DelegationCaveats{PoolCaps: map[string]int64{}}, `{"pool_caps":{}}`},
		{"empty pins are sent", DelegationCaveats{SubjectKey: &emptyPin, Verb: &emptyPin, ArgsSHA256: &emptyPin, Label: &emptyPin},
			`{"subject_key":"","verb":"","args_sha256":"","label":""}`},
		{"scopes", DelegationCaveats{Scopes: []string{"verb:refund_invoice"}}, `{"scopes":["verb:refund_invoice"]}`},
	}
	for _, tc := range cases {
		body, err := json.Marshal(tc.caveats)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if string(body) != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, body, tc.want)
		}
	}
}

type failingRow struct{ err error }

func (r failingRow) Scan(...any) error { return r.err }

type failingQuerier struct{ err error }

func (q failingQuerier) QueryRow(context.Context, string, ...any) pgx.Row { return failingRow(q) }

func TestGrantOutcomeUnknownCarriesTheDigestAndAnsweredRefusalsPassThrough(t *testing.T) {
	ctx := context.Background()
	bearer, err := NewBearer()
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := hex.EncodeToString(bearer.Digest[:])
	if strings.Contains(bearer.String(), bearer.Token) || !strings.Contains(bearer.String(), wantSHA) {
		t.Fatalf("PendingBearer.String must show the digest, never the token: %s", bearer)
	}

	// The reply was lost after the request went out: the outcome is unknown, the digest names the grant.
	_, err = DelegateWith(ctx, failingQuerier{io.ErrUnexpectedEOF}, "pgc1_parent", DelegationCaveats{}, bearer)
	var unknown *GrantOutcomeUnknownError
	if !errors.As(err, &unknown) || unknown.GrantSHA256 != wantSHA || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("lost reply: got %v", err)
	}
	if strings.Contains(err.Error(), bearer.Token) {
		t.Fatal("the error text must never carry the bearer")
	}
	_, err = MintAgentGrantWith(ctx, failingQuerier{context.Canceled}, MintAgentGrantOptions{}, bearer)
	if !errors.As(err, &unknown) || unknown.GrantSHA256 != wantSHA {
		t.Fatalf("interrupted mint: got %v", err)
	}

	// A refusal PgBouncer synthesized for a lost server connection answered nothing about the statement.
	for _, code := range []string{"08P01", "08006", "57P01"} {
		_, err = DelegateWith(ctx, failingQuerier{&pgconn.PgError{Code: code}}, "pgc1_parent", DelegationCaveats{}, bearer)
		if !errors.As(err, &unknown) || unknown.GrantSHA256 != wantSHA {
			t.Fatalf("lost connection %s: got %v", code, err)
		}
	}

	// PostgreSQL answered with a refusal: nothing was created, the error is returned as it is.
	refusal := &pgconn.PgError{Code: "P0403", Message: "CAP_WIDEN:scopes"}
	_, err = DelegateWith(ctx, failingQuerier{refusal}, "pgc1_parent", DelegationCaveats{}, bearer)
	var pgErr *pgconn.PgError
	if errors.As(err, &unknown) || !errors.As(err, &pgErr) || pgErr.Code != "P0403" {
		t.Fatalf("answered refusal: got %v", err)
	}
}

func TestDecodeSubjectKeyLengthFieldIsCanonicalDecimal(t *testing.T) {
	// Exactly PostgreSQL's pgcage._decode_subject_parts and Python's decoder: `^(0|[1-9][0-9]{0,2})$`.
	for _, framed := range []string{"1|t:1:a", "1|t:4:acme|i8:16:9007199254740993"} {
		if _, err := DecodeSubjectKey(framed); err != nil {
			t.Errorf("%q: %v", framed, err)
		}
	}
	for _, framed := range []string{"1|t:01:a", "1|t:001:a", "1|t:00:", "1|t:0001:a", "1|t::a", "1|t:+1:a", "1|t:1a:a"} {
		if parts, err := DecodeSubjectKey(framed); err == nil {
			t.Errorf("%q: accepted as %v", framed, parts)
		}
	}
	parts, err := DecodeSubjectKey("1|t:4:acme|i8:16:9007199254740993")
	if err != nil || parts[1].Value != "9007199254740993" {
		t.Fatalf("an int8 above 2^53 stays exact decimal text: %v %v", parts, err)
	}
}

func TestVectorProfilesAreValidated(t *testing.T) {
	t.Setenv("PGCAGE_CONF_PROFILE", "v7")
	if _, err := activeProfile(); err == nil {
		t.Fatal("a misspelled profile must be refused")
	}
	t.Setenv("PGCAGE_CONF_PROFILE", "")
	if _, err := activeProfile(); err == nil {
		t.Fatal("an empty profile must be refused")
	}
	t.Setenv("PGCAGE_CONF_PROFILE", "v07")
	if p, err := activeProfile(); err != nil || p != "v07" {
		t.Fatalf("v07: %q %v", p, err)
	}
	for _, tc := range []struct {
		vec  map[string]any
		want bool
		bad  bool
	}{
		{map[string]any{"id": "untagged"}, true, false},
		{map[string]any{"id": "v07", "profile": "v07"}, true, false},
		{map[string]any{"id": "legacy", "profile": "legacy"}, false, false},
		{map[string]any{"id": "empty", "profile": ""}, false, true},
		{map[string]any{"id": "typo", "profile": "v7"}, false, true},
		{map[string]any{"id": "number", "profile": 7}, false, true},
	} {
		got, err := vectorSelected(tc.vec, "v07")
		if (err != nil) != tc.bad || (err == nil && got != tc.want) {
			t.Errorf("%v: got %v %v", tc.vec["id"], got, err)
		}
	}
}

type recordingQuerier struct{ args []any }

func (q *recordingQuerier) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	q.args = args
	return failingRow{&pgconn.PgError{Code: "22023"}}
}

func TestMintAgentGrantSendsAbsentIdentitiesAsSQLNull(t *testing.T) {
	bearer, err := NewBearer()
	if err != nil {
		t.Fatal(err)
	}
	q := &recordingQuerier{}
	_, _ = MintAgentGrantWith(context.Background(), q, MintAgentGrantOptions{Actor: "agent", Scopes: []string{"verb:x"}}, bearer)
	// args[0] is the exec mode; then digest, tenant, actor, scopes, ttl, caps, on_behalf_of, label, delegable, max_depth.
	if len(q.args) != 11 || q.args[2] != nil || q.args[7] != nil || q.args[8] != nil || q.args[3] != "agent" {
		t.Fatalf("an empty tenant, on_behalf_of or label must be bound as NULL: %#v", q.args)
	}
	_, _ = MintAgentGrantWith(context.Background(), q, MintAgentGrantOptions{TenantID: "t1", Actor: "agent", OnBehalfOf: "user_1",
		Label: "l"}, bearer)
	if q.args[2] != "t1" || q.args[7] != "user_1" || q.args[8] != "l" {
		t.Fatalf("given values are bound as they are: %#v", q.args)
	}
}
