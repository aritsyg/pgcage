# pgcage v0.7 / v0.8 · external role provisioning (`admin_only` posture)
#
# Provisions the `10 + N` cage roles described by `01_roles_contract.json`, which
# `pgcage plan --spec pgcage.toml --external-roles --out-dir <dir>` writes next to
# `01_roles.sql`. Nothing here creates schemas, tables, or routines: that remains the
# job of `pgcage install --external-roles`.
#
# Requires PostgreSQL 16+ (pgcage refuses older servers) and a `psql` client on the
# machine that runs `terraform apply`. See README.md for the full walkthrough.

terraform {
  required_version = ">= 1.4.0"

  required_providers {
    postgresql = {
      source  = "cyrilgdn/postgresql"
      version = "~> 1.25"
    }
  }
}

# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

variable "roles_contract_path" {
  description = "Path to 01_roles_contract.json emitted by `pgcage plan --external-roles --out-dir`."
  type        = string
  default     = "./pgcage_plan/01_roles_contract.json"
}

variable "pg_host" {
  description = "PostgreSQL host of the primary. Connect directly, not through a transaction pooler."
  type        = string
}

variable "pg_port" {
  description = "PostgreSQL port."
  type        = number
  default     = 5432
}

variable "pg_database" {
  description = "Database that will hold the cage. Roles are cluster-global; this is only the connection target."
  type        = string
}

variable "pg_sslmode" {
  description = "libpq sslmode for both the provider and the psql hook."
  type        = string
  default     = "verify-full"
}

variable "role_creator" {
  description = "Role Terraform connects as. Either a superuser, or a non-superuser with CREATEROLE (the usual managed-Postgres case). Use a dedicated automation role, not a shared group role such as rds_superuser. Its password is read from the PGPASSWORD environment variable, never from a Terraform variable."
  type        = string

  validation {
    condition     = can(regex("^[a-z_][a-z0-9_]{0,62}$", var.role_creator))
    error_message = "role_creator must be a lowercase PostgreSQL identifier that needs no quoting."
  }
}

variable "role_creator_is_superuser" {
  description = "Set true only when role_creator is a real superuser (self-hosted). Leave false on RDS, Cloud SQL, Neon, Supabase and similar. The preflight hook refuses a value that does not match the server."
  type        = bool
  default     = false
}

variable "installer_role" {
  description = "Existing role that will run `pgcage install --external-roles`. Null means role_creator installs the cage itself. When it differs from role_creator it receives ADMIN TRUE, INHERIT FALSE, SET FALSE on every cage role."
  type        = string
  default     = null

  validation {
    condition     = var.installer_role == null || can(regex("^[a-z_][a-z0-9_]{0,62}$", var.installer_role))
    error_message = "installer_role must be a lowercase PostgreSQL identifier that needs no quoting."
  }
}

variable "login_passwords" {
  description = "Bootstrap passwords keyed by lane: exec, approver, agent_issuer, approver_issuer, admin, auditor, worker. Feed each entry from a separate secret-manager path. A lane left out is created without a password and cannot authenticate until your secret manager sets one."
  type        = map(string)
  default     = {}
  sensitive   = true
}

variable "max_password_validity_seconds" {
  description = "Mirror of `[roles.limits] max_password_validity_seconds` (or `max_password_validity`, in seconds) from pgcage.toml. Leave null when the spec declares no bound, or when 01_roles_contract.json already carries `role_limits`. When a bound is in force every login is created with a finite VALID UNTIL inside it."
  type        = number
  default     = null

  validation {
    condition     = var.max_password_validity_seconds == null || try(var.max_password_validity_seconds >= 60 && floor(var.max_password_validity_seconds) == var.max_password_validity_seconds, false)
    error_message = "max_password_validity_seconds must be a whole number of seconds, at least 60."
  }
}

variable "login_valid_until" {
  description = "Optional initial VALID UNTIL per lane (same keys as login_passwords), as an RFC 3339 timestamp such as \"2027-01-01T00:00:00Z\". A lane left out gets 90% of the password-validity bound from now when a bound is in force, and \"infinity\" only when the spec declares no bound."
  type        = map(string)
  default     = {}
}

variable "login_connection_limits" {
  description = "Optional CONNECTION LIMIT per lane, overriding the value in the contract. Must lie inside `[roles.limits.connlimit]` for that lane when the spec declares one."
  type        = map(number)
  default     = {}
}

variable "connlimit_bounds" {
  description = "Mirror of `[roles.limits.connlimit]` from pgcage.toml as lane => [min, max], for contracts that do not carry `role_limits` themselves. A contract value outside its lane's bounds is clamped into them."
  type        = map(list(number))
  default     = {}

  validation {
    condition     = alltrue([for b in values(var.connlimit_bounds) : length(b) == 2 && try(b[0] >= 1 && b[1] >= b[0], false)])
    error_message = "Each connlimit_bounds entry must be [min, max] with 1 <= min <= max."
  }
}

variable "owner_set_roles" {
  description = "Table-owner and journal-owner roles that installer_role must be able to SET ROLE to while `pgcage install`, `migrate` or `uninstall` runs. List every owner for `--owner-mode set_role`, and the owner of each `[tables.<key>.journal]` table in any owner mode. Leave empty when a superuser installs, or when owners apply their own scripts and the spec has no journal. Each entry is its own resource: adding one grants the membership, removing one revokes it."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for r in var.owner_set_roles : can(regex("^[a-z_][a-z0-9_]{0,62}$", r))])
    error_message = "owner_set_roles entries must be lowercase PostgreSQL identifiers that need no quoting."
  }
}

variable "owner_set_access" {
  description = "true grants installer_role `WITH INHERIT FALSE, SET TRUE` on every role in owner_set_roles (the install window). Set false and apply again once the install or migration has finished: every membership is revoked, and the apply fails if installer_role can still SET ROLE to one of the owners."
  type        = bool
  default     = true
}

variable "psql_bin" {
  description = "psql executable used by the SQL hooks."
  type        = string
  default     = "psql"
}

# ---------------------------------------------------------------------------
# Contract ingestion
# ---------------------------------------------------------------------------

locals {
  contract    = jsondecode(file(var.roles_contract_path))
  role_prefix = local.contract.role_prefix
  roles       = local.contract.roles
  role_names  = sort(keys(local.roles))

  login_roles   = { for name, r in local.roles : name => r if r.login }
  nologin_roles = { for name, r in local.roles : name => r if !r.login }

  # "<prefix>_exec" -> "exec"; the key used by login_passwords, login_valid_until and
  # login_connection_limits.
  lane = { for name in keys(local.login_roles) : name => trimprefix(name, "${local.role_prefix}_") }

  expected_lanes = ["admin", "agent_issuer", "approver", "approver_issuer", "auditor", "exec", "worker"]

  # The three fixed NOLOGIN roles; every other NOLOGIN role is a per-binding reader.
  fixed_definers = [for s in ["owner", "writer_fn", "ops_fn"] : "${local.role_prefix}_${s}"]
  reader_roles   = sort([for name in keys(local.nologin_roles) : name if !contains(local.fixed_definers, name)])

  installer_role     = coalesce(var.installer_role, var.role_creator)
  grant_to_installer = local.installer_role != var.role_creator

  # `--role-creator` only matters when a non-superuser other than the installer holds ADMIN on
  # the cage roles. When role_creator installs the cage itself the flag would only add warnings.
  role_creator_flag    = local.grant_to_installer && !var.role_creator_is_superuser ? " --role-creator ${var.role_creator}" : ""
  role_names_sql_array = "ARRAY[${join(", ", [for name in local.role_names : "'${name}'"])}]::pg_catalog.text[]"
  login_sql_array      = "ARRAY[${join(", ", [for name in sort(keys(local.login_roles)) : "'${name}'"])}]::pg_catalog.text[]"

  # `[roles.limits]`: read from the contract when it carries `role_limits`, otherwise from the
  # mirror variables. A variable, when set, wins.
  contract_limits = try(local.contract.role_limits, {})
  password_bound_seconds = try(coalesce(
    var.max_password_validity_seconds,
    try(local.contract_limits.max_password_validity_seconds, null),
  ), null)
  connlimit_bounds = merge(try(local.contract_limits.connlimit, {}), var.connlimit_bounds)

  # [min, max] per login. A lane the spec does not bound gets its own contract value as both
  # ends, which makes the clamp below the identity for it. lookup() with a default never indexes
  # a missing key: Terraform before 1.12 evaluates both sides of `||`, so
  # `!contains(keys(m), k) || m[k][0] <= x` fails on an absent lane instead of guarding it.
  lane_bounds = {
    for name, r in local.login_roles :
    name => lookup(local.connlimit_bounds, local.lane[name], [r.connection_limit, r.connection_limit])
  }

  # Contract value, clamped into the lane's declared bounds, unless the operator chose one.
  connection_limit = {
    for name, r in local.login_roles : name => lookup(
      var.login_connection_limits,
      local.lane[name],
      min(max(r.connection_limit, local.lane_bounds[name][0]), local.lane_bounds[name][1]),
    )
  }

  # Initial expiry for a login with no explicit login_valid_until. 90% of the bound, so a clock
  # that differs between this machine and the server cannot push it past the bound. Without a
  # bound the spec pins VALID UNTIL exactly, and "infinity" is the neutral starting value.
  initial_validity_seconds = local.password_bound_seconds == null ? null : floor(local.password_bound_seconds * 0.9)
  default_valid_until      = local.password_bound_seconds == null ? "infinity" : timeadd(timestamp(), format("%ds", local.initial_validity_seconds))
  password_bound_sql       = local.password_bound_seconds == null ? "NULL" : format("%d", local.password_bound_seconds)

  # The provider manages these two role settings itself and re-reads them as integer
  # milliseconds on every refresh, so they must not be written as '5s' through SQL.
  provider_gucs    = ["idle_in_transaction_session_timeout", "statement_timeout"]
  duration_pattern = "^([0-9]+)(ms|s|min|h)$"
  duration_unit_ms = { ms = 1, s = 1000, min = 60000, h = 3600000 }

  timeout_ms = {
    for name, r in local.login_roles : name => {
      for guc in local.provider_gucs : guc => try(
        tonumber(regex(local.duration_pattern, r.settings[guc])[0]) * local.duration_unit_ms[regex(local.duration_pattern, r.settings[guc])[1]],
        null,
      )
    }
  }

  # The remaining role settings (lock_timeout, default_transaction_isolation) have no
  # provider attribute and are applied exactly as 01_roles.sql writes them.
  role_setting_sql = flatten([
    for name in sort(keys(local.login_roles)) : [
      for guc in sort(keys(local.login_roles[name].settings)) :
      "ALTER ROLE \"${name}\" SET ${guc} = '${local.login_roles[name].settings[guc]}';"
      if !contains(local.provider_gucs, guc)
    ]
  ])

  # PostgreSQL 17+ only, exactly as 01_roles.sql does it (the contract lists the settings every version takes):
  # the exec login's whole transaction is bounded too, so an honest client cannot hold the tenant fence open.
  exec_transaction_timeout_sql = <<-SQL
    DO $pgcage_tf_tx_timeout$
    BEGIN
      IF pg_catalog.current_setting('server_version_num')::pg_catalog.int4 >= 170000 THEN
        EXECUTE pg_catalog.format('ALTER ROLE %I SET transaction_timeout = %L', '${local.role_prefix}_exec', '15s');
      END IF;
    END
    $pgcage_tf_tx_timeout$;
  SQL

  # PostgreSQL 16+ membership options. `postgresql_grant_role` only exposes
  # `with_admin_option`, and a plain GRANT on PostgreSQL 16+ leaves SET (and usually
  # INHERIT) enabled, which pgcage rejects. The exact clause therefore goes through SQL.
  installer_grant_sql = local.grant_to_installer ? [
    for name in local.role_names :
    "GRANT \"${name}\" TO \"${local.installer_role}\" WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;"
  ] : []

  # Before that grant: what role_creator granted on a cage role to anyone but installer_role (a previous
  # installer_role, for one) is revoked, so a custody change leaves no old ADMIN holder behind. A
  # superuser's grants are recorded as the bootstrap superuser's (OID 10).
  stale_member_revoke_sql = <<-SQL
    DO $pgcage_tf_stale$
    DECLARE
      v_roles pg_catalog.text[] := ${local.role_names_sql_array};
      v_me pg_catalog.oid := CASE WHEN (SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER)
                                  THEN 10 ELSE CURRENT_USER::pg_catalog.regrole::pg_catalog.oid END;
      v_edge record;
    BEGIN
      FOR v_edge IN
        SELECT r.rolname AS role, m.rolname AS member
          FROM pg_catalog.pg_auth_members am
          JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
          JOIN pg_catalog.pg_roles m ON m.oid = am.member
         WHERE r.rolname = ANY (v_roles) AND am.grantor = v_me
           AND m.rolname NOT IN (CURRENT_USER, '${local.installer_role}')
      LOOP
        EXECUTE pg_catalog.format('REVOKE %I FROM %I', v_edge.role, v_edge.member);
      END LOOP;
    END
    $pgcage_tf_stale$;
  SQL

  # Install-window access to table owners and journal owners (see owner_set_roles). These are
  # application roles, not cage roles: the installer may become them, never inherit from them.
  # One script per owner, run when that owner's terraform_data.owner_set instance is created.
  # The matching REVOKE lives in that instance's destroy hook.
  owner_set_grant_sql = {
    for owner in toset(var.owner_set_roles) : owner => join("\n", [
      "SET LOCAL search_path = pg_catalog, pg_temp;",
      "SET LOCAL client_min_messages = warning;",
      # The destroy hook revokes the grant role_creator itself made: PostgreSQL records one made through an inherited
      # ADMIN under the role holding it, which that hook cannot find. So ADMIN must be held directly.
      "DO $pgcage_tf_admin$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER",
      "  AND (r.rolsuper OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members am JOIN pg_catalog.pg_roles o ON o.oid = am.roleid",
      "                             WHERE am.member = r.oid AND o.rolname = '${owner}' AND am.admin_option))) THEN",
      "  RAISE EXCEPTION 'pgcage: role_creator must hold ADMIN on ${owner} directly (or be a superuser)';",
      "END IF; END $pgcage_tf_admin$;",
      "GRANT \"${owner}\" TO \"${local.installer_role}\" WITH INHERIT FALSE, SET TRUE;",
    ])
  }

  # What the window is declared to be: the owners installer_role may become right now, and the
  # listed owners it must not be able to become (the window is closed).
  owner_set_open   = var.owner_set_access ? sort(distinct(var.owner_set_roles)) : []
  owner_set_closed = var.owner_set_access ? [] : sort(distinct(var.owner_set_roles))
  owner_set_report = (
    length(local.owner_set_open) > 0
    ? "open: installer_role may SET ROLE to ${join(", ", local.owner_set_open)}"
    : (length(var.owner_set_roles) == 0 ? "not used" : "closed")
  )

  # Run before the window is reported, in ONE transaction, after every owner_set instance due to go
  # was destroyed. First the window's own grants on the owners it is closed for are revoked: shaped
  # like owner_set_grant_sql (installer_role WITH INHERIT FALSE, SET TRUE) and granted by role_creator
  # (PostgreSQL records a superuser's grant as the bootstrap superuser's), so an owner that can SET
  # ROLE to another listed owner no longer makes the order of the revokes matter, and no membership
  # this configuration did not grant - another cage's window, a DBA's grant - is ever touched. (A membership
  # that existed before the window opened with that exact grantor and shape - SET TRUE, INHERIT FALSE,
  # ADMIN FALSE - is the same pg_auth_members row the window's GRANT reused, so closing revokes it too.) Then:
  # is installer_role still a member of an owner the window is closed for, through any grantor and any
  # chain (pg_has_role(..., 'MEMBER')), or can it administer one (ADMIN held directly or through a role it
  # is a member of: one self-GRANT away from SET)? A closed owner that no longer exists may have been
  # renamed while the window was open: closing is refused while installer_role still holds such a grant on
  # a role the configuration does not list. (A renamed owner whose old name a new role has taken is caught
  # by the owner_set destroy hook: the role under that name lacks the grant the instance made.)
  owner_set_window_sql = <<-SQL
    SET LOCAL search_path = pg_catalog, pg_temp;
    DO $pgcage_tf_window$
    DECLARE
      v_open pg_catalog.text[] := ARRAY[${join(", ", [for owner in local.owner_set_open : "'${owner}'"])}]::pg_catalog.text[];
      v_closed pg_catalog.text[] := ARRAY[${join(", ", [for owner in local.owner_set_closed : "'${owner}'"])}]::pg_catalog.text[];
      v_member pg_catalog.text := '${local.installer_role}';
      v_me pg_catalog.oid := CASE WHEN (SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER)
                                  THEN 10 ELSE CURRENT_USER::pg_catalog.regrole::pg_catalog.oid END;
      v_owner pg_catalog.text;
      v_bad pg_catalog.text;
    BEGIN
      -- No row for the member's name proves nothing: renamed while the window was open, it keeps its OID and
      -- every membership, so the checks below (all by name) would report "closed" while it can still SET ROLE.
      IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = v_member) THEN
        RAISE EXCEPTION 'pgcage: installer_role % does not exist, so the install window cannot be confirmed closed', v_member
          USING HINT = 'It may have been renamed or dropped: restore the name (or set installer_role to it) and apply again.';
      END IF;
      FOR v_owner IN
        SELECT DISTINCT o.rolname
          FROM pg_catalog.pg_auth_members am
          JOIN pg_catalog.pg_roles o ON o.oid = am.roleid
          JOIN pg_catalog.pg_roles m ON m.oid = am.member
         WHERE m.rolname = v_member AND am.grantor = v_me
           AND am.set_option AND NOT am.inherit_option AND NOT am.admin_option
           AND o.rolname = ANY (v_closed)
      LOOP
        EXECUTE pg_catalog.format('REVOKE %I FROM %I', v_owner, v_member);
      END LOOP;
      SELECT o.rolname INTO v_bad
        FROM pg_catalog.pg_roles o
        JOIN pg_catalog.pg_roles m ON m.rolname = v_member
       WHERE o.rolname = ANY (v_closed)
         AND NOT m.rolsuper
         AND (pg_catalog.pg_has_role(m.oid, o.oid, 'MEMBER')
              OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members a
                          WHERE a.roleid = o.oid AND a.admin_option AND pg_catalog.pg_has_role(m.oid, a.member, 'MEMBER')))
       ORDER BY o.rolname
       LIMIT 1;
      IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION 'pgcage: the install window is closed, but % is still a member or an administrator of %', v_member, v_bad
          USING HINT = 'Another grantor, an ADMIN option or a membership chain still gives that access; see pg_catalog.pg_auth_members.';
      END IF;
      IF EXISTS (SELECT 1 FROM pg_catalog.unnest(v_closed) c(name)
                  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = c.name)) THEN
        SELECT o.rolname INTO v_bad
          FROM pg_catalog.pg_auth_members am
          JOIN pg_catalog.pg_roles o ON o.oid = am.roleid
          JOIN pg_catalog.pg_roles m ON m.oid = am.member
         WHERE m.rolname = v_member AND am.grantor = v_me
           AND am.set_option AND NOT am.inherit_option AND NOT am.admin_option
           AND o.rolname <> ALL (v_open) AND o.rolname <> ALL (v_closed)
         ORDER BY o.rolname
         LIMIT 1;
        IF v_bad IS NOT NULL THEN
          RAISE EXCEPTION 'pgcage: a closed owner no longer exists, and % can still SET ROLE to % (granted by %)', v_member, v_bad, CURRENT_USER
            USING HINT = 'Was the owner renamed while the window was open? List it under its new name in owner_set_roles, or REVOKE that membership, then apply again.';
        END IF;
      END IF;
    END
    $pgcage_tf_window$;
  SQL

  # Runs before any role exists. `createrole_self_grant` decides which membership options a
  # non-superuser creator receives on every role it creates; anything but '' leaves the creator
  # able to SET ROLE to (or inherit from) the cage roles, which pgcage refuses later, after the
  # roles have already been created.
  preflight_sql = <<-SQL
    SET LOCAL search_path = pg_catalog, pg_temp;
    DO $pgcage_tf_preflight$
    DECLARE
      v_super pg_catalog.bool;
      v_createrole pg_catalog.bool;
      v_self_grant pg_catalog.text := pg_catalog.current_setting('createrole_self_grant');
    BEGIN
      IF pg_catalog.current_setting('server_version_num')::pg_catalog.int4 < 160000 THEN
        RAISE EXCEPTION 'pgcage requires PostgreSQL 16+';
      END IF;
      SELECT r.rolsuper, r.rolcreaterole INTO v_super, v_createrole
        FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER;
      IF v_super IS DISTINCT FROM ${var.role_creator_is_superuser ? "true" : "false"} THEN
        RAISE EXCEPTION 'pgcage: role_creator_is_superuser = ${var.role_creator_is_superuser ? "true" : "false"} does not match role %', CURRENT_USER;
      END IF;
      IF NOT (v_super OR v_createrole) THEN
        RAISE EXCEPTION 'pgcage: role % has neither SUPERUSER nor CREATEROLE', CURRENT_USER;
      END IF;
      IF NOT v_super AND v_self_grant <> '' THEN
        RAISE EXCEPTION 'pgcage: createrole_self_grant is "%" for role %; it must be empty before cage roles are created', v_self_grant, CURRENT_USER
          USING HINT = 'Run: ALTER ROLE ' || pg_catalog.quote_ident(CURRENT_USER) || ' SET createrole_self_grant = ''''; then apply again.';
      END IF;
    END
    $pgcage_tf_preflight$;
  SQL

  # Early mirror of the pgcage install preflight, so a wrong edge fails `terraform apply`
  # instead of surfacing later. `pgcage install --external-roles` remains authoritative.
  verify_sql = <<-SQL
    DO $pgcage_tf$
    DECLARE
      v_roles pg_catalog.text[] := ${local.role_names_sql_array};
      v_logins pg_catalog.text[] := ${local.login_sql_array};
      v_max_validity pg_catalog.float8 := ${local.password_bound_sql};
      v_bad pg_catalog.text;
    BEGIN
      IF pg_catalog.current_setting('server_version_num')::pg_catalog.int4 < 160000 THEN
        RAISE EXCEPTION 'pgcage requires PostgreSQL 16+';
      END IF;
      SELECT r.rolname INTO v_bad
        FROM pg_catalog.pg_roles r
       WHERE r.rolname = ANY (v_roles)
         AND (r.rolsuper OR r.rolinherit OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
       LIMIT 1;
      IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION 'pgcage: role % carries a forbidden attribute', v_bad;
      END IF;
      SELECT m.rolname || ' on ' || r.rolname INTO v_bad
        FROM pg_catalog.pg_auth_members am
        JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
        JOIN pg_catalog.pg_roles m ON m.oid = am.member
       WHERE r.rolname = ANY (v_roles)
         AND (am.inherit_option OR am.set_option)
       LIMIT 1;
      IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION 'pgcage: membership with INHERIT or SET enabled (%)', v_bad
          USING HINT = 'If the member is role_creator, its createrole_self_grant was not empty when the role was created.';
      END IF;
      SELECT m.rolname || ' in ' || r.rolname INTO v_bad
        FROM pg_catalog.pg_auth_members am
        JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
        JOIN pg_catalog.pg_roles m ON m.oid = am.member
       WHERE m.rolname = ANY (v_roles)
       LIMIT 1;
      IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION 'pgcage: cage role is a member of another role (%)', v_bad;
      END IF;
      -- ADMIN-only edges too: only role_creator and installer_role may administer a cage role.
      SELECT m.rolname || ' on ' || r.rolname INTO v_bad
        FROM pg_catalog.pg_auth_members am
        JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
        JOIN pg_catalog.pg_roles m ON m.oid = am.member
       WHERE r.rolname = ANY (v_roles)
         AND NOT m.rolsuper
         AND m.rolname NOT IN ('${var.role_creator}', '${local.installer_role}')
       ORDER BY 1
       LIMIT 1;
      IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION 'pgcage: unexpected member of a cage role (%)', v_bad
          USING HINT = 'Only role_creator and installer_role may hold a cage role; pgcage install --external-roles refuses any other inbound membership.';
      END IF;
      -- [roles.limits] max_password_validity_seconds, judged by the server's clock.
      IF v_max_validity IS NOT NULL THEN
        SELECT r.rolname INTO v_bad
          FROM pg_catalog.pg_roles r
         WHERE r.rolname = ANY (v_logins)
           AND (r.rolvaliduntil IS NULL
                OR r.rolvaliduntil = 'infinity'::pg_catalog.timestamptz
                OR r.rolvaliduntil <= pg_catalog.clock_timestamp()
                OR r.rolvaliduntil > pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => v_max_validity))
         LIMIT 1;
        IF v_bad IS NOT NULL THEN
          RAISE EXCEPTION 'pgcage: login % has no unexpired, finite VALID UNTIL inside max_password_validity_seconds (%)', v_bad, v_max_validity;
        END IF;
      END IF;
    END
    $pgcage_tf$;
  SQL

  # No BEGIN/COMMIT here: psql --single-transaction supplies them.
  bootstrap_sql = join("\n", concat(
    [
      "SET LOCAL search_path = pg_catalog, pg_temp;",
      "SET LOCAL client_min_messages = warning;",
    ],
    local.role_setting_sql,
    [trimspace(local.exec_transaction_timeout_sql)],
    [trimspace(local.stale_member_revoke_sql)],
    local.installer_grant_sql,
    [trimspace(local.verify_sql)],
  ))

  # The SQL travels in an environment variable and reaches psql on stdin (`-f -`): it is never
  # a command-line argument, and neither is any password (psql reads PGPASSWORD itself).
  #   -X                    ignore ~/.psqlrc
  #   --single-transaction  one BEGIN ... COMMIT around the whole script: all of it or none
  #   -v ON_ERROR_STOP=1    stop, exit non-zero and roll back at the first error
  psql_command = "printf '%s\\n' \"$PGCAGE_SQL\" | \"$PSQL_BIN\" -X --quiet --single-transaction -v ON_ERROR_STOP=1 -f -"

  # Which server the hooks talk to, and as whom. None of it is secret. A change to any of these
  # is a different server or a different role creator, so every hook has to run again there.
  hook_identity = {
    pg_host      = var.pg_host
    pg_port      = tostring(var.pg_port)
    pg_database  = var.pg_database
    role_creator = var.role_creator
  }

  psql_environment = {
    PSQL_BIN          = var.psql_bin
    PGHOST            = var.pg_host
    PGPORT            = tostring(var.pg_port)
    PGDATABASE        = var.pg_database
    PGUSER            = var.role_creator
    PGSSLMODE         = var.pg_sslmode
    PGCONNECT_TIMEOUT = "15"
    PGAPPNAME         = "pgcage-terraform"
  }
}

# Refuse a contract this configuration does not understand before touching the cluster.
# Every string interpolated into SQL above is constrained here.
resource "terraform_data" "contract_guard" {
  input = local.contract.spec_sha256

  lifecycle {
    precondition {
      condition     = local.contract.format == "pgcage.roles_contract/v1"
      error_message = "Unsupported roles contract format; expected pgcage.roles_contract/v1."
    }

    precondition {
      condition     = alltrue([for name in local.role_names : can(regex("^[a-z][a-z0-9_]{0,62}$", name))])
      error_message = "The contract holds a role name that is not a plain lowercase identifier."
    }

    precondition {
      condition     = alltrue([for r in values(local.roles) : r.inherit == false && r.bypassrls == false])
      error_message = "Every cage role must be NOINHERIT and NOBYPASSRLS."
    }

    precondition {
      condition = can(regex("^[a-z][a-z0-9_]{0,39}$", local.role_prefix)) && alltrue([
        for name, lane in local.lane : name == "${local.role_prefix}_${lane}"
      ])
      error_message = "role_prefix must match ^[a-z][a-z0-9_]{0,39}$, and every login role must be named <role_prefix>_<lane>."
    }

    precondition {
      condition     = sort(values(local.lane)) == sort(local.expected_lanes)
      error_message = "The contract must hold exactly the seven login lanes: exec, approver, agent_issuer, approver_issuer, admin, auditor, worker."
    }

    precondition {
      condition = alltrue(flatten([
        for r in values(local.login_roles) : [
          for guc, value in r.settings :
          can(regex("^[a-z_]+$", guc)) && can(regex("^[a-z0-9 ]+$", value))
        ]
      ]))
      error_message = "The contract holds a role setting with unexpected characters."
    }

    precondition {
      condition     = alltrue(flatten([for t in values(local.timeout_ms) : [for ms in values(t) : ms != null]]))
      error_message = "Every login needs statement_timeout and idle_in_transaction_session_timeout given as a number followed by ms, s, min, or h."
    }

    precondition {
      condition     = !contains(local.role_names, var.role_creator) && !contains(local.role_names, local.installer_role)
      error_message = "role_creator and installer_role must not be cage roles."
    }

    precondition {
      condition = alltrue([
        for lane in concat(keys(var.login_valid_until), keys(var.login_connection_limits), keys(var.connlimit_bounds), keys(nonsensitive(var.login_passwords))) :
        contains(local.expected_lanes, lane)
      ])
      error_message = "login_passwords, login_valid_until, login_connection_limits and connlimit_bounds are keyed by lane: exec, approver, agent_issuer, approver_issuer, admin, auditor, worker."
    }

    precondition {
      condition     = alltrue([for v in values(var.login_valid_until) : lower(v) == "infinity" || can(formatdate("YYYY", v))])
      error_message = "login_valid_until values must be RFC 3339 timestamps such as 2027-01-01T00:00:00Z."
    }

    precondition {
      condition     = local.password_bound_seconds == null || alltrue([for v in values(var.login_valid_until) : lower(v) != "infinity"])
      error_message = "The spec bounds password validity ([roles.limits] max_password_validity_seconds), so no login may have VALID UNTIL 'infinity': pgcage check would fail with ROLE_LIMIT_DRIFT."
    }

    precondition {
      condition = alltrue([
        for name, limit in local.connection_limit :
        limit >= 1 && floor(limit) == limit &&
        limit >= lookup(local.connlimit_bounds, local.lane[name], [limit, limit])[0] &&
        limit <= lookup(local.connlimit_bounds, local.lane[name], [limit, limit])[1]
      ])
      error_message = "A login CONNECTION LIMIT is not a positive whole number inside its lane's [roles.limits.connlimit] bounds."
    }

    precondition {
      condition     = alltrue([for owner in var.owner_set_roles : !contains(local.role_names, owner) && owner != local.installer_role])
      error_message = "owner_set_roles lists application table owners and journal owners; it must not contain cage roles or installer_role."
    }

    precondition {
      condition     = length(var.owner_set_roles) == 0 || var.role_creator_is_superuser || local.installer_role != var.role_creator
      error_message = "owner_set_roles needs a separate installer_role when role_creator is not a superuser: the window is granted to installer_role and must close without role_creator's own ADMIN on the owners."
    }
  }
}

# ---------------------------------------------------------------------------
# Preflight: server version, role_creator attributes, createrole_self_grant = ''
# ---------------------------------------------------------------------------

resource "terraform_data" "preflight" {
  # Runs again whenever the check, the set of roles to create, the server or the role creator
  # changes. A preflight that passed on one server says nothing about another.
  triggers_replace = merge(local.hook_identity, {
    sql_sha256   = sha256(local.preflight_sql)
    roles_sha256 = sha256(join(",", local.role_names))
  })

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command     = local.psql_command
    environment = merge(local.psql_environment, { PGCAGE_SQL = local.preflight_sql })
  }

  depends_on = [terraform_data.contract_guard]
}

# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

# With PGPASSWORD exported, the provider and the psql hooks share one credential that
# never enters Terraform variables or state.
provider "postgresql" {
  host            = var.pg_host
  port            = var.pg_port
  database        = var.pg_database
  username        = var.role_creator
  sslmode         = var.pg_sslmode
  superuser       = var.role_creator_is_superuser
  connect_timeout = 15
}

# 3 + N NOLOGIN roles: <prefix>_owner, <prefix>_writer_fn, <prefix>_ops_fn and one
# isolated reader per bound table.
resource "postgresql_role" "definer" {
  for_each = local.nologin_roles

  name                      = each.key
  login                     = false
  inherit                   = false
  superuser                 = false
  create_database           = false
  create_role               = false
  replication               = false
  bypass_row_level_security = false
  connection_limit          = -1

  # Never REASSIGN/DROP OWNED on destroy: once the cage is installed these roles own
  # it, so DROP ROLE fails closed until `pgcage uninstall` has run.
  skip_reassign_owned = true

  depends_on = [terraform_data.contract_guard, terraform_data.preflight]
}

# 7 LOGIN roles, one per custody lane.
resource "postgresql_role" "login" {
  for_each = local.login_roles

  name                      = each.key
  login                     = true
  inherit                   = false
  superuser                 = false
  create_database           = false
  create_role               = false
  replication               = false
  bypass_row_level_security = false
  connection_limit          = local.connection_limit[each.key]

  # Milliseconds. Same effective values as the '5s' / '10s' literals in 01_roles.sql.
  statement_timeout                   = local.timeout_ms[each.key]["statement_timeout"]
  idle_in_transaction_session_timeout = local.timeout_ms[each.key]["idle_in_transaction_session_timeout"]

  # Bootstrap credential only. Terraform stores it in state, so keep the state backend
  # encrypted and let the secret manager rotate it immediately after creation.
  password = lookup(var.login_passwords, local.lane[each.key], null)

  # Finite whenever the spec bounds password validity; see local.default_valid_until.
  valid_until = lookup(var.login_valid_until, local.lane[each.key], local.default_valid_until)

  skip_reassign_owned = true

  lifecycle {
    # Rotation belongs to the secret manager; Terraform must not revert it.
    ignore_changes = [password, valid_until]
  }

  depends_on = [terraform_data.contract_guard, terraform_data.preflight]
}

# ---------------------------------------------------------------------------
# SQL hook: remaining role settings, PostgreSQL 16+ membership options, verification
# ---------------------------------------------------------------------------

resource "terraform_data" "role_bootstrap" {
  triggers_replace = merge(local.hook_identity, {
    sql_sha256 = sha256(local.bootstrap_sql)

    # One entry per role resource instance. `id` is the role name, but it is unknown while a plan
    # creates or replaces that role, and an unknown value here replaces this resource. A role that
    # was dropped and created again under its old name therefore gets its settings and its
    # installer membership back, although the SQL text above did not change.
    role_instances = jsonencode(merge(
      { for name, r in postgresql_role.definer : name => r.id },
      { for name, r in postgresql_role.login : name => r.id },
    ))
  })

  # One transaction: either every statement applies or none does.
  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command     = local.psql_command
    environment = merge(local.psql_environment, { PGCAGE_SQL = local.bootstrap_sql })
  }

  depends_on = [postgresql_role.definer, postgresql_role.login]
}

# ---------------------------------------------------------------------------
# Install window: SET access to table owners and journal owners
# ---------------------------------------------------------------------------

# The declared state of the window, and the only source of the owner_set_access output. It is
# replaced whenever that declaration changes. Every terraform_data.owner_set instance depends on
# it, so Terraform revokes the memberships that have to go BEFORE it replaces this resource, which
# then revokes what is left of the window and verifies, in one transaction, that installer_role can
# become no owner the window is closed for: a REVOKE that fails, or a closure the server does not
# confirm, leaves this resource and the output exactly as they were. "closed" is never reported on
# the strength of the variables alone.
resource "terraform_data" "owner_set_window" {
  triggers_replace = merge(local.hook_identity, {
    installer_role = local.installer_role
    open           = join(",", local.owner_set_open)
    closed         = join(",", local.owner_set_closed)
  })

  input = local.owner_set_report

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command     = local.psql_command
    environment = merge(local.psql_environment, { PGCAGE_SQL = local.owner_set_window_sql })
  }

  depends_on = [terraform_data.contract_guard, terraform_data.preflight]
}

# One instance per owner in owner_set_roles while the window is open. Creating an instance grants
# installer_role `WITH INHERIT FALSE, SET TRUE` on that owner; destroying it revokes the
# membership. An owner taken out of the list, and the whole window when owner_set_access = false,
# is therefore revoked by its own instance and cannot be left behind unless the role was renamed.
resource "terraform_data" "owner_set" {
  for_each = var.owner_set_access ? toset(var.owner_set_roles) : toset([])

  # What one membership is: who may become whom, granted by whom, on which server. A change to
  # any of these replaces the instance: REVOKE where it was granted, then GRANT anew.
  triggers_replace = merge(local.hook_identity, {
    owner          = each.key
    installer_role = local.installer_role
  })

  # A destroy-time provisioner may only read `self`, so whatever the REVOKE needs besides the
  # identity above is kept here. Nothing in it is secret: psql reads PGPASSWORD itself.
  input = {
    psql_bin   = var.psql_bin
    pg_sslmode = var.pg_sslmode
  }

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command     = local.psql_command
    environment = merge(local.psql_environment, { PGCAGE_SQL = local.owner_set_grant_sql[each.key] })
  }

  # The same psql invocation as local.psql_command, spelled out because of the `self` rule.
  provisioner "local-exec" {
    when        = destroy
    interpreter = ["/bin/sh", "-c"]
    command     = "printf '%s\\n' \"$PGCAGE_SQL\" | \"$PSQL_BIN\" -X --quiet --single-transaction -v ON_ERROR_STOP=1 -f -"
    environment = {
      PSQL_BIN          = self.input.psql_bin
      PGHOST            = self.triggers_replace.pg_host
      PGPORT            = self.triggers_replace.pg_port
      PGDATABASE        = self.triggers_replace.pg_database
      PGUSER            = self.triggers_replace.role_creator
      PGSSLMODE         = self.input.pg_sslmode
      PGCONNECT_TIMEOUT = "15"
      PGAPPNAME         = "pgcage-terraform"
      PGCAGE_SQL        = <<-SQL
        SET LOCAL search_path = pg_catalog, pg_temp;
        SET LOCAL client_min_messages = warning;
        DO $pgcage_tf_owner$
        DECLARE
          v_owner pg_catalog.text := '${self.triggers_replace.owner}';
          v_member pg_catalog.text := '${self.triggers_replace.installer_role}';
          v_me pg_catalog.oid := CASE WHEN (SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER)
                                      THEN 10 ELSE CURRENT_USER::pg_catalog.regrole::pg_catalog.oid END;
        BEGIN
          -- A dropped role took its memberships with it. Whether the window is really closed is
          -- verified by terraform_data.owner_set_window, which runs after every instance due to go,
          -- revokes what is left of the window on the closed owners, and refuses to report it closed
          -- while installer_role can still become a renamed owner.
          IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = v_owner)
             AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = v_member) THEN
            -- The role under the owner's name must hold the grant this instance made: if it does not, the owner
            -- it was granted on may have been renamed (keeping the grant) and its name taken by a new role, and a
            -- REVOKE here would only warn while the original grant stays live.
            IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members am
                            WHERE am.roleid = v_owner::pg_catalog.regrole AND am.member = v_member::pg_catalog.regrole
                              AND am.grantor = v_me) THEN
              RAISE EXCEPTION 'pgcage: % holds no window grant on the role now named %, so it cannot be revoked here', v_member, v_owner
                USING HINT = 'Was the owner renamed while the window was open (and its name reused)? REVOKE the grant on the renamed role (see pg_catalog.pg_auth_members), then GRANT the current role as owner_set_grant_sql does so this hook can revoke it, and apply again.';
            END IF;
            EXECUTE pg_catalog.format('REVOKE %I FROM %I', v_owner, v_member);
          END IF;
        END
        $pgcage_tf_owner$;
      SQL
    }
  }

  depends_on = [terraform_data.contract_guard, terraform_data.owner_set_window]
}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

output "role_prefix" {
  description = "Role prefix taken from the contract."
  value       = local.role_prefix
}

output "spec_sha256" {
  description = "Digest of the pgcage.toml the contract was compiled from."
  value       = local.contract.spec_sha256
}

output "login_roles" {
  description = "Login role name per custody lane. Each belongs in its own secret scope."
  value       = { for name, lane in local.lane : lane => name }
}

output "definer_roles" {
  description = "The three fixed NOLOGIN roles."
  value       = local.fixed_definers
}

output "reader_roles" {
  description = "Per-binding NOLOGIN reader roles (N of 10 + N)."
  value       = local.reader_roles
}

output "role_count" {
  description = "Total cage roles provisioned (10 + N)."
  value       = length(local.role_names)
}

output "connection_limits" {
  description = "Effective CONNECTION LIMIT per lane (contract value, clamped into [roles.limits.connlimit], or the explicit override)."
  value       = { for name, lane in local.lane : lane => local.connection_limit[name] }
}

output "password_validity_bound_seconds" {
  description = "The [roles.limits] password-validity bound in force, or null when the spec declares none."
  value       = local.password_bound_seconds
}

output "owner_set_access" {
  description = "The install window as last confirmed on the server: the owners installer_role may SET ROLE to, \"closed\", or \"not used\". Close the window (owner_set_access = false) after the install or migration. An apply that cannot revoke a membership, or finds installer_role still able to become a listed owner, fails and leaves this value unchanged."
  value       = terraform_data.owner_set_window.output
}

output "pgcage_install_command" {
  description = "Next step, run as installer_role. Add --owner-mode external when table owners apply 02_owner_grants_<owner>.sql themselves."
  value       = "pgcage install --spec pgcage.toml --external-roles${local.role_creator_flag}"

  depends_on = [terraform_data.role_bootstrap, terraform_data.owner_set]
}
