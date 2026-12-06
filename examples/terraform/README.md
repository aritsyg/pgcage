# Terraform: external role provisioning for `pgcage`

Applies to pgcage v0.7 and v0.8 (roles contract format `pgcage.roles_contract/v1`).

This example provisions the `10 + N` cage roles with the
[`cyrilgdn/postgresql`](https://registry.terraform.io/providers/cyrilgdn/postgresql/latest) provider so
that `pgcage install --external-roles` can run without `CREATEROLE` (the `admin_only` posture).

It creates roles, role-level settings, and role memberships. It does not create schemas, ledger
tables, routines, or grants on your application tables: those stay with `pgcage install` and the
per-owner `02_owner_grants_<owner>.sql` files.

## What gets provisioned

`main.tf` reads `01_roles_contract.json` (format `pgcage.roles_contract/v1`) and creates exactly the
roles it lists:

| Roles | Count | Attributes |
| --- | --- | --- |
| `<prefix>_exec`, `_approver`, `_agent_issuer`, `_approver_issuer`, `_admin`, `_auditor`, `_worker` | 7 | `LOGIN NOINHERIT`, `CONNECTION LIMIT` from the contract (kept inside `[roles.limits.connlimit]`), a finite `VALID UNTIL` when the spec bounds password validity, four role-level settings (and `transaction_timeout = 15s` on `_exec` on PostgreSQL 17+, as `01_roles.sql` sets it) |
| `<prefix>_owner`, `_writer_fn`, `_ops_fn` | 3 | `NOLOGIN NOINHERIT` |
| one reader per bound table (`<prefix>_r_<binding>`) | N | `NOLOGIN NOINHERIT` |

Every role is also `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`, matching the
`CREATE ROLE` statements in `01_roles.sql`. A spec with no bound tables yields 10 roles.

## Prerequisites

- PostgreSQL 16 or newer. `pgcage` refuses older servers.
- Terraform 1.4 or newer (the configuration uses the built-in `terraform_data` resource).
- `psql` on the machine that runs `terraform apply`.
- A role for Terraform to connect as: a superuser, or a non-superuser with `CREATEROLE`.
  Use a dedicated automation role, not a shared group role such as `rds_superuser`: `pgcage check`
  fails on any non-superuser membership into the role creator.
- For a non-superuser role creator, `createrole_self_grant` must be empty, which is the PostgreSQL
  default. The `terraform_data.preflight` hook checks this before any role is created and stops
  the apply otherwise; see [The `createrole_self_grant` guard](#the-createrole_self_grant-guard).
- A direct connection to the primary, not a transaction-mode pooler.

## Workflow

```bash
# 1. Compile the spec. This writes 01_roles.sql, 01_roles_contract.json,
#    02_owner_grants_<owner>.sql, 03_schema.sql and pgcage.descriptor.json.
#    A spec with bound tables introspects them read-only through the DSN.
PGCAGE_ADMIN_DSN=... pgcage plan --spec pgcage.toml --external-roles --out-dir ./pgcage_plan

# 2. Provision the roles. The role_creator password comes from the environment.
export PGPASSWORD="$(vault kv get -field=password secret/pg/cloud_iac)"
terraform init
terraform apply \
  -var pg_host=db.internal -var pg_database=app \
  -var role_creator=cloud_iac -var installer_role=cage_installer

# 3. Each table owner applies their own column grants (owner_mode = external).
#    The password comes from ~/.pgpass, a service file or PGPASSWORD, never from the command line.
PGSERVICE=app_owner psql -X --single-transaction -v ON_ERROR_STOP=1 \
  -f ./pgcage_plan/02_owner_grants_<owner>.sql

# 4. Install the cage as installer_role. `terraform output pgcage_install_command`
#    prints this line with the right --role-creator flag (only needed when a non-superuser
#    role_creator and a separate installer_role both hold ADMIN on the cage roles).
PGCAGE_ADMIN_DSN=... pgcage install --spec pgcage.toml \
  --external-roles --owner-mode external --role-creator cloud_iac

# 5. Capture the lock and verify.
PGCAGE_AUDITOR_DSN=... pgcage lock  --spec pgcage.toml -o pgcage.lock.json
PGCAGE_AUDITOR_DSN=... pgcage check --lock pgcage.lock.json --spec pgcage.toml
```

Re-run step 1 and `terraform apply` whenever a spec migration adds or removes a bound table, because
that changes the set of reader roles.

Every `psql` invocation in this example, including the two hooks in `main.tf`, has the same shape:
`psql -X --single-transaction -v ON_ERROR_STOP=1 -f <file>`. `-X` ignores `~/.psqlrc`,
`--single-transaction` wraps the file in one `BEGIN ... COMMIT`, and `ON_ERROR_STOP=1` makes the first
error abort and roll back instead of continuing with half a script. No password is ever an argument:
`psql` reads it from `PGPASSWORD`, `~/.pgpass` or a service file. The hooks pass their SQL through an
environment variable to `psql -f -` (standard input), so the SQL is not on the command line either.

## The `createrole_self_grant` guard

When a non-superuser with `CREATEROLE` creates a role, PostgreSQL 16+ gives the creator a membership
in the new role, with the options named by the creator's `createrole_self_grant` setting. If that
setting contains `set` or `inherit`, the creator can become, or inherits from, every cage role it
creates. `pgcage install --external-roles` refuses such an edge (`EXTERNAL_ROLE_INBOUND_MEMBERSHIP`),
but by then all `10 + N` roles already exist with the wrong membership.

`terraform_data.preflight` therefore runs first, as `role_creator`, and both role resources depend on
it. It fails the apply when:

- the server is older than PostgreSQL 16;
- `role_creator` has neither `SUPERUSER` nor `CREATEROLE`, or `role_creator_is_superuser` does not
  match the server;
- `role_creator` is not a superuser and its effective `createrole_self_grant` is not empty.

The fix for the last case is printed as the error hint:

```sql
ALTER ROLE cloud_iac SET createrole_self_grant = '';
```

The hook runs again whenever the set of roles in the contract changes.

## Password expiry and connection limits (`[roles.limits]`)

If the spec declares `[roles.limits]`, `pgcage check` fails with `ROLE_LIMIT_DRIFT` unless every login
has a finite `VALID UNTIL` no further away than `max_password_validity_seconds`, and a
`CONNECTION LIMIT` inside its lane's `[roles.limits.connlimit]` bounds. This configuration keeps both
true from the first apply:

| Input | Effect |
| --- | --- |
| `max_password_validity_seconds` | Mirror of the spec's bound, in seconds. Logins without an explicit `login_valid_until` are created with `VALID UNTIL` = now + 90% of the bound. The 10% margin absorbs clock difference between this machine and the server. `"infinity"` is refused for every lane. |
| `login_valid_until` | Explicit RFC 3339 expiry per lane, for example from your rotation job. |
| `connlimit_bounds` | Mirror of `[roles.limits.connlimit]` as `lane = [min, max]`. A contract value outside the bounds is clamped into them (`exec = 20` with bounds `[30, 50]` becomes `30`). |
| `login_connection_limits` | Explicit `CONNECTION LIMIT` per lane. Must lie inside the lane's bounds. |

`01_roles_contract.json` does not carry `[roles.limits]` in pgcage v0.7.0, which is why the two mirror
variables exist. If your contract has a `role_limits` object, it is read automatically and the
variables only need setting to override it.

With no bound in the spec, `VALID UNTIL` starts as `infinity`. In that case `pgcage check` pins the
value captured in the lock, so capture a new lock after every rotation that changes it.

The SQL hook re-checks the expiry rule with the server's clock on every run, so a clock problem fails
`terraform apply` rather than the next `pgcage check`. `ignore_changes` covers `password` and
`valid_until`: after creation they belong to the rotation job. A rotation must set a new password and
a new `VALID UNTIL` together; extending `VALID UNTIL` alone satisfies the check without rotating
anything.

## Table owners, journal owners and the install window

The cage roles are not the only roles `pgcage install` touches:

- With `--owner-mode set_role` (the default) the installer runs each owner's column grants itself,
  through `SET LOCAL ROLE <table owner>`.
- For a spec with `[tables.<key>.journal]`, the install enrolls the journal table through
  `SET LOCAL ROLE <journal owner>`. pgcage v0.7.0 does this in every owner mode, including
  `--owner-mode external`, and `pgcage uninstall` does the same to remove the enrollment.

A non-superuser installer needs `SET` on those application roles for the duration of the install,
and should not keep it afterwards. List them in `owner_set_roles`:

```hcl
owner_set_roles  = ["app_owner", "billing_owner", "journal_owner"]
owner_set_access = true   # the install window is open
```

The hook then issues `GRANT "<owner>" TO "<installer_role>" WITH INHERIT FALSE, SET TRUE` for each.
`role_creator` must hold `ADMIN` on those roles directly (or be a superuser) to grant them; the hook refuses an
`ADMIN` it only inherits, because the closing hook could not find that grant to revoke it. A non-superuser
`role_creator` needs a separate `installer_role` for this window (the plan refuses `installer_role = null` then). After
`pgcage install` and `pgcage check` succeed, close the window and apply again:

```hcl
owner_set_access = false  # the hook now runs REVOKE "<owner>" FROM "<installer_role>"
```

The server confirms the closure: the apply fails while `installer_role` is still a member of a listed
owner (through any grantor or chain) or can administer one (an `ADMIN` option, held directly or through a
role it belongs to). If a listed owner no longer exists (it may have been renamed), the apply also fails
while `installer_role` holds a window-shaped grant from `role_creator` on a role the configuration does not
list. Revoking one owner's membership fails when the role now named like that owner lacks the window's
grant: the original owner may have been renamed, keeping the grant, and its name reused. Never remove a
renamed owner's old name from `owner_set_roles` while its window grant is live: close the window first
(`owner_set_access = false`), or rename the role back.

Open it again for a `pgcage migrate` that changes grants or bindings, and for `pgcage uninstall`.
Without the membership those commands stop with `42501 permission denied to set role "<owner>"`.

If the installer may never hold `SET` on a table owner, use `--owner-mode external`: each owner
applies `02_owner_grants_<owner>.sql` as in step 3, and only journal owners (if any) go in
`owner_set_roles`.

## The PostgreSQL 16+ membership clause

`pgcage` requires that whoever administers the cage roles can grant and revoke them but can never
become them or inherit their privileges. PostgreSQL 16 made that expressible per membership:

```sql
GRANT "<cage_role>" TO "<installer_role>" WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
```

`postgresql_grant_role` cannot emit this. In provider 1.27.0 its only option is `with_admin_option`,
which produces `GRANT ... WITH ADMIN OPTION`. On PostgreSQL 16+ that statement leaves `SET` enabled
and enables `INHERIT` whenever the member role has the `INHERIT` attribute. The `pgcage install`
preflight rejects any membership on a cage role that has either option enabled
(`EXTERNAL_ROLE_INBOUND_MEMBERSHIP`, SQLSTATE `55000`), and `pgcage check` reports it as
`UNAUTHORIZED_ROLE_EDGE`.

The `terraform_data.role_bootstrap` resource therefore runs the exact statement through `psql` in one
transaction. A `null_resource` with the same provisioner works identically on older Terraform. If you
cannot run `psql` from Terraform, apply the `GRANT` lines at the end of `01_roles.sql` (emitted when
you pass `--installer-role` to `pgcage plan`) in a migration step instead.

Which memberships exist depends on who connects:

| `role_creator` | `installer_role` | Memberships on each cage role |
| --- | --- | --- |
| non-superuser `CREATEROLE` | same role | The implicit one PostgreSQL 16 adds for the creator: `ADMIN TRUE, INHERIT FALSE, SET FALSE`. No explicit grant is issued. |
| non-superuser `CREATEROLE` | different role | The implicit creator membership, plus the explicit grant to `installer_role` from the hook. |
| superuser | same role | None. A superuser needs no membership. |
| superuser | different role | The explicit grant to `installer_role` from the hook. |

When `role_creator` is a non-superuser and a different role installs the cage (the second row), pass
`--role-creator <role_creator>` to `pgcage install` and `pgcage migrate`. `pgcage check` then pins
that role as the only non-superuser, non-installer `ADMIN` holder, fails on any non-superuser
membership into it (`ROLE_CREATOR_INBOUND_MEMBERSHIP`), and keeps a standing
`ROLE_CREATOR_TRUST_ROOT` warning so the trust root stays visible. When `role_creator` installs the
cage itself (the first row) it is the installer, and the flag is not needed.
`terraform output pgcage_install_command` prints the right form for your inputs.

The same hook also:

- applies `lock_timeout` and `default_transaction_isolation`, the two role-level settings from the
  contract that the provider has no attribute for, with the same `ALTER ROLE ... SET` statements as
  `01_roles.sql`;
- grants or revokes the install-window memberships on `owner_set_roles`;
- verifies the result: no forbidden role attribute, no membership with `INHERIT` or `SET` enabled,
  no cage role that is a member of another role, and, when the spec bounds password validity, a
  finite `VALID UNTIL` inside the bound on every login. This mirrors part of the `pgcage install`
  preflight so mistakes fail at `terraform apply`. The preflight remains the authoritative check.

The other two settings, `statement_timeout` and `idle_in_transaction_session_timeout`, go through
the provider's own attributes as integer milliseconds. The provider re-reads them as integers on
every refresh and fails on a stored value such as `5s`, so do not also apply `01_roles.sql` to roles
that Terraform manages. The effective timeouts are the same.

## Secrets

- **`role_creator` password.** Read from `PGPASSWORD` by both the provider and the hooks. It is never a
  Terraform variable and never enters state.
- **Login passwords.** `login_passwords` is a sensitive map keyed by lane (`exec`, `approver`,
  `agent_issuer`, `approver_issuer`, `admin`, `auditor`, `worker`). Source each entry from a different
  secret-manager path: the seven logins only separate duties if seven different holders have them.
  A lane you leave out is created without a password.
- **State.** The `password` attribute is stored in Terraform state. Use an encrypted backend and
  treat these values as bootstrap credentials that your secret manager rotates right away, for
  example with Vault database static roles. `ignore_changes` on `password` and `valid_until` keeps
  Terraform from reverting a rotation. With Terraform 1.11+ and provider 1.27.0+ you can switch to
  the write-only `password_wo` and `password_wo_version` arguments to keep the value out of state.
- **Server logs.** The provider sends `CREATE ROLE ... PASSWORD '...'` as a statement. If the server
  logs DDL, pass a precomputed `SCRAM-SHA-256$...` verifier as the password instead of plaintext.
- **Password expiry.** If your spec sets `[roles.limits] max_password_validity_seconds`, set the
  variable of the same name here. See
  [Password expiry and connection limits](#password-expiry-and-connection-limits-roleslimits).
- **Command lines.** Nothing in this example puts a password or a DSN on a command line, where
  `ps` and shell history would show it. Keep it that way in wrappers: export `PGPASSWORD` from the
  secret manager for the one command that needs it, or use `~/.pgpass` or a service file.

## Destroy

The order is: `pgcage uninstall`, then owner cleanup where owners are external, then
`terraform destroy`.

1. Open the install window if you use `owner_set_roles` (`owner_set_access = true`, apply), then run
   `pgcage uninstall --spec pgcage.toml` as `installer_role`. Do not pass `--drop-roles`: Terraform
   owns the roles.
2. With `--owner-mode external`, `pgcage uninstall` cannot act as the table owners, so each reader
   role still holds its column grants and, on tables with row-level security, its read policy. Each
   table owner removes them, for every bound table it owns:

   ```sql
   -- run as the table owner: psql -X --single-transaction -v ON_ERROR_STOP=1 -f cleanup.sql
   DROP POLICY IF EXISTS "<prefix>_cage_read_<binding>" ON <schema>.<table>;
   REVOKE ALL ON TABLE <schema>.<table> FROM "<prefix>_r_<binding>";
   REVOKE USAGE ON SCHEMA <schema> FROM "<prefix>_r_<binding>";
   ```

   `02_owner_grants_<owner>.sql` lists the exact objects: revoke what it granted. Until this is done
   `DROP ROLE "<prefix>_r_<binding>"` fails with `2BP01` and names the dependent objects.
3. Run `terraform destroy`.

The roles are created with `skip_reassign_owned = true`, so while the cage is installed, or while a
reader still holds a grant, `DROP ROLE` fails closed instead of reassigning or dropping the ledger.
Dropping a role removes its memberships, so the role hooks need no destroy step. Each membership that
`owner_set_roles` granted on an application role belongs to a `terraform_data.owner_set` instance whose
`when = destroy` hook revokes it (and refuses, instead of only warning, when the owner was renamed and its
name reused), so `terraform destroy` revokes them too. Still close the install window first
(`owner_set_access = false`, apply): the same hooks revoke the memberships, and `terraform_data.owner_set_window`
then verifies that the installer role can no longer become any owner.

## What was validated

`main.tf` passes `terraform fmt -check` and `terraform validate` with Terraform 1.17.2 and provider
1.27.0. It was applied by hand to a local PostgreSQL 18.7 for `saas_support` with both tables present
(12 roles), with `[roles.limits] max_password_validity_seconds = 2592000` and
`[roles.limits.connlimit] exec = [30, 50]` added to the spec, in two shapes:

- a non-superuser `CREATEROLE` role creator with a separate installer role and
  `owner_set_roles = ["app_owner", "billing_owner"]`;
- the same role creator installing the cage itself (no `installer_role`).

In both, `pgcage install --external-roles` succeeded, `pgcage lock` and `pgcage check --spec` passed
with no `ROLE_LIMIT_DRIFT` (logins had `VALID UNTIL` 27 days out and `exec` had `CONNECTION LIMIT 30`),
and a second `terraform plan` reported no changes. In the first shape the apply was also run once with
`createrole_self_grant = 'set, inherit'` on the role creator: the preflight stopped it before any role
was created. Setting `owner_set_access = false` removed the installer's memberships on both owners,
and `terraform destroy` failed until `pgcage uninstall` had run.

The journal path (`[tables.<key>.journal]` with a journal owner in `owner_set_roles`) and the
external-owner cleanup statements were not part of that run.

That run is not part of the repository's automated test suite, and the configuration has not been
applied to a managed service. Run it against a staging cluster first.
