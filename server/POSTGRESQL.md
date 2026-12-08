# PostgreSQL-only database architecture

PostgreSQL 17 is the only supported application database for this repository.

## No SQLite compatibility or migration

This project intentionally does not import, convert, attach, dual-write, or fall back to SQLite files. There is no SQLite-to-PostgreSQL migration command or compatibility layer. A new PostgreSQL database is initialized from the embedded forward-only SQL schema migrations. Existing SQLite files are outside the supported deployment path and are intentionally abandoned.

## Database isolation

| Repository | Database | Application role | Maintenance role |
| --- | --- | --- | --- |
| `Tony855/S5M-Master` | `s5m_master` | `s5m_master_app` | `s5m_master_maintenance` |
| `Tony855/S5M-Server` (unified Server + Agent source) | `s5m_agent_smartdns` | `s5m_agent_smartdns_app` | `s5m_agent_smartdns_maintenance` |

The unified `Tony855/S5M-Server` repository owns the Server controller and Agent source, but Agent processes never connect directly to PostgreSQL. The separate `Tony855/S5M-Master` control-plane project uses its own PostgreSQL 17 database and roles. The Server database keeps the historical `s5m_agent_smartdns` product identity and volume names for compatibility with existing installations and backups; do not rename these identifiers as a cosmetic repository cleanup. Database names, login roles, credentials, migration-version tables, backup archives, and ownership remain independent between the Server and Master applications. Never share application roles or database volumes between them.

The Go management server connects using its non-superuser application role. The separate maintenance role is also non-superuser, has only the database-creation capability needed for restore staging, and is used for backup/restore operations. A bootstrap superuser is used only during first-time PostgreSQL container initialization and its credential is never passed to the application container. Agent processes do not connect to PostgreSQL; they continue communicating with the management server through the existing authenticated protocol.

## Schema and migrations

- Embedded SQL migrations are applied in filename/version order.
- `schema_migrations` records applied versions and SHA-256 checksums; startup rejects modified historical migration files and duplicate version numbers.
- A PostgreSQL advisory lock serializes schema upgrades across concurrent server starts.
- Each migration executes transactionally; a failed migration is rolled back and its version is not recorded.
- Runtime queries use PostgreSQL dollar placeholders through the centralized `database/sql` rebinding layer and pgx stdlib driver.
- PostgreSQL-native types are used for booleans, JSON documents, timestamps, identity keys, and transactional locking.

Migrations are forward-only. Each database also carries an immutable repository product identity (`s5m_agent_smartdns`); startup and isolated restore validation reject a database or backup from the other S5M repository. No SQLite schema or data is read.

## Backups and restore

Backups use PostgreSQL custom-format `pg_dump` archives. Restore first loads the archive into a separately named temporary database, validates the schema and administrator state, then swaps database names while retaining the pre-restore database for rollback. The maintenance connection is isolated from the application connection pool.

## Validation

CI runs PostgreSQL 17 service containers for server tests and installer validation. It also builds the server images for AMD64 and ARM64 and runs the existing Agent/Mihomo integration workflows. A successful Go compilation alone is not considered sufficient: SQL behavior and schema setup must pass against PostgreSQL.
