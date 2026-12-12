package app

import (
 "context"
 "crypto/sha256"
 "database/sql"
 "encoding/hex"
 "fmt"
 "io/fs"
 "sort"
 "strconv"
 "strings"
 "time"

 "s5m-server/migrations"
)

func (s *Store) migrate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("获取 PostgreSQL 迁移连接失败: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock(741236987)"); err != nil {
		return fmt.Errorf("获取 PostgreSQL Schema 迁移锁失败: %w", err)
	}
	defer func() {
		unlockCtx, unlockCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer unlockCancel()
		_, _ = conn.ExecContext(unlockCtx, "SELECT pg_advisory_unlock(741236987)")
	}()

	if _, err := conn.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version BIGINT PRIMARY KEY,
			checksum TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
		)
	`); err != nil {
		return fmt.Errorf("创建 PostgreSQL 迁移版本表失败: %w", err)
	}

	files, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return fmt.Errorf("读取 PostgreSQL 迁移列表失败: %w", err)
	}
	sort.Strings(files)
	seenVersions := make(map[int64]string, len(files))
	for _, file := range files {
		prefix := strings.SplitN(file, "_", 2)[0]
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil || version < 1 {
			return fmt.Errorf("无效的 PostgreSQL 迁移文件名: %s", file)
		}
		if previous, exists := seenVersions[version]; exists {
			return fmt.Errorf("重复的 PostgreSQL 迁移版本 %d: %s 与 %s", version, previous, file)
		}
		seenVersions[version] = file
	}
	appliedRows, err := conn.QueryContext(ctx, "SELECT version FROM schema_migrations ORDER BY version")
	if err != nil { return fmt.Errorf("读取 PostgreSQL 已应用迁移历史失败: %w", err) }
	var appliedVersions []int64
	for appliedRows.Next() {
		var version int64
		if err := appliedRows.Scan(&version); err != nil {
			_ = appliedRows.Close()
			return fmt.Errorf("读取 PostgreSQL 已应用迁移版本失败: %w", err)
		}
		appliedVersions = append(appliedVersions, version)
	}
	if err := appliedRows.Err(); err != nil {
		_ = appliedRows.Close()
		return fmt.Errorf("遍历 PostgreSQL 已应用迁移历史失败: %w", err)
	}
	if err := appliedRows.Close(); err != nil { return fmt.Errorf("关闭 PostgreSQL 迁移历史结果失败: %w", err) }
	for _, version := range appliedVersions {
		if _, exists := seenVersions[version]; !exists {
			return fmt.Errorf("PostgreSQL 迁移历史包含仓库中已不存在的版本 %d", version)
		}
	}
	// Schema changes are maintenance writes too. If the durable business
	// barrier is not open, refuse to apply any newly introduced migration rather
	// than letting an app restart mutate the source during a cutover window.
	barrierExists := false
	if err := conn.QueryRowContext(ctx, "SELECT to_regclass('migration_write_barrier') IS NOT NULL").Scan(&barrierExists); err != nil {
		return fmt.Errorf("检查 PostgreSQL 迁移写屏障是否存在失败: %w", err)
	}
	barrierState := ""
	if barrierExists {
		if err := conn.QueryRowContext(ctx, "SELECT state FROM migration_write_barrier WHERE singleton=TRUE").Scan(&barrierState); err != nil {
			return fmt.Errorf("读取 PostgreSQL 迁移写屏障状态失败，拒绝执行 Schema 迁移: %w", err)
		}
		if barrierState != migrationWriteBarrierOpen && barrierState != migrationWriteBarrierFrozen && barrierState != migrationWriteBarrierMaintenance {
			return fmt.Errorf("PostgreSQL 迁移写屏障状态无效，拒绝执行 Schema 迁移")
		}
	}
	for _, file := range files {
		prefix := strings.SplitN(file, "_", 2)[0]
		version, _ := strconv.ParseInt(prefix, 10, 64)
		migrationSQL, err := fs.ReadFile(migrations.FS, file)
		if err != nil {
			return fmt.Errorf("读取 PostgreSQL 迁移 %s 失败: %w", file, err)
		}
		digest := sha256.Sum256(migrationSQL)
		checksum := hex.EncodeToString(digest[:])
		var appliedChecksum string
		err = conn.QueryRowContext(ctx, "SELECT checksum FROM schema_migrations WHERE version=$1", version).Scan(&appliedChecksum)
		if err == nil {
			if appliedChecksum != checksum {
				return fmt.Errorf("PostgreSQL 迁移 %d 内容校验失败：已应用迁移文件不可修改", version)
			}
			continue
		}
		if err != sql.ErrNoRows {
			return fmt.Errorf("检查 PostgreSQL 迁移版本 %d 失败: %w", version, err)
		}
		if barrierExists && barrierState != migrationWriteBarrierOpen {
			return fmt.Errorf("PostgreSQL 迁移写屏障未开放，拒绝应用待执行 Schema 迁移 %d", version)
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("启动 PostgreSQL 迁移 %s 事务失败: %w", file, err)
		}
		for _, statement := range splitPostgresStatements(string(migrationSQL)) {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("执行 PostgreSQL 迁移 %s 失败: %w", file, err)
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,checksum) VALUES($1,$2)", version, checksum); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("记录 PostgreSQL 迁移 %s 失败: %w", file, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("提交 PostgreSQL 迁移 %s 失败: %w", file, err)
		}
	}
	return nil
}
