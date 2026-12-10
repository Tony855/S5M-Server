package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const maxPostgresBackupSize = int64(128 << 20)

var errPostgresRestoreInProgress = errors.New("PostgreSQL restore already in progress")

func postgresRestoreRecoveryContext() (context.Context, context.CancelFunc) {
	// Client disconnects and request deadlines must not cancel database recovery.
	return context.WithTimeout(context.Background(), 2*time.Minute)
}

func execPostgresRestoreRecovery(conn *sql.Conn, statement string) (sql.Result, error) {
	ctx, cancel := postgresRestoreRecoveryContext()
	defer cancel()
	return conn.ExecContext(ctx, statement)
}

// acquirePostgresRestoreLock serializes restore/swap operations for one target
// database across all server processes sharing the PostgreSQL instance.
func acquirePostgresRestoreLock(ctx context.Context, db *sql.DB, targetName string) (*sql.Conn, func(), error) {
	// A failed unlock must not return a still-locked session to the pool.
	db.SetMaxIdleConns(0)
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, nil, err
	}
	key := "s5m-postgres-restore:" + targetName
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, key).Scan(&acquired); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if !acquired {
		_ = conn.Close()
		return nil, nil, errPostgresRestoreInProgress
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var unlocked bool
			if err := conn.QueryRowContext(unlockCtx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, key).Scan(&unlocked); err != nil {
				slog.Error("failed to release PostgreSQL restore advisory lock", "error", err)
			} else if !unlocked {
				slog.Error("PostgreSQL restore advisory lock was not held during release")
			}
			if err := conn.Close(); err != nil {
				slog.Error("failed to close PostgreSQL restore lock connection", "error", err)
			}
		})
	}
	return conn, release, nil
}

func postgresDatabaseURL(raw, databaseName string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" || u.Host == "" {
		return "", fmt.Errorf("PostgreSQL URL 无效")
	}
	if strings.TrimSpace(databaseName) == "" || strings.Contains(databaseName, "/") {
		return "", fmt.Errorf("PostgreSQL 数据库名无效")
	}
	u.Path = "/" + databaseName
	return u.String(), nil
}

func postgresURLParts(raw string) (databaseName, username string, parsed *url.URL, err error) {
	parsed, err = url.Parse(raw)
	if err != nil || parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" || parsed.Host == "" {
		return "", "", nil, fmt.Errorf("PostgreSQL URL 无效")
	}
	databaseName = strings.TrimPrefix(parsed.Path, "/")
	if databaseName == "" || strings.Contains(databaseName, "/") {
		return "", "", nil, fmt.Errorf("PostgreSQL URL 必须包含单一数据库名")
	}
	if parsed.User == nil {
		return "", "", nil, fmt.Errorf("PostgreSQL URL 缺少数据库用户名")
	}
	username = parsed.User.Username()
	if username == "" {
		return "", "", nil, fmt.Errorf("PostgreSQL URL 缺少数据库用户名")
	}
	return databaseName, username, parsed, nil
}

// postgresCLIURL removes the password from process arguments and passes it
// through the child process environment instead.
func postgresCLIURL(raw string) (string, []string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return "", nil, fmt.Errorf("PostgreSQL URL 无效")
	}
	username := u.User.Username()
	password, hasPassword := u.User.Password()
	u.User = url.User(username)
	env := []string{}
	if hasPassword {
		env = append(env, "PGPASSWORD="+password)
	}
	return u.String(), env, nil
}

func runPostgresCLI(ctx context.Context, name string, args []string, databaseURL string) error {
	cliURL, extraEnv, err := postgresCLIURL(databaseURL)
	if err != nil {
		return err
	}
	args = append([]string{"--dbname", cliURL}, args...)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// Do not echo command arguments: the DSN may contain non-secret routing data.
		return fmt.Errorf("%s failed: %w: %s", name, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (a *App) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil || !u.Enabled {
		writeErr(w, http.StatusUnauthorized, "未登录或账号已禁用")
		return
	}
	if u.Role != "admin" {
		writeErr(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	if err := os.MkdirAll(a.cfg.BackupDir, 0o700); err != nil { writeErr(w, http.StatusInternalServerError, "创建备份目录失败"); return }
	tmp, err := os.CreateTemp(a.cfg.BackupDir, ".s5m-postgres-backup-*.dump")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建 PostgreSQL 备份临时文件失败")
		return
	}
	path := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(path)
		writeErr(w, http.StatusInternalServerError, "设置备份文件权限失败")
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(path)
		writeErr(w, http.StatusInternalServerError, "准备备份文件失败")
		return
	}
	defer os.Remove(path)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	if err := runPostgresCLI(ctx, "pg_dump", []string{"--format=custom", "--no-owner", "--no-privileges", "--file", path}, a.cfg.DatabaseURL); err != nil {
		slog.Error("PostgreSQL backup failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "PostgreSQL 数据库备份失败")
		return
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 || info.Size() > maxPostgresBackupSize {
		writeErr(w, http.StatusInternalServerError, "PostgreSQL 备份为空或超过 128 MiB 限制")
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=s5m_agent_smartdns_postgres_backup.dump")
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, path)
}

func (a *App) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil || !u.Enabled {
		writeErr(w, http.StatusUnauthorized, "未登录或账号已禁用")
		return
	}
	if u.Role != "admin" {
		writeErr(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPostgresBackupSize+(1<<20))
	file, _, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "上传失败：请提供 PostgreSQL custom-format 备份文件")
		return
	}
	defer file.Close()
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	if err := os.MkdirAll(a.cfg.BackupDir, 0o700); err != nil { writeErr(w, http.StatusInternalServerError, "创建恢复目录失败"); return }
	tmp, err := os.CreateTemp(a.cfg.BackupDir, ".s5m-postgres-restore-*.dump")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建恢复临时文件失败")
		return
	}
	archivePath := tmp.Name()
	defer os.Remove(archivePath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		writeErr(w, http.StatusInternalServerError, "设置恢复文件权限失败")
		return
	}
	written, err := io.Copy(tmp, io.LimitReader(file, maxPostgresBackupSize+1))
	if err != nil || written == 0 || written > maxPostgresBackupSize {
		_ = tmp.Close()
		writeErr(w, http.StatusBadRequest, "备份文件读取失败、为空或超过 128 MiB 限制")
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		writeErr(w, http.StatusInternalServerError, "同步恢复文件失败")
		return
	}
	if err := tmp.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "关闭恢复文件失败")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Minute)
	defer cancel()
	if err := exec.CommandContext(ctx, "pg_restore", "--list", archivePath).Run(); err != nil {
		writeErr(w, http.StatusBadRequest, "文件不是有效的 PostgreSQL custom-format 备份")
		return
	}
	if strings.TrimSpace(a.cfg.DatabaseAdminURL) == "" {
		writeErr(w, http.StatusServiceUnavailable, "未配置 S5M_DATABASE_ADMIN_URL；数据库恢复需要独立维护账号")
		return
	}

	targetName, appUser, targetURL, err := postgresURLParts(a.cfg.DatabaseURL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "主数据库连接配置无效")
		return
	}
	adminName, _, adminURL, err := postgresURLParts(a.cfg.DatabaseAdminURL)
	if err != nil || !strings.EqualFold(targetURL.Host, adminURL.Host) || adminName == targetName {
		writeErr(w, http.StatusInternalServerError, "维护数据库 URL 必须连接同一 PostgreSQL 实例上的独立维护数据库")
		return
	}
	admin, err := sql.Open("pgx", a.cfg.DatabaseAdminURL)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "连接 PostgreSQL 维护数据库失败")
		return
	}
	defer admin.Close()
	if err := admin.PingContext(ctx); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "PostgreSQL 维护数据库不可用")
		return
	}


	restoreConn, releaseRestoreLock, err := acquirePostgresRestoreLock(ctx, admin, targetName)
	if errors.Is(err, errPostgresRestoreInProgress) {
		writeErr(w, http.StatusConflict, "当前数据库已有恢复任务运行；请等待该任务完成后重试")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "获取 PostgreSQL 恢复锁失败")
		return
	}
	defer releaseRestoreLock()
	// Recheck after acquiring the restore lock, then atomically enter durable
	// maintenance mode. The row lock drains existing business writers; every
	// new Store write is rejected until this operation explicitly completes.
	barrier, err := a.store.db.ReadMigrationWriteBarrier(ctx)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法确认迁移写屏障状态；已拒绝数据库恢复")
		return
	}
	if barrier.State != migrationWriteBarrierOpen || barrier.TargetWritesStarted {
		writeErr(w, http.StatusConflict, "迁移写屏障未开放或目标端已获准写入；当前禁止数据库恢复")
		return
	}
	sourceMaintenanceGeneration, err := a.store.db.BeginMigrationMaintenance(ctx, barrier.Generation, "PostgreSQL database restore")
	if err != nil {
		writeErr(w, http.StatusConflict, "无法进入数据库维护状态；可能有其他迁移或写事务正在运行")
		return
	}
	sourceMaintenanceActive := true
	sourceDatabaseReplaced := false
	defer func() {
		if !sourceMaintenanceActive || sourceDatabaseReplaced {
			return
		}
		current := a.store
		if current == nil {
			slog.Error("PostgreSQL restore left source maintenance barrier closed: Store is unavailable")
			return
		}
		reopenCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, reopenErr := current.db.EndMigrationMaintenance(reopenCtx, sourceMaintenanceGeneration, "restore aborted; source database retained"); reopenErr != nil {
			slog.Error("failed to reopen source migration maintenance barrier after restore abort", "error", reopenErr)
		}
	}()

	reopenStore := func() error {
		store, err := OpenStore(a.cfg.DatabaseURL)
		if err != nil {
			return err
		}
		a.store = store
		return nil
	}

	suffix := randomHex(8)
	// Prefix staging databases with this product's target database name so
	// concurrent restores of Master and Agent-SmartDNS cannot collide.
	tempName := targetName + "_restore_" + suffix
	backupName := targetName + "_before_restore_" + suffix
	qTemp := pgx.Identifier{tempName}.Sanitize()
	qBackup := pgx.Identifier{backupName}.Sanitize()
	qTarget := pgx.Identifier{targetName}.Sanitize()
	qOwner := pgx.Identifier{appUser}.Sanitize()

	if _, err := restoreConn.ExecContext(ctx, "CREATE DATABASE "+qTemp+" OWNER "+qOwner); err != nil {
		writeErr(w, http.StatusInternalServerError, "创建隔离恢复数据库失败")
		return
	}
	tempCreated := true
	defer func() {
		if tempCreated {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, err := restoreConn.ExecContext(cleanupCtx, "DROP DATABASE IF EXISTS " + qTemp + " WITH (FORCE)"); err != nil {
				slog.Error("failed to drop temporary PostgreSQL restore database", "error", err)
			}
		}
	}()
	tempURL, err := postgresDatabaseURL(a.cfg.DatabaseURL, tempName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成临时数据库连接失败")
		return
	}
	if err := runPostgresCLI(ctx, "pg_restore", []string{"--exit-on-error", "--no-owner", "--no-privileges", archivePath}, tempURL); err != nil {
		slog.Error("PostgreSQL restore archive failed", "error", err)
		writeErr(w, http.StatusBadRequest, "备份恢复到隔离数据库失败")
		return
	}

	candidate, err := OpenStore(tempURL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "恢复数据库未通过结构迁移和连接验证")
		return
	}
	candidateBarrier, err := candidate.db.ReadMigrationWriteBarrier(ctx)
	if err != nil || candidateBarrier.State != migrationWriteBarrierOpen || candidateBarrier.TargetWritesStarted {
		_ = candidate.db.Close()
		writeErr(w, http.StatusConflict, "备份中的迁移写屏障不是可恢复的开放状态，拒绝恢复")
		return
	}
	// Acquire the candidate's durable maintenance lease before any security
	// cleanup. No restored candidate may be mutated through an unguarded tx.
	candidateMaintenanceGeneration, err := candidate.db.BeginMigrationMaintenance(ctx, candidateBarrier.Generation, "PostgreSQL restore candidate staging")
	if err != nil {
		_ = candidate.db.Close()
		writeErr(w, http.StatusConflict, "无法冻结恢复候选数据库的业务写入，拒绝切换")
		return
	}
	if err := candidate.InvalidateRestoredSecurityState(); err != nil {
		_ = candidate.db.Close()
		writeErr(w, http.StatusInternalServerError, "清理恢复数据库中的旧会话和待执行命令失败")
		return
	}
	admins, err := candidate.CountEnabledAdmins()
	if err != nil || admins < 1 {
		_ = candidate.db.Close()
		writeErr(w, http.StatusBadRequest, "备份缺少有效管理员账户，拒绝恢复")
		return
	}
	if err := candidate.db.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "关闭隔离恢复数据库失败")
		return
	}

	// Stop accepting connections before checking for other server processes.
	if err := a.store.db.Close(); err != nil {
		if reopenErr := reopenStore(); reopenErr != nil {
			slog.Error("failed to reopen current PostgreSQL store after close error", "error", reopenErr)
		}
		writeErr(w, http.StatusInternalServerError, "关闭当前数据库连接池失败")
		return
	}
	if _, err := restoreConn.ExecContext(ctx, "ALTER DATABASE "+qTarget+" WITH ALLOW_CONNECTIONS false"); err != nil {
		if reopenErr := reopenStore(); reopenErr != nil { slog.Error("failed to reopen PostgreSQL store after aborted restore", "error", reopenErr) }
		writeErr(w, http.StatusInternalServerError, "无法进入数据库维护窗口")
		return
	}
	var active int
	if err := restoreConn.QueryRowContext(ctx, "SELECT COUNT(*) FROM pg_stat_activity WHERE datname=$1 AND pid<>pg_backend_pid()", targetName).Scan(&active); err != nil || active != 0 {
		_, _ = execPostgresRestoreRecovery(restoreConn, "ALTER DATABASE "+qTarget+" WITH ALLOW_CONNECTIONS true")
		if reopenErr := reopenStore(); reopenErr != nil { slog.Error("failed to reopen PostgreSQL store after aborted restore", "error", reopenErr) }
		writeErr(w, http.StatusConflict, "检测到其他主控进程仍连接数据库；已取消恢复，请先停止其他主控实例")
		return
	}
	if _, err := restoreConn.ExecContext(ctx, "ALTER DATABASE "+qTarget+" RENAME TO "+qBackup); err != nil {
		_, _ = execPostgresRestoreRecovery(restoreConn, "ALTER DATABASE "+qTarget+" WITH ALLOW_CONNECTIONS true")
		if reopenErr := reopenStore(); reopenErr != nil { slog.Error("failed to reopen PostgreSQL store after aborted restore", "error", reopenErr) }
		writeErr(w, http.StatusInternalServerError, "保留恢复前数据库失败")
		return
	}
	if _, err := restoreConn.ExecContext(ctx, "ALTER DATABASE "+qTemp+" RENAME TO "+qTarget); err != nil {
		_, _ = execPostgresRestoreRecovery(restoreConn, "ALTER DATABASE "+qBackup+" RENAME TO "+qTarget)
		_, _ = execPostgresRestoreRecovery(restoreConn, "ALTER DATABASE "+qTarget+" WITH ALLOW_CONNECTIONS true")
		if reopenErr := reopenStore(); reopenErr != nil { slog.Error("failed to reopen PostgreSQL store after aborted restore", "error", reopenErr) }
		writeErr(w, http.StatusInternalServerError, "切换恢复数据库失败，已尝试回滚")
		return
	}
	tempCreated = false
	sourceDatabaseReplaced = true
	_, _ = execPostgresRestoreRecovery(restoreConn, "ALTER DATABASE "+qBackup+" WITH ALLOW_CONNECTIONS true")
	restored, err := OpenStore(a.cfg.DatabaseURL)
	if err != nil {
		// Roll back to the retained pre-restore database if the new database
		// cannot be reopened by the runtime role.
		if _, rollbackErr := execPostgresRestoreRecovery(restoreConn, "ALTER DATABASE "+qTarget+" RENAME TO "+qTemp); rollbackErr != nil {
			slog.Error("failed to move rejected restored database aside", "error", rollbackErr)
		} else {
			tempCreated = true
		}
		if _, rollbackErr := execPostgresRestoreRecovery(restoreConn, "ALTER DATABASE "+qBackup+" RENAME TO "+qTarget); rollbackErr != nil {
			slog.Error("failed to restore pre-restore PostgreSQL database name", "error", rollbackErr)
		}
		if _, rollbackErr := execPostgresRestoreRecovery(restoreConn, "ALTER DATABASE "+qTarget+" WITH ALLOW_CONNECTIONS true"); rollbackErr != nil {
			slog.Error("failed to re-enable pre-restore PostgreSQL database", "error", rollbackErr)
		}
		if reopenErr := reopenStore(); reopenErr != nil {
			slog.Error("failed to reopen PostgreSQL store after aborted restore", "error", reopenErr)
		} else {
			sourceDatabaseReplaced = false
		}
		writeErr(w, http.StatusInternalServerError, "恢复数据库无法由主控账号重新打开；已尝试恢复旧数据库")
		return
	}
	a.store = restored
	// The candidate was held in maintenance mode throughout the database swap.
	// Reopen it only after OpenStore has validated the restored runtime schema.
	if _, err := restored.db.EndMigrationMaintenance(ctx, candidateMaintenanceGeneration, "PostgreSQL restore completed"); err != nil {
		sourceMaintenanceActive = false
		writeErr(w, http.StatusInternalServerError, "恢复数据库已切换，但无法安全开放业务写入；请执行维护恢复")
		return
	}
	sourceMaintenanceActive = false
	writeJSON(w, http.StatusOK, map[string]string{
		"message": "PostgreSQL 数据库恢复成功；恢复前数据库已保留，可在确认后由管理员清理",
		"backup_database": backupName,
	})
}
