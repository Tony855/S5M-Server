package app

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

)

const maxPostgresBackupSize = int64(128 << 20)





// acquirePostgresRestoreLock serializes restore/swap operations for one target
// database across all server processes sharing the PostgreSQL instance.






// postgresCLIURL removes the password from process arguments and passes it
// through the child process environment instead.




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


