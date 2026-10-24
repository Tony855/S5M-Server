package app

import (
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type App struct {
	cfg    Config
	store  *Store
	jwtKey []byte
}

func New(cfg Config) (*App, error) {
	st, err := OpenStore(cfg.DBPath)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, store: st, jwtKey: []byte(cfg.JWTSecret)}
	if err := a.ensureAdmin(); err != nil {
		_ = st.db.Close()
		return nil, err
	}
	return a, nil
}

func (a *App) ensureAdmin() error {
	n, err := a.store.CountUsers()
	if err != nil {
		return fmt.Errorf("读取用户数量失败: %w", err)
	}
	if n > 0 {
		return nil
	}
	pass := a.cfg.AdminPass
	if strings.TrimSpace(pass) == "" {
		return fmt.Errorf("首次启动必须设置 S5M_ADMIN_PASSWORD；拒绝使用默认密码")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("生成管理员密码哈希失败: %w", err)
	}
	if err := a.store.CreateUser(a.cfg.AdminUser, string(h), "admin"); err != nil {
		return fmt.Errorf("创建初始管理员失败: %w", err)
	}
	return nil
}

func (a *App) Router(static fs.FS) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /api/v1/auth/login", a.handleLogin)
	mux.HandleFunc("GET /api/v1/subscribe", a.handleSubscribe)
	mux.HandleFunc("GET /api/v1/backup", a.handleDownloadBackup)
	mux.HandleFunc("POST /api/v1/agent/register", a.handleAgentRegister)
	mux.HandleFunc("GET /api/v1/agent/config", a.handleAgentConfig)
	mux.HandleFunc("POST /api/v1/agent/container/status", a.handleContainerAgentStatus)
	mux.HandleFunc("GET /api/v1/agent/container/tasks/next", a.handleContainerAgentNextTask)
	mux.HandleFunc("POST /api/v1/agent/container/tasks/{id}/result", a.handleContainerAgentTaskResult)

	authed := map[string]http.HandlerFunc{
		"GET /api/v1/auth/me":             a.handleMe,
		"GET /api/v1/container/nodes":     a.handleContainerNodes,
		"POST /api/v1/container/tasks":    a.handleCreateContainerTask,
		"GET /api/v1/container/tasks":     a.handleListContainerTasks,
		"GET /api/v1/agents":              a.handleGetAgents,
		"POST /api/v1/agents/generate":    a.handleGenerateAgentToken,
		"DELETE /api/v1/agents":           a.handleDeleteAgent,
		"PUT /api/v1/auth/password":       a.handlePassword,
		"GET /api/v1/settings":            a.handleGetSettings,
		"PUT /api/v1/settings":            a.handleUpdateSettings,
		"GET /api/v1/nodes/{code}/config": a.handleGetNodeConfig,
		"PUT /api/v1/nodes/{code}/config": a.handleSaveNodeConfig,
		"GET /api/v1/instances":           a.handleListInstances,
		"POST /api/v1/instances":          a.handleCreateInstance,
		"DELETE /api/v1/instances/{id}":   a.handleDeleteInstance,
		"GET /api/v1/proxies":             a.handleListProxies,
		"POST /api/v1/proxies":            a.handleCreateProxy,
		"POST /api/v1/proxies/import":     a.handleImportProxies,
		"PUT /api/v1/proxies/{id}":        a.handleUpdateProxy,
		"DELETE /api/v1/proxies/{id}":     a.handleDeleteProxy,
		"GET /api/v1/config/preview":      a.handlePreview,
		"POST /api/v1/config/save":        a.handleSaveConfig,
		"POST /api/v1/config/publish":     a.handlePublish,
		"GET /api/v1/config/versions":     a.handleVersions,
		"POST /api/v1/config/rollback":    a.handleRollback,
		"GET /api/v1/monitor/overview":    a.handleOverview,
		"GET /api/v1/monitor/traffic":     a.handleMonitorTraffic,
		"POST /api/v1/mihomo/update":      a.handleUpdateMihomo,
		"GET /api/v1/logs":                a.handleGetLogs,
		"POST /api/v1/restore":            a.handleRestoreBackup,
	}
	for pat, h := range authed {
		mux.HandleFunc(pat, a.auth(h))
	}

	mux.Handle("/", http.FileServer(http.FS(static)))
	return withRecover(mux)
}

type statusResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusResponseWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if e := recover(); e != nil {
				slog.Error("系统发生 Panic 崩溃", "error", e, "path", r.URL.Path)
				writeErr(w, 500, "服务器内部错误")
			}
		}()
		sw := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if sw.status >= 400 {
			slog.Warn("HTTP 请求异常", "method", r.Method, "path", r.URL.Path, "status", sw.status, "ip", r.RemoteAddr)
		}
	})
}
