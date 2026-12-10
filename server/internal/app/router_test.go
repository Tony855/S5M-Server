package app

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestEnsureAdminRequiresExplicitPassword(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "admin-init.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	a := &App{cfg: Config{AdminUser: "admin"}, store: store}
	if err := a.ensureAdmin(); err == nil {
		t.Fatal("expected first startup without an administrator password to fail")
	}
	count, err := store.CountUsers()
	if err != nil {
		t.Fatalf("CountUsers: %v", err)
	}
	if count != 0 {
		t.Fatalf("unexpected administrator account created without a password: %d", count)
	}

	a.cfg.AdminPass = "test-only-strong-password"
	if err := a.ensureAdmin(); err != nil {
		t.Fatalf("ensureAdmin with configured password: %v", err)
	}
	count, err = store.CountUsers()
	if err != nil {
		t.Fatalf("CountUsers after initialization: %v", err)
	}
	if count != 1 {
		t.Fatalf("administrator count = %d, want 1", count)
	}
}

func TestBootstrapAdminMustChangePasswordBeforeManagementAccess(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "forced-password-change.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	oldHash, err := bcrypt.GenerateFromPassword([]byte("bootstrap-generated-test-password-2026"), bcrypt.DefaultCost)
	if err != nil { t.Fatalf("hash initial password: %v", err) }
	if err := store.CreateUserWithPasswordChange("admin", string(oldHash), "admin", true); err != nil { t.Fatalf("CreateUserWithPasswordChange: %v", err) }
	user, err := store.UserByUsername("admin")
	if err != nil { t.Fatalf("UserByUsername: %v", err) }
	a := &App{store: store, jwtKey: []byte("test-signing-key")}
	token, err := a.signToken(user)
	if err != nil { t.Fatalf("signToken: %v", err) }
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusPreconditionRequired { t.Fatalf("management endpoint returned HTTP %d, want 428: %s", response.Code, response.Body.String()) }
	body := strings.NewReader(`{"old":"bootstrap-generated-test-password-2026","new":"new-secure-password-2026"}`)
	request = httptest.NewRequest(http.MethodPut, "/api/v1/auth/password", body)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK { t.Fatalf("initial password change returned HTTP %d: %s", response.Code, response.Body.String()) }
	user, err = store.UserByUsername("admin")
	if err != nil { t.Fatalf("UserByUsername after password change: %v", err) }
	if user.MustChangePassword { t.Fatal("password change did not clear must_change_password") }
	request = httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized { t.Fatalf("old token returned HTTP %d after password change, want 401", response.Code) }
}

func TestHealthChecksDatabaseReadiness(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "health.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	a := &App{store: store}
	response := httptest.NewRecorder()
	a.handleHealth(response, httptest.NewRequest("GET", "/api/v1/health", nil))
	if response.Code != 200 {
		t.Fatalf("healthy database returned HTTP %d", response.Code)
	}
	if err := store.db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	response = httptest.NewRecorder()
	a.handleHealth(response, httptest.NewRequest("GET", "/api/v1/health", nil))
	if response.Code != 503 {
		t.Fatalf("closed database returned HTTP %d, want 503", response.Code)
	}
}

func TestRetryNodeConfigSyncReturnsSuccessWhenNoAuthorizedNodes(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "config-sync.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	a := &App{store: store}
	response := httptest.NewRecorder()
	a.handleRetryNodeConfigSync(response, httptest.NewRequest("POST", "/api/v1/nodes/config-sync", nil))
	if response.Code != 200 {
		t.Fatalf("sync with no authorized nodes returned HTTP %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"ok":true`) {
		t.Fatalf("expected success response, got %s", response.Body.String())
	}
}

func TestBackupEndpointRequiresBearerAuthentication(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "backup-auth.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	a := &App{cfg: Config{DatabaseURL: filepath.Join(t.TempDir(), "backup-auth.db")}, store: store, jwtKey: []byte("test-signing-key")}
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/backup", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated backup request returned HTTP %d, want %d", response.Code, http.StatusUnauthorized)
	}
}

func TestManagementEndpointsRequireAdminRole(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "role-auth.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.CreateUser("operator", "test-hash", "operator"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	operator, err := store.UserByUsername("operator")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	a := &App{cfg: Config{DatabaseURL: dbPath}, store: store, jwtKey: []byte("test-signing-key")}
	token, err := a.signToken(operator)
	if err != nil {
		t.Fatalf("signToken: %v", err)
	}

	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("operator management request returned HTTP %d, want %d; body=%s", response.Code, http.StatusForbidden, response.Body.String())
	}
}

func TestOperatorCannotAccessAdministrativeRouteMatrix(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "role-matrix.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.CreateUser("operator", "test-hash", "operator"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	operator, err := store.UserByUsername("operator")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	a := &App{cfg: Config{DatabaseURL: dbPath}, store: store, jwtKey: []byte("test-signing-key")}
	token, err := a.signToken(operator)
	if err != nil {
		t.Fatalf("signToken: %v", err)
	}
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/agents"},
		{http.MethodPut, "/api/v1/settings"},
		{http.MethodGet, "/api/v1/nodes/node-a/smartdns-routing"},
		{http.MethodPut, "/api/v1/nodes/node-a/smartdns-routing"},
		{http.MethodGet, "/api/v1/logs"},
		{http.MethodPost, "/api/v1/restore"},
		{http.MethodDelete, "/api/v1/agents"},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != http.StatusForbidden {
				t.Fatalf("operator request returned HTTP %d, want %d; body=%s", response.Code, http.StatusForbidden, response.Body.String())
			}
		})
	}
}


func TestControllerLocalMihomoEndpointsReturnNotFound(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "removed-controller-mihomo.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	a := &App{store: store, jwtKey: []byte("test-signing-key")}
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	cases := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/mihomo/status"},
		{http.MethodPost, "/api/v1/mihomo/update"},
		{http.MethodGet, "/api/v1/monitor/traffic"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != http.StatusNotFound {
				t.Fatalf("controller-local Mihomo endpoint returned HTTP %d, want 404", response.Code)
			}
		})
	}
}

func TestGlobalConfigEndpointsAreRemoved(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "removed-global-config.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	a := &App{store: store, jwtKey: []byte("test-signing-key")}
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	cases := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/config/preview"},
		{http.MethodPost, "/api/v1/config/save"},
		{http.MethodPost, "/api/v1/config/publish"},
		{http.MethodGet, "/api/v1/config/versions"},
		{http.MethodPost, "/api/v1/config/rollback"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != http.StatusNotFound {
				t.Fatalf("removed global config endpoint returned HTTP %d, want 404: %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestRemovedContainerManagementEndpointsReturnNotFound(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "removed-container-api.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	a := &App{store: store, jwtKey: []byte("test-signing-key")}
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/container/nodes"},
		{http.MethodPost, "/api/v1/agent/container/status"},
		{http.MethodGet, "/api/v1/agent/container/tasks/next"},
		{http.MethodPost, "/api/v1/agents/routeros-command"},
		{http.MethodGet, "/api/v1/agents/routeros-command-result"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != http.StatusNotFound {
				t.Fatalf("removed endpoint returned HTTP %d, want 404", response.Code)
			}
		})
	}
}

func TestDeleteMihomoTemplateVersionRequiresAdminRole(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "template-delete-auth.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.CreateUser("operator", "test-hash", "operator"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	operator, err := store.UserByUsername("operator")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	a := &App{cfg: Config{DatabaseURL: dbPath}, store: store, jwtKey: []byte("test-signing-key")}
	token, err := a.signToken(operator)
	if err != nil {
		t.Fatalf("signToken: %v", err)
	}

	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/mihomo/template/2", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusForbidden {
		t.Fatalf("operator template deletion returned HTTP %d, want %d; body=%s", response.Code, http.StatusForbidden, response.Body.String())
	}
}

func TestFaviconReturnsNoContentInsteadOfNotFound(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "favicon.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	a := &App{store: store}
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("favicon returned HTTP %d, want %d", response.Code, http.StatusNoContent)
	}
}

func TestAgentRuntimeEndpointsUseWebSocketOnly(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "runtime-routes.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	a := &App{store: store, jwtKey: []byte("test-signing-key")}
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/agent/config"},
		{http.MethodPost, "/api/v1/agent/heartbeat"},
		{http.MethodGet, "/api/v1/agent/command"},
		{http.MethodPost, "/api/v1/agent/command/ack"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code == http.StatusOK || response.Code == http.StatusAccepted {
				t.Fatalf("legacy HTTP runtime endpoint unexpectedly available: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}

	// Registration and the authenticated WebSocket runtime endpoint remain
	// registered; only legacy runtime config/heartbeat/command HTTP routes go.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/agent/register"},
		{http.MethodGet, "/api/v1/agent/ws"},
	} {
		t.Run("retained "+tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code == http.StatusNotFound {
				t.Fatalf("required Agent endpoint missing: %s", tc.path)
			}
		})
	}
}


type readDeadlineTestResponseWriter struct {
	header   http.Header
	body     strings.Builder
	status   int
	deadline time.Time
}

func (w *readDeadlineTestResponseWriter) Header() http.Header {
	if w.header == nil { w.header = make(http.Header) }
	return w.header
}
func (w *readDeadlineTestResponseWriter) WriteHeader(status int) { w.status = status }
func (w *readDeadlineTestResponseWriter) Write(p []byte) (int, error) { return w.body.Write(p) }
func (w *readDeadlineTestResponseWriter) SetReadDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestWithRecoverBoundsRequestBodyReadAndClearsDeadline(t *testing.T) {
	writer := &readDeadlineTestResponseWriter{}
	called := false
	handler := withRecover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if writer.deadline.IsZero() || time.Until(writer.deadline) <= 0 ||
			time.Until(writer.deadline) > httpRequestBodyReadTimeout {
			t.Fatalf("request body read deadline not set to a bounded future time: %v", writer.deadline)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	handler.ServeHTTP(writer, httptest.NewRequest(http.MethodPost, "/api/v1/agent/register", strings.NewReader("{}")))
	if !called { t.Fatal("handler was not invoked") }
	if !writer.deadline.IsZero() {
		t.Fatalf("request read deadline was not cleared after handler completion: %v", writer.deadline)
	}
}


func TestPasswordChangeRevokesAllPreviouslyIssuedJWTs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "password-revocation.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	oldHash, err := bcrypt.GenerateFromPassword([]byte("old-password-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash old password: %v", err)
	}
	if err := store.CreateUser("admin", string(oldHash), "admin"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	user, err := store.UserByUsername("admin")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	a := &App{store: store, jwtKey: []byte("test-signing-key")}
	oldTokenA, err := a.signToken(user)
	if err != nil {
		t.Fatalf("signToken A: %v", err)
	}
	oldTokenB, err := a.signToken(user)
	if err != nil {
		t.Fatalf("signToken B: %v", err)
	}
	handler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})

	change := httptest.NewRequest(http.MethodPut, "/api/v1/auth/password", strings.NewReader(`{"old":"old-password-123","new":"new-password-456"}`))
	change.Header.Set("Authorization", "Bearer "+oldTokenA)
	changeResponse := httptest.NewRecorder()
	handler.ServeHTTP(changeResponse, change)
	if changeResponse.Code != http.StatusOK {
		t.Fatalf("password change returned HTTP %d: %s", changeResponse.Code, changeResponse.Body.String())
	}

	for name, token := range map[string]string{"first old session": oldTokenA, "second old session": oldTokenB} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("old JWT returned HTTP %d, want %d: %s", response.Code, http.StatusUnauthorized, response.Body.String())
			}
		})
	}

	// Revocation state must survive a server restart, not just process memory.
	if err := store.db.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	store, err = OpenStore(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer store.db.Close()
	a.store = store
	restartedHandler := a.Router(fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+oldTokenB)
	response := httptest.NewRecorder()
	restartedHandler.ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("old JWT after restart returned HTTP %d, want %d", response.Code, http.StatusUnauthorized)
	}

	currentUser, err := store.UserByUsername("admin")
	if err != nil {
		t.Fatalf("read updated user: %v", err)
	}
	newToken, err := a.signToken(currentUser)
	if err != nil {
		t.Fatalf("sign new JWT: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+newToken)
	response = httptest.NewRecorder()
	restartedHandler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("new JWT returned HTTP %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
}

func TestPasswordUpdateRejectsStaleVerifiedHash(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "password-race.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()
	if err := store.CreateUser("operator", "old-hash", "operator"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	user, err := store.UserByUsername("operator")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	if err := store.UpdatePassword(user.ID, user.PasswordHash, "new-hash"); err != nil {
		t.Fatalf("first UpdatePassword: %v", err)
	}
	if err := store.UpdatePassword(user.ID, user.PasswordHash, "stale-overwrite"); err != sql.ErrNoRows {
		t.Fatalf("stale UpdatePassword error = %v, want sql.ErrNoRows", err)
	}
}


func TestRestoredDatabaseInvalidatesOldSessionsAndPendingCommands(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "restore-security-state.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()
	if err := store.CreateUser("admin", "test-hash", "admin"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	user, err := store.UserByUsername("admin")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	a := &App{store: store, jwtKey: []byte("test-signing-key")}
	oldToken, err := a.signToken(user)
	if err != nil {
		t.Fatalf("signToken: %v", err)
	}
	if err := store.UpdateSettings(map[string]string{
		"agent_command_node-1":        `{"id":"pending-old-command","type":"update_mihomo"}`,
		"agent_command_result_node-1": `{"id":"completed-old-command","status":"success"}`,
		"agent_machine_node-1":        "machine-secret-must-remain",
	}); err != nil {
		t.Fatalf("seed restored state: %v", err)
	}
	barrier, err := store.db.ReadMigrationWriteBarrier(context.Background())
	if err != nil {
		t.Fatalf("ReadMigrationWriteBarrier: %v", err)
	}
	maintenanceGeneration, err := store.db.BeginMigrationMaintenance(context.Background(), barrier.Generation, "restore security-state test")
	if err != nil {
		t.Fatalf("BeginMigrationMaintenance: %v", err)
	}
	if err := store.InvalidateRestoredSecurityState(); err != nil {
		t.Fatalf("InvalidateRestoredSecurityState: %v", err)
	}
	if _, err := store.db.EndMigrationMaintenance(context.Background(), maintenanceGeneration, "restore security-state test complete"); err != nil {
		t.Fatalf("EndMigrationMaintenance: %v", err)
	}

	updated, err := store.UserByUsername("admin")
	if err != nil {
		t.Fatalf("read updated user: %v", err)
	}
	if updated.AuthVersion != user.AuthVersion+1 {
		t.Fatalf("auth version after restore = %d, want %d", updated.AuthVersion, user.AuthVersion+1)
	}
	for _, key := range []string{"agent_command_node-1", "agent_command_result_node-1"} {
		if _, err := store.GetSetting(key); err != sql.ErrNoRows {
			t.Fatalf("%s remained after restore invalidation; err=%v", key, err)
		}
	}
	if value, err := store.GetSetting("agent_machine_node-1"); err != nil || value != "machine-secret-must-remain" {
		t.Fatalf("Agent binding credential changed: value=%q err=%v", value, err)
	}

	handler := a.auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, currentUser(r))
	})
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+oldToken)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("pre-restore JWT returned HTTP %d, want %d", response.Code, http.StatusUnauthorized)
	}
}
