package app

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"encoding/hex"
	"math"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

func (a *App) handleCreateBrowserEventsTicket(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil || u.Role != "admin" {
		writeErr(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		writeErr(w, http.StatusInternalServerError, "生成实时通道授权失败")
		return
	}
	ticket := hex.EncodeToString(buf)
	now := time.Now()
	a.browserTicketMu.Lock()
	if a.browserTickets == nil {
		a.browserTickets = make(map[string]browserWSTicket)
	}
	for key, value := range a.browserTickets {
		if !value.ExpiresAt.After(now) {
			delete(a.browserTickets, key)
		}
	}
	a.browserTickets[ticket] = browserWSTicket{Username: u.Username, AuthVersion: u.AuthVersion, ExpiresAt: now.Add(30 * time.Second)}
	a.browserTicketMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ticket": ticket, "expires_in": 30})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	clientKey := loginClientKey(r)
	if allowed, retryAfter := a.loginLimiter.allow(clientKey, time.Now()); !allowed {
		seconds := int(math.Ceil(retryAfter.Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeErr(w, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后重试")
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil {
		writeErr(w, decodeErrorStatus(err), "参数错误")
		return
	}
	u, err := a.store.UserByUsername(in.Username)
	if err != nil || u == nil || !u.Enabled {
		// Perform the same bcrypt work for unknown/disabled accounts to reduce
		// username-enumeration timing differences.
		_ = bcrypt.CompareHashAndPassword(dummyLoginPasswordHash, []byte(in.Password))
		writeErr(w, http.StatusUnauthorized, "账号或密码错误")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Password)) != nil {
		writeErr(w, http.StatusUnauthorized, "账号或密码错误")
		return
	}
	a.loginLimiter.reset(clientKey)
	tok, err := a.signToken(u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成登录凭证失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "user": u})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, currentUser(r)) }

const (
	minimumPasswordRunes = 12
	maximumPasswordBytes = 72 // bcrypt silently truncates passwords beyond 72 bytes.
)

func validateNewPassword(password string) string {
	if utf8.RuneCountInString(password) < minimumPasswordRunes {
		return "新密码至少需要 12 个字符"
	}
	if len(password) > maximumPasswordBytes {
		return "新密码不能超过 72 个 UTF-8 字节"
	}
	return ""
}

func (a *App) handlePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Old string `json:"old"`
		New string `json:"new"`
	}

	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if policyError := validateNewPassword(in.New); policyError != "" {
		writeErr(w, http.StatusBadRequest, policyError)
		return
	}

	cu := currentUser(r)
	if cu == nil {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}

	u, err := a.store.UserByUsername(cu.Username)
	if err != nil || u == nil || !u.Enabled {
		writeErr(w, http.StatusUnauthorized, "账号不存在或已禁用，请重新登录")
		return
	}

	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Old)) != nil {
		writeErr(w, http.StatusUnauthorized, "原密码错误")
		return
	}

	h, err := bcrypt.GenerateFromPassword([]byte(in.New), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "密码处理失败")
		return
	}

	if err := a.store.UpdatePassword(u.ID, u.PasswordHash, string(h)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusConflict, "密码已在其他请求中更新，请重新登录")
			return
		}
		writeErr(w, http.StatusInternalServerError, "密码保存失败")
		return
	}

	a.revokeBrowserEventSessions(u.Username)
	writeJSON(w, http.StatusOK, map[string]string{"message": "密码已更新，所有旧登录凭证和实时管理连接已撤销，请使用新密码重新登录"})
}
