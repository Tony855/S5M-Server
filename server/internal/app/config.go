package app

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

type Config struct {
	Addr             string
	DatabaseURL       string
	DatabaseAdminURL  string
	BackupDir         string
	JWTSecret         string
	AdminUser         string
	AdminPass         string
	MihomoAPI         string
	MihomoSecret      string
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// randomHexFrom makes entropy failures explicit and testable. A partially read
// buffer must never be accepted as a JWT signing secret.
func randomHexFrom(source io.Reader, n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("随机密钥长度必须大于零")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(source, b); err != nil {
		return "", fmt.Errorf("读取安全随机数失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func randomHex(n int) string {
	value, err := randomHexFrom(rand.Reader, n)
	if err != nil {
		// Starting with an empty or predictable JWT secret would make every
		// administrator session forgeable. Fail closed instead.
		panic(fmt.Errorf("生成 JWT 签名密钥失败: %w", err))
	}
	return value
}

// jwtSecret chooses the configured secret before generating a fallback.
// Keeping random generation lazy avoids making a healthy explicit secret depend
// on an unrelated entropy read during configuration loading.
func jwtSecret(configured string) string {
	if configured != "" {
		return configured
	}
	return randomHex(32)
}

func LoadEnv() Config {
	return Config{
		Addr:             env("S5M_ADDR", ":80"),
		DatabaseURL:      env("S5M_DATABASE_URL", ""),
		DatabaseAdminURL: env("S5M_DATABASE_ADMIN_URL", ""),
		BackupDir:        env("S5M_BACKUP", "/var/lib/s5m-agent-smartdns-server/backups"),
		JWTSecret:        jwtSecret(env("S5M_JWT_SECRET", "")),
		AdminUser:        env("S5M_ADMIN_USER", "admin"),
		AdminPass:        env("S5M_ADMIN_PASSWORD", ""),
		MihomoSecret:     env("MIHOMO_SECRET", ""),
	}
}
