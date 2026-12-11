package app

import (
	"context"
	"database/sql"
)

func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CountEnabledAdmins verifies that a restored database retains at least one
// account that can pass the application's current admin authorization gate.
func (s *Store) CountEnabledAdmins() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users
		WHERE role='admin' AND enabled=TRUE
			AND trim(username) <> '' AND trim(password_hash) <> ''`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(username, hash, role string) error {
	return s.CreateUserWithPasswordChange(username, hash, role, false)
}

func (s *Store) CreateUserWithPasswordChange(username, hash, role string, mustChange bool) error {
	_, err := s.db.ExecBusiness(context.Background(), `INSERT INTO users(username,password_hash,role,must_change_password) VALUES(?,?,?,?)`, username, hash, role, mustChange)
	return err
}

func (s *Store) UserByUsername(name string) (*User, error) {
	u := &User{}
	var en bool
	err := s.db.QueryRow(`SELECT id,username,password_hash,role,enabled,auth_version,must_change_password FROM users WHERE username=?`, name).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &en, &u.AuthVersion, &u.MustChangePassword)
	if err != nil {
		return nil, err
	}
	u.Enabled = en
	return u, nil
}

// UpdatePassword atomically replaces the password only if the previously
// verified hash is still current, and increments auth_version to revoke every
// JWT issued before this change.
func (s *Store) UpdatePassword(id int64, expectedHash, hash string) error {
	result, err := s.db.ExecBusiness(context.Background(), `UPDATE users SET password_hash=?, auth_version=auth_version+1, must_change_password=FALSE WHERE id=? AND password_hash=?`, hash, id, expectedHash)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}
