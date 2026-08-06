package models

import "time"

type User struct {
	ID           int       `db:"id" json:"id"`
	FirstName    string    `db:"first_name" json:"first_name"`
	LastName     string    `db:"last_name" json:"last_name"`
	Email        string    `db:"email" json:"email"`
	PasswordHash string    `db:"password_hash" json:"-"`
	BirthDate    time.Time `db:"birth_date" json:"birth_date"`
	TOTPSecret   *string   `db:"totp_secret" json:"-"`
	Is2FAEnabled bool      `db:"is_2fa_enabled" json:"is_2fa_enabled"`
	CreatedAt    time.Time `db:"created_at" json:"created_at"`
}
