// repositories/user_repository.go (add GetByID method)
package repositories

import (
	"backend/models"
	"database/sql"
	"errors"
	"time"

	"github.com/jmoiron/sqlx"
)

var ErrUserNotFound = errors.New("user not found")

type UserRepository struct {
	DB *sqlx.DB
}

func NewUserRepository(db *sqlx.DB) *UserRepository {
	return &UserRepository{DB: db}
}

func (r *UserRepository) CreateUser(user *models.User) error {
	query := `SELECT sp_create_user($1, $2, $3, $4, $5, $6, $7)`
	var id int

	var secret interface{}
	if user.TOTPSecret != nil {
		secret = *user.TOTPSecret
	} else {
		secret = nil
	}

	err := r.DB.QueryRow(
		query,
		user.FirstName,
		user.LastName,
		user.Email,
		user.PasswordHash,
		user.BirthDate,
		secret,
		user.Is2FAEnabled,
	).Scan(&id)

	if err != nil {
		return err
	}

	user.ID = id
	user.CreatedAt = time.Now().UTC()
	return nil
}

func (r *UserRepository) GetByEmail(email string) (*models.User, error) {
	var user models.User
	query := `SELECT * FROM sp_get_user_by_email($1)`

	err := r.DB.Get(&user, query, email)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrUserNotFound
		}
		return nil, err
	}

	return &user, nil
}

// GetByID retrieves user by ID
func (r *UserRepository) GetByID(id int) (*models.User, error) {
	var user models.User
	query := `SELECT id, first_name, last_name, email, birth_date, is_2fa_enabled, created_at 
	          FROM users WHERE id = $1`

	err := r.DB.Get(&user, query, id)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrUserNotFound
		}
		return nil, err
	}

	return &user, nil
}

func (r *UserRepository) UpdateTOTP(email string, secret string, enabled bool) error {
	query := `SELECT sp_update_totp($1, $2, $3)`
	_, err := r.DB.Exec(query, email, secret, enabled)
	return err
}
