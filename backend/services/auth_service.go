// services/auth_service.go
package services

import (
	"backend/models"
	"backend/repositories"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

// AuthService provides authentication helpers
type AuthService struct {
	Repo *repositories.UserRepository
}

// NewAuthService constructor
func NewAuthService(repo *repositories.UserRepository) *AuthService {
	return &AuthService{Repo: repo}
}

// Track failed login attempts (use Redis in production)
var failedAttempts = make(map[string]struct {
	Count       int
	LockedUntil time.Time
})

// Register hashes password and creates user
func (s *AuthService) Register(user *models.User, password string) error {
	// Additional password validation (already validated in controller but double-check)
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}

	const bcryptCost = 12
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return err
	}
	user.PasswordHash = string(hash)
	return s.Repo.CreateUser(user)
}

// Login verifies email & password with account lockout and timing-safe comparison
func (s *AuthService) Login(email string, password string) (*models.User, error) {
	// Check account lockout
	if attempt, exists := failedAttempts[email]; exists {
		if attempt.LockedUntil.After(time.Now()) {
			return nil, errors.New("account temporarily locked")
		}
		// Lock expired, reset attempts
		delete(failedAttempts, email)
	}

	user, err := s.Repo.GetByEmail(email)
	if err != nil {
		// Use timing-safe delay to prevent timing attacks
		time.Sleep(time.Duration(100+len(password)) * time.Millisecond)
		return nil, errors.New("invalid credentials")
	}

	// Timing-safe password comparison
	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if err != nil {
		// Increment failed attempts
		attempt := failedAttempts[email]
		attempt.Count++
		if attempt.Count >= 5 {
			attempt.LockedUntil = time.Now().Add(15 * time.Minute)
		}
		failedAttempts[email] = attempt

		// Add delay to prevent timing attacks
		time.Sleep(time.Duration(100+len(password)) * time.Millisecond)
		return nil, errors.New("invalid credentials")
	}

	// Reset failed attempts on success
	delete(failedAttempts, email)

	return user, nil
}

// GenerateJWT creates signed JWT tokens (access and refresh)
func (s *AuthService) GenerateJWT(userID int, email string) (string, string, error) {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		return "", "", errors.New("server misconfiguration: JWT_SECRET missing")
	}

	// Access token (short-lived - 15 minutes)
	accessClaims := jwt.RegisteredClaims{
		Subject:   strconv.Itoa(userID),
		IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
		ExpiresAt: jwt.NewNumericDate(time.Now().UTC().Add(15 * time.Minute)),
		Issuer:    "myapp",
		Audience:  []string{email},
	}

	accessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims)
	accessTokenString, err := accessToken.SignedString([]byte(secret))
	if err != nil {
		return "", "", err
	}

	// Refresh token (long-lived - 7 days)
	refreshSecret := os.Getenv("JWT_REFRESH_SECRET")
	if refreshSecret == "" {
		refreshSecret = secret + "_refresh"
	}

	refreshClaims := jwt.RegisteredClaims{
		Subject:   strconv.Itoa(userID),
		IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
		ExpiresAt: jwt.NewNumericDate(time.Now().UTC().Add(7 * 24 * time.Hour)),
		Issuer:    "myapp",
	}

	refreshToken := jwt.NewWithClaims(jwt.SigningMethodHS256, refreshClaims)
	refreshTokenString, err := refreshToken.SignedString([]byte(refreshSecret))
	if err != nil {
		return "", "", err
	}

	return accessTokenString, refreshTokenString, nil
}

// VerifyJWT validates JWT token and returns user info
func (s *AuthService) VerifyJWT(tokenString string) (int, string, error) {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		return 0, "", errors.New("server misconfiguration: JWT_SECRET missing")
	}

	token, err := jwt.ParseWithClaims(tokenString, &jwt.RegisteredClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Validate signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(secret), nil
	})

	if err != nil {
		return 0, "", err
	}

	if claims, ok := token.Claims.(*jwt.RegisteredClaims); ok && token.Valid {
		userID, err := strconv.Atoi(claims.Subject)
		if err != nil {
			return 0, "", errors.New("invalid user ID in token")
		}
		email := ""
		if len(claims.Audience) > 0 {
			email = claims.Audience[0]
		}
		return userID, email, nil
	}

	return 0, "", errors.New("invalid token")
}

// RefreshToken generates new access token from refresh token
// Add this method to auth_service.go if not present

// RefreshToken generates new access token from refresh token
func (s *AuthService) RefreshToken(refreshTokenString string) (string, error) {
	refreshSecret := os.Getenv("JWT_REFRESH_SECRET")
	if refreshSecret == "" {
		refreshSecret = os.Getenv("JWT_SECRET") + "_refresh"
	}

	token, err := jwt.ParseWithClaims(refreshTokenString, &jwt.RegisteredClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(refreshSecret), nil
	})

	if err != nil {
		return "", err
	}

	if claims, ok := token.Claims.(*jwt.RegisteredClaims); ok && token.Valid {
		userID, err := strconv.Atoi(claims.Subject)
		if err != nil {
			return "", errors.New("invalid user ID in refresh token")
		}

		// Get user to fetch email
		if s.Repo == nil {
			return "", errors.New("repository not initialized")
		}

		user, err := s.Repo.GetByID(userID)
		if err != nil {
			return "", errors.New("user not found")
		}

		// Generate new access token
		accessToken, _, err := s.GenerateJWT(user.ID, user.Email)
		return accessToken, err
	}

	return "", errors.New("invalid refresh token")
}

// GetByID needs to be added to UserRepository

// ValidateToken checks if a token is valid without extracting claims
func (s *AuthService) ValidateToken(tokenString string) bool {
	_, _, err := s.VerifyJWT(tokenString)
	return err == nil
}

// ---------------- TOTP helpers ----------------

// GenerateTOTPSecret returns the raw secret and the otpauth URL (which clients can render as QR)
func GenerateTOTPSecret(email string) (string, string, error) {
	issuer := os.Getenv("TOTP_ISSUER")
	if issuer == "" {
		issuer = "AppniBoyAbunda"
	}

	// Use pquerna/otp to build a key
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: email,
		Algorithm:   otp.AlgorithmSHA1,
		Period:      30,
		Digits:      otp.DigitsSix,
	})
	if err != nil {
		return "", "", err
	}

	// Key.Secret() is the base32 secret; key.URL() is the provisioning URI
	return key.Secret(), key.URL(), nil
}

// ValidateTOTP validates a code against secret with timing-safe comparison
func ValidateTOTP(secret string, code string) bool {
	// Validate code length first (fast fail)
	if len(code) != 6 {
		return false
	}

	// Validate code contains only digits
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}

	// Use the library's built-in validation which includes timing safety
	// The window of 1 allows for some clock skew
	valid, err := totp.ValidateCustom(code, secret, time.Now().UTC(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})

	if err != nil {
		return false
	}

	return valid
}

// GenerateBackupCodes generates backup codes for 2FA recovery
func GenerateBackupCodes() []string {
	codes := make([]string, 10)
	for i := 0; i < 10; i++ {
		// Generate random 8-character codes (simplified)
		codes[i] = generateRandomCode(8)
	}
	return codes
}

// generateRandomCode generates a random alphanumeric code
func generateRandomCode(length int) string {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	result := make([]byte, length)
	for i := range result {
		result[i] = charset[time.Now().UnixNano()%int64(len(charset))]
		time.Sleep(1 * time.Nanosecond) // Ensure different random numbers
	}
	return string(result)
}

// HashPassword hashes a password using bcrypt
func HashPassword(password string) (string, error) {
	const bcryptCost = 12
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// CheckPasswordHash compares a password with a hash
func CheckPasswordHash(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

// ResetFailedAttempts resets the failed login attempts for a user
func (s *AuthService) ResetFailedAttempts(email string) {
	delete(failedAttempts, email)
}

// GetFailedAttempts returns the number of failed attempts for a user
func (s *AuthService) GetFailedAttempts(email string) int {
	if attempt, exists := failedAttempts[email]; exists {
		return attempt.Count
	}
	return 0
}

// IsAccountLocked checks if an account is currently locked
func (s *AuthService) IsAccountLocked(email string) bool {
	if attempt, exists := failedAttempts[email]; exists {
		return attempt.LockedUntil.After(time.Now())
	}
	return false
}
