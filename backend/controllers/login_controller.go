// controllers/login_controller.go
package controllers

import (
	"backend/repositories"
	"backend/services"
	"log"

	"github.com/gofiber/fiber/v2"
	"github.com/jmoiron/sqlx"
)

// LOGIN HANDLER
func LoginHandler(c *fiber.Ctx, db *sqlx.DB) error {
	repo := repositories.NewUserRepository(db)
	authService := services.NewAuthService(repo)

	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Code     string `json:"code,omitempty"`
	}

	if err := c.BodyParser(&body); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid request body"})
	}

	// Input validation
	if body.Email == "" || body.Password == "" {
		return c.Status(400).JSON(fiber.Map{"error": "Email and password required"})
	}

	// Step 1: Authenticate with email + password
	user, err := authService.Login(body.Email, body.Password)
	if err != nil {
		return c.Status(401).JSON(fiber.Map{"error": "Invalid credentials"})
	}

	// Step 2: Check 2FA status
	if !user.Is2FAEnabled {
		return c.JSON(fiber.Map{
			"requires2FA": false,
			"message":     "2FA not enabled. Please set up 2FA before logging in.",
		})
	}

	// Step 3: Handle 2FA validation
	if body.Code == "" {
		return c.JSON(fiber.Map{
			"requires2FA": true,
			"message":     "2FA code required",
		})
	}

	// Validate 2FA code
	if user.TOTPSecret == nil || !services.ValidateTOTP(*user.TOTPSecret, body.Code) {
		return c.Status(401).JSON(fiber.Map{"error": "Invalid 2FA code"})
	}

	// Step 4: Generate JWT tokens
	accessToken, refreshToken, err := authService.GenerateJWT(user.ID, user.Email)
	if err != nil {
		log.Printf("Token generation error: %v", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to generate token"})
	}

	// Set HttpOnly cookies
	c.Cookie(&fiber.Cookie{
		Name:     "access_token",
		Value:    accessToken,
		HTTPOnly: true,
		Secure:   c.Secure(),
		SameSite: "Strict",
		Path:     "/",
		MaxAge:   900, // 15 minutes
	})

	c.Cookie(&fiber.Cookie{
		Name:     "refresh_token",
		Value:    refreshToken,
		HTTPOnly: true,
		Secure:   c.Secure(),
		SameSite: "Strict",
		Path:     "/",
		MaxAge:   604800, // 7 days
	})

	return c.JSON(fiber.Map{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"user": fiber.Map{
			"id":    user.ID,
			"email": user.Email,
			"name":  user.FirstName + " " + user.LastName,
		},
	})
}

// REFRESH TOKEN HANDLER
func RefreshTokenHandler(c *fiber.Ctx, db *sqlx.DB) error {
	// Get refresh token from cookie
	refreshToken := c.Cookies("refresh_token")
	if refreshToken == "" {
		return c.Status(401).JSON(fiber.Map{"error": "No refresh token"})
	}

	repo := repositories.NewUserRepository(db)
	authService := services.NewAuthService(repo)

	// Generate new access token
	newAccessToken, err := authService.RefreshToken(refreshToken)
	if err != nil {
		return c.Status(401).JSON(fiber.Map{"error": "Invalid refresh token"})
	}

	// Set new access token cookie
	c.Cookie(&fiber.Cookie{
		Name:     "access_token",
		Value:    newAccessToken,
		HTTPOnly: true,
		Secure:   c.Secure(),
		SameSite: "Strict",
		Path:     "/",
		MaxAge:   900,
	})

	return c.JSON(fiber.Map{
		"access_token": newAccessToken,
	})
}

// LOGOUT HANDLER
func LogoutHandler(c *fiber.Ctx) error {
	// Clear cookies
	c.Cookie(&fiber.Cookie{
		Name:     "access_token",
		Value:    "",
		HTTPOnly: true,
		Secure:   c.Secure(),
		SameSite: "Strict",
		Path:     "/",
		MaxAge:   -1,
	})

	c.Cookie(&fiber.Cookie{
		Name:     "refresh_token",
		Value:    "",
		HTTPOnly: true,
		Secure:   c.Secure(),
		SameSite: "Strict",
		Path:     "/",
		MaxAge:   -1,
	})

	return c.JSON(fiber.Map{"message": "Logged out successfully"})
}
