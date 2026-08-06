// controllers/twofa_controller.go
package controllers

import (
	"backend/repositories"
	"backend/services"
	"log"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/jmoiron/sqlx"
)

// Temporary storage for 2FA setup
var tempStore = make(map[string]temp2FAData)

type temp2FAData struct {
	Secret    string
	ExpiresAt time.Time
}

// ENABLE 2FA HANDLER
func Enable2FAHandler(c *fiber.Ctx, db *sqlx.DB) error {
	var body struct {
		Email string `json:"email"`
	}

	if err := c.BodyParser(&body); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid request body"})
	}

	if !emailRegex.MatchString(body.Email) {
		return c.Status(422).JSON(fiber.Map{"error": "Invalid email"})
	}

	// Verify user exists
	repo := repositories.NewUserRepository(db)
	user, err := repo.GetByEmail(body.Email)
	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "User not found"})
	}

	if user == nil || user.ID == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "User not found"})
	}

	// Generate TOTP secret
	secret, otpURL, err := services.GenerateTOTPSecret(body.Email)
	if err != nil {
		log.Printf("2FA secret generation error: %v", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to generate 2FA secret"})
	}

	// Store temporarily
	tempStore[body.Email] = temp2FAData{
		Secret:    secret,
		ExpiresAt: time.Now().Add(10 * time.Minute),
	}

	return c.JSON(fiber.Map{
		"secret":     secret,
		"otpAuthUrl": otpURL,
	})
}

// CONFIRM 2FA HANDLER
func ConfirmEnable2FAHandler(c *fiber.Ctx, db *sqlx.DB) error {
	repo := repositories.NewUserRepository(db)

	var body struct {
		Email  string `json:"email"`
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}

	if err := c.BodyParser(&body); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid request body"})
	}

	if !emailRegex.MatchString(body.Email) || body.Secret == "" || body.Code == "" {
		return c.Status(422).JSON(fiber.Map{"error": "Email, secret and code are required"})
	}

	// Validate code length
	if len(body.Code) != 6 {
		return c.Status(422).JSON(fiber.Map{"error": "Invalid code format"})
	}

	// Check if secret exists in temp store
	tempData, exists := tempStore[body.Email]
	if !exists || tempData.ExpiresAt.Before(time.Now()) {
		return c.Status(400).JSON(fiber.Map{"error": "2FA setup expired. Please request a new code."})
	}

	// Verify code
	if !services.ValidateTOTP(body.Secret, body.Code) {
		return c.Status(401).JSON(fiber.Map{"error": "Invalid verification code"})
	}

	// Enable 2FA for user
	if err := repo.UpdateTOTP(body.Email, body.Secret, true); err != nil {
		log.Printf("2FA enable error: %v", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to enable 2FA"})
	}

	// Clean up temp storage
	delete(tempStore, body.Email)

	return c.JSON(fiber.Map{"message": "2FA enabled successfully"})
}
