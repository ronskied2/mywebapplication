// controllers/register_controller.go
package controllers

import (
	"backend/models"
	"backend/repositories"
	"backend/services"
	"log"
	"regexp"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/jmoiron/sqlx"
)

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

func validatePassword(p string) bool {
	if len(p) < 8 {
		return false
	}
	hasDigit := regexp.MustCompile(`[0-9]`).MatchString
	hasUpper := regexp.MustCompile(`[A-Z]`).MatchString
	hasLower := regexp.MustCompile(`[a-z]`).MatchString

	return hasDigit(p) && hasUpper(p) && hasLower(p)
}

// REGISTER HANDLER
func RegisterHandler(c *fiber.Ctx, db *sqlx.DB) error {
	log.Println("🟢 RegisterHandler called")

	repo := repositories.NewUserRepository(db)
	authService := services.NewAuthService(repo)

	var body struct {
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
		Email     string `json:"email"`
		Password  string `json:"password"`
		BirthDate string `json:"birth_date"`
	}

	if err := c.BodyParser(&body); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid request body"})
	}

	// Input validation
	if body.FirstName == "" || body.LastName == "" {
		return c.Status(422).JSON(fiber.Map{"error": "First name and last name are required"})
	}

	if !emailRegex.MatchString(body.Email) {
		return c.Status(422).JSON(fiber.Map{"error": "Invalid email format"})
	}

	if !validatePassword(body.Password) {
		return c.Status(422).JSON(fiber.Map{
			"error": "Password must be at least 8 characters and include uppercase, lowercase, and a number",
		})
	}

	// Parse date
	parsedDate, err := time.Parse("2006-01-02", body.BirthDate)
	if err != nil {
		return c.Status(422).JSON(fiber.Map{"error": "Invalid date format, use YYYY-MM-DD"})
	}

	// Check if email already exists
	if existing, err := repo.GetByEmail(body.Email); err == nil && existing != nil && existing.ID != 0 {
		return c.Status(409).JSON(fiber.Map{"error": "Email already registered"})
	} else if err != nil && err != repositories.ErrUserNotFound {
		// Database error - don't expose details
		log.Printf("Database error checking email: %v", err)
		return c.Status(500).JSON(fiber.Map{"error": "Internal server error"})
	}

	user := &models.User{
		FirstName: body.FirstName,
		LastName:  body.LastName,
		Email:     body.Email,
		BirthDate: parsedDate,
	}

	if err := authService.Register(user, body.Password); err != nil {
		log.Printf("Registration error: %v", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to register user"})
	}

	log.Printf("✅ User %s registered successfully", user.Email)
	return c.Status(201).JSON(fiber.Map{"message": "User registered successfully"})
}
