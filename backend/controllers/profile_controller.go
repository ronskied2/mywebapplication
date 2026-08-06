// controllers/profile_controller.go
package controllers

import (
	"backend/repositories"
	"log"

	"github.com/gofiber/fiber/v2"
	"github.com/jmoiron/sqlx"
)

// GET PROFILE HANDLER
func GetProfileHandler(c *fiber.Ctx, db *sqlx.DB) error {
	// Get user ID from context (set by JWT middleware)
	userID := c.Locals("userID")
	if userID == nil {
		return c.Status(401).JSON(fiber.Map{"error": "Unauthorized"})
	}

	repo := repositories.NewUserRepository(db)

	// Convert userID to int
	id, ok := userID.(int)
	if !ok {
		return c.Status(500).JSON(fiber.Map{"error": "Invalid user ID"})
	}

	user, err := repo.GetByID(id)
	if err != nil {
		if err == repositories.ErrUserNotFound {
			return c.Status(404).JSON(fiber.Map{"error": "User not found"})
		}
		log.Printf("Profile fetch error: %v", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch profile"})
	}

	return c.JSON(fiber.Map{
		"id":         user.ID,
		"first_name": user.FirstName,
		"last_name":  user.LastName,
		"email":      user.Email,
		"birth_date": user.BirthDate,
	})
}
