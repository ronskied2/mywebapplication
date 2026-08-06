// main.go
package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"backend/database"
	"backend/middleware"
	"backend/routes"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/helmet"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/joho/godotenv"
)

func main() {
	// Load .env
	if err := godotenv.Load(); err != nil {
		log.Fatalf("❌ Error loading .env file: %v", err)
	}

	// Connect DB
	db := database.ConnectDB()
	defer db.Close()

	// Fiber app with security config
	app := fiber.New(fiber.Config{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		BodyLimit:    1024 * 1024, // 1MB limit
	})

	// CORS MUST come FIRST to handle preflight requests
	middleware.SetupCors(app)

	// Security Headers
	app.Use(helmet.New())
	app.Use(middleware.SecurityHeaders())

	// Global Rate Limiting
	app.Use(limiter.New(limiter.Config{
		Max:        100,
		Expiration: 1 * time.Minute,
		KeyGenerator: func(c *fiber.Ctx) string {
			return c.IP()
		},
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many requests. Please try again later.",
			})
		},
	}))

	// CSRF Protection - REMOVED

	// Register routes
	routes.SetupRoutes(app, db)

	// Run server
	port := os.Getenv("APP_PORT")
	if port == "" {
		port = "8080"
	}

	env := os.Getenv("APP_ENV")
	if env == "" {
		env = "development"
	}

	fmt.Printf("🚀 Server running on port %s in %s mode\n", port, env)
	fmt.Printf("📍 Allowed origins: http://localhost:3000, http://127.0.0.1:3000\n")
	log.Fatal(app.Listen(":" + port))
}
