// routes/routes.go
package routes

import (
	"backend/controllers"
	"backend/middleware"

	"github.com/gofiber/fiber/v2"
	"github.com/jmoiron/sqlx"
)

func SetupRoutes(app *fiber.App, db *sqlx.DB) {
	// All routes under /api/secret
	api := app.Group("/api/secret")

	// Public routes - no authentication required
	api.Get("/ping", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"message": "Pong",
		})
	})

	// Auth endpoints - public (with rate limiting)
	api.Post("/register", func(c *fiber.Ctx) error {
		return controllers.RegisterHandler(c, db)
	})

	api.Post("/login", middleware.LoginRateLimiter(), func(c *fiber.Ctx) error {
		return controllers.LoginHandler(c, db)
	})

	api.Post("/refresh", func(c *fiber.Ctx) error {
		return controllers.RefreshTokenHandler(c, db)
	})

	// 2FA endpoints - public but rate limited
	api.Post("/2fa/enable", middleware.TwoFARateLimiter(), func(c *fiber.Ctx) error {
		return controllers.Enable2FAHandler(c, db)
	})

	api.Post("/2fa/confirm", middleware.TwoFARateLimiter(), func(c *fiber.Ctx) error {
		return controllers.ConfirmEnable2FAHandler(c, db)
	})

	// Protected routes - require JWT authentication
	// These are under /api/secret but require auth
	api.Post("/logout", middleware.JWTProtected(), controllers.LogoutHandler)
	api.Get("/profile", middleware.JWTProtected(), func(c *fiber.Ctx) error {
		return controllers.GetProfileHandler(c, db)
	})
}
