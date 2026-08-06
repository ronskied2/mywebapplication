// middleware/security.go
package middleware

import (
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/golang-jwt/jwt/v4"
)

// SecurityHeaders adds security headers
func SecurityHeaders() fiber.Handler {
	return func(c *fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("X-XSS-Protection", "1; mode=block")
		c.Set("Referrer-Policy", "strict-origin-when-cross-origin")

		if os.Getenv("APP_ENV") == "production" {
			c.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		}
		return c.Next()
	}
}

// LoginRateLimiter - specific for login endpoint
func LoginRateLimiter() fiber.Handler {
	return limiter.New(limiter.Config{
		Max:        5,
		Expiration: 15 * time.Minute,
		KeyGenerator: func(c *fiber.Ctx) string {
			var body struct {
				Email string `json:"email"`
			}
			_ = c.BodyParser(&body)
			if body.Email != "" {
				return "login:" + body.Email
			}
			return "login:" + c.IP()
		},
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many login attempts. Please try again later.",
			})
		},
		SkipSuccessfulRequests: true,
	})
}

// TwoFARateLimiter - specific for 2FA endpoints
func TwoFARateLimiter() fiber.Handler {
	return limiter.New(limiter.Config{
		Max:        10,
		Expiration: 15 * time.Minute,
		KeyGenerator: func(c *fiber.Ctx) string {
			var body struct {
				Email string `json:"email"`
			}
			_ = c.BodyParser(&body)
			if body.Email != "" {
				return "2fa:" + body.Email
			}
			return "2fa:" + c.IP()
		},
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many 2FA attempts. Please try again later.",
			})
		},
	})
}

// JWTProtected - protect routes that require authentication
func JWTProtected() fiber.Handler {
	return func(c *fiber.Ctx) error {
		// Get token from cookie first (preferred), then Authorization header
		token := c.Cookies("access_token")
		if token == "" {
			authHeader := c.Get("Authorization")
			if authHeader != "" {
				token = strings.TrimPrefix(authHeader, "Bearer ")
			}
		}

		if token == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "Missing authentication token",
			})
		}

		// Verify token using JWT
		userID, email, err := VerifyToken(token)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "Invalid or expired token",
			})
		}

		// Store in context
		c.Locals("userID", userID)
		c.Locals("email", email)

		return c.Next()
	}
}

// VerifyToken verifies JWT token
func VerifyToken(tokenString string) (int, string, error) {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		return 0, "", fiber.NewError(fiber.StatusInternalServerError, "Server misconfiguration")
	}

	// Parse token
	token, err := jwt.ParseWithClaims(tokenString, &jwt.RegisteredClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Validate signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fiber.NewError(fiber.StatusUnauthorized, "Invalid signing method")
		}
		return []byte(secret), nil
	})

	if err != nil {
		return 0, "", err
	}

	if claims, ok := token.Claims.(*jwt.RegisteredClaims); ok && token.Valid {
		userID, err := strconv.Atoi(claims.Subject)
		if err != nil {
			return 0, "", err
		}
		email := ""
		if len(claims.Audience) > 0 {
			email = claims.Audience[0]
		}
		return userID, email, nil
	}

	return 0, "", fiber.NewError(fiber.StatusUnauthorized, "Invalid token")
}
