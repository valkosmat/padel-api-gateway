package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

var jwtSecret []byte

func init() {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		log.Fatal("Критическая ошибка: JWT_SECRET не задан в переменных окружения!")
	}
	jwtSecret = []byte(secret)
}

func AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Safety net: preflight не должен доходить до Core API,
		// но если CORS вдруг пропустит (неправильный Origin и т.д.),
		// ловим здесь и отдаём 204, а не 404 от Core API.
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Authorization header missing"})
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid authorization format"})
			return
		}

		tokenString := parts[1]

		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method")
			}
			return jwtSecret, nil
		})

		if err != nil || !token.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired token"})
			return
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid token claims"})
			return
		}

		var userIDStr string
		if uid, exists := claims["user_id"]; exists {
			switch v := uid.(type) {
			case float64:
				userIDStr = fmt.Sprintf("%d", int(v))
			case string:
				userIDStr = v
			}
		}

		if userIDStr == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "User ID not found in token"})
			return
		}

		c.Request.Header.Set("X-User-ID", userIDStr)
		c.Next()
	}
}

func main() {
	r := gin.Default()

	r.Use(cors.New(cors.Config{
		AllowOrigins: []string{
			"http://localhost:5173",
			"http://127.0.0.1:5173",
			"http://localhost:5174",
			"http://127.0.0.1:5174",
			"http://localhost:3000",
			"http://127.0.0.1:3000",
			"http://localhost:8000",
		},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization", "X-User-ID", "Accept"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}))

	r.OPTIONS("/api/v1/*path", func(c *gin.Context) {
		c.AbortWithStatus(http.StatusNoContent)
	})

	targetURL, err := url.Parse("http://core-api:8080")
	if err != nil {
		log.Fatalf("Невалидный URL целевого сервиса: %v", err)
	}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)

	proxyHandler := func(c *gin.Context) {
		c.Request.Host = targetURL.Host
		proxy.ServeHTTP(c.Writer, c.Request)
	}

	// Публичные маршруты (без авторизации)
	r.POST("/api/v1/register", proxyHandler)
	r.POST("/api/v1/login", proxyHandler)
	r.POST("/api/v1/webhooks/yookassa-test", proxyHandler)
	r.POST("/api/v1/coach-applications", proxyHandler)
	r.GET("/api/v1/coach-applications/:token", proxyHandler)
	r.POST("/api/v1/coach-applications/:token/withdraw", proxyHandler)
	r.POST("/api/v1/coach-applications/:token/reapply", proxyHandler)
	r.POST("/api/v1/coach-applications/:token/documents/presign", proxyHandler)
	r.POST("/api/v1/coach-applications/:token/documents/confirm", proxyHandler)
	r.POST("/api/v1/coach-invites/accept", proxyHandler)

	// Защищенные маршруты
	protected := r.Group("/api/v1")
	protected.Use(AuthMiddleware())
	{
		protected.GET("/users/me", proxyHandler)
		protected.POST("/videos/presigned-url", proxyHandler)
		protected.POST("/videos/:id/complete", proxyHandler)
		protected.GET("/videos", proxyHandler)
		protected.GET("/videos/:id/clips", proxyHandler)
		protected.GET("/coach/profile", proxyHandler)
		protected.PATCH("/coach/profile", proxyHandler)
		protected.GET("/coaches", proxyHandler)
		protected.GET("/coaches/:id", proxyHandler)
		// Orders
		protected.POST("/orders", proxyHandler)
		protected.GET("/orders", proxyHandler)
		protected.GET("/orders/:id", proxyHandler)
		protected.GET("/orders/:id/analysis", proxyHandler)
		protected.GET("/orders/:id/clips/:clipId/comments", proxyHandler)
		protected.GET("/coach/orders", proxyHandler)
		// Coach Dashboard
		protected.GET("/coach/orders/:id", proxyHandler)
		protected.PATCH("/coach/orders/:id/status", proxyHandler)
		protected.POST("/coach/orders/:id/analysis", proxyHandler)
		protected.POST("/coach/orders/:id/clips/:clipId/comments", proxyHandler)
		protected.GET("/coach/orders/:id/clips/:clipId/comments", proxyHandler)
		protected.PUT("/coach/orders/:id/clips/:clipId/comments/:commentId", proxyHandler)
		protected.DELETE("/coach/orders/:id/clips/:clipId/comments/:commentId", proxyHandler)
		// Notifications
		protected.GET("/notifications", proxyHandler)
		protected.GET("/notifications/unread-count", proxyHandler)
		protected.POST("/notifications/read", proxyHandler)
		protected.POST("/notifications/read-all", proxyHandler)
		// Coach onboarding admin
		protected.GET("/admin/coach-applications", proxyHandler)
		protected.GET("/admin/coach-applications/:id", proxyHandler)
		protected.PATCH("/admin/coach-applications/:id", proxyHandler)
		protected.POST("/admin/coach-applications/:id/approve", proxyHandler)
		protected.POST("/admin/coach-applications/:id/reject", proxyHandler)
		protected.POST("/admin/coach-applications/:id/invite/resend", proxyHandler)
		protected.POST("/admin/coach-applications/:id/invite/revoke", proxyHandler)
		protected.GET("/admin/coach-applications/:id/documents/:docId/url", proxyHandler)
		protected.GET("/admin/coaches", proxyHandler)
		protected.PATCH("/admin/coaches/:id/status", proxyHandler)
	}

	fmt.Println("API Gateway запущен на порту 8000...")
	log.Fatal(r.Run(":8000"))
}
