package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()

	// Секретный ключ для JWT (в идеале брать из .env)
	jwtSecret := []byte("super-secret-key")

	// URL вашего Core Service (внутри Docker сети он будет доступен по имени сервиса)
	// Если запускаете локально для дебага, ставьте "http://localhost:8080"
	coreServiceURL := "http://core-api:8080"

	// 1. Публичные эндпоинты (пропускаем насквозь без проверки токена)
	public := r.Group("/api/v1")
	{
		public.POST("/register", ProxyHandler(coreServiceURL))
		public.POST("/login", ProxyHandler(coreServiceURL))
	}

	// 2. Защищенные эндпоинты (сначала AuthMiddleware, потом Proxy)
	protected := r.Group("/api/v1")
	protected.Use(AuthMiddleware(jwtSecret))
	{
		// Любой запрос, начинающийся с /api/v1/videos или /users,
		// пройдет валидацию и полетит в Core Service
		protected.Any("/videos/*path", ProxyHandler(coreServiceURL))
		protected.GET("/users/me", ProxyHandler(coreServiceURL))
	}

	fmt.Println("API Gateway запущен на порту 8000...")
	log.Fatal(r.Run(":8000"))
}

// ProxyHandler создает reverse proxy для указанного целевого URL
func ProxyHandler(targetURL string) gin.HandlerFunc {
	remote, err := url.Parse(targetURL)
	if err != nil {
		log.Fatalf("Ошибка парсинга URL: %v", err)
	}

	proxy := httputil.NewSingleHostReverseProxy(remote)

	return func(c *gin.Context) {
		// Обновляем заголовки хоста, чтобы целевой сервер понимал запрос
		c.Request.Host = remote.Host
		c.Request.URL.Host = remote.Host
		c.Request.URL.Scheme = remote.Scheme

		// Передаем управление стандартному прокси Go
		proxy.ServeHTTP(c.Writer, c.Request)
	}
}

// AuthMiddleware проверяет токен и прокидывает ID пользователя
func AuthMiddleware(secretKey []byte) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Authorization header missing"})
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid token format"})
			return
		}

		// Здесь должна быть реальная логика парсинга и валидации JWT с помощью golang-jwt.
		// Для MVP и теста мы пока просто симулируем успешную проверку.
		// В реальном коде вы расшифруете токен и достанете userID.

		// Допустим, мы вытащили userID = 1 из токена
		userID := "1"

		// Удаляем оригинальный токен, чтобы не гонять его по внутренней сети
		c.Request.Header.Del("Authorization")

		// Клеим бейджик для внутренних сервисов
		c.Request.Header.Set("X-User-ID", userID)

		c.Next()
	}
}
