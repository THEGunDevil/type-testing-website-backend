package handlers

import (
	"net/http"
	"typerush/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

func (h *UserHandler) GetProfile(c *gin.Context) {
	userID := c.GetString("userID")

	userUUID, err := uuid.Parse(userID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid user ID",
		})
		return
	}

	profile, err := h.DB.GetUserWithStatsByUserID(
		c,
		pgtype.UUID{
			Bytes: userUUID,
			Valid: true,
		},
	)
	// In your AuthMiddleware or GetUser handler:
	if err != nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "profile sent successfully!",
		"profile": models.ProfileResponse{
			UserName:        profile.UserName,
			Role:            profile.Role,
			Email:           profile.Email,
			AvatarUrl:       profile.AvatarUrl.String,
			TestCompleted:   int16(profile.TestCompleted),
			BestWPM:         profile.BestWpm,
			AverageAccuracy: float64(profile.AverageAccuracy),
		},
	})
}
