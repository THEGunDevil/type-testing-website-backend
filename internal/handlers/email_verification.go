package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/smtp"
	"os"
	"strings"
	"time"
	"typerush/internal/database"
	"typerush/internal/utils"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/bcrypt"
)

const (
	otpTTL         = 10 * time.Minute
	maxOTPAttempts = 5
)

type resendOTPRequest struct {
	Email string `json:"email" binding:"required,email"`
}

func (h *UserHandler) CreateOTP(c *gin.Context) {
	ctx := c.Request.Context()

	var req resendOTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "valid email is required"})
		return
	}

	user, err := h.DB.GetUserByEmail(ctx, strings.TrimSpace(req.Email))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
			return
		}
		log.Printf("[OTP Creation] Failed to fetch user %s: %v", req.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to process request"})
		return
	}

	if err := h.sendOTP(ctx, user.ID, user.Email); err != nil {
		log.Printf("[OTP Creation] Failed to send OTP for %s: %v", user.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to send verification code"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":            "verification code sent",
		"expires_in_minutes": int(otpTTL.Minutes()),
	})
}

// ১. কমন helper ফাংশন (Register + Resend দুটোতেই চলবে)
func (h *UserHandler) sendOTP(ctx context.Context, userID pgtype.UUID, email string) error {
	otpCode, err := utils.GenerateOTP()
	if err != nil {
		return err
	}

	hashedOTP, err := bcrypt.GenerateFromPassword([]byte(otpCode), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	if err := h.DB.DeleteOTPsByUserID(ctx, userID); err != nil {
		return err
	}

	_, err = h.DB.CreateOTP(ctx, database.CreateOTPParams{
		UserID:    userID,
		OtpHash:   string(hashedOTP),
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(otpTTL), Valid: true},
	})
	if err != nil {
		return err
	}

	return SendVerificationEmail(ctx, email, otpCode, int(otpTTL.Minutes()))
}

type verifyOTPRequest struct {
	Email string `json:"email" binding:"required,email"`
	Code  string `json:"code" binding:"required,len=6"`
}

func (h *UserHandler) VerifyOTP(c *gin.Context) {
	ctx := c.Request.Context()

	var req verifyOTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "valid email and 6-digit code are required"})
		return
	}

	user, err := h.DB.GetUserByEmail(ctx, strings.TrimSpace(req.Email))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
			return
		}
		log.Printf("[OTP Verify] Failed to fetch user %s: %v", req.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to verify code"})
		return
	}

	record, err := h.DB.GetOTPHashByUserID(ctx, user.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "no active verification code found"})
			return
		}
		log.Printf("[OTP Verify] DB error: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to verify code"})
		return
	}

	if record.Attempts >= maxOTPAttempts {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many failed attempts, please request a new code"})
		return
	}

	if time.Now().After(record.ExpiresAt.Time) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "verification code expired"})
		return
	}

	// ২. ভুল কোড দিলে attempts +1 বাড়ানো হচ্ছে
	if err := bcrypt.CompareHashAndPassword([]byte(record.OtpHash), []byte(req.Code)); err != nil {
		attempts, incErr := h.DB.IncrementOTPAttempts(ctx, record.ID)
		if incErr != nil {
			log.Printf("[OTP Verify] Failed to increment attempts: %v", incErr)
		}

		remaining := maxOTPAttempts - int(attempts)
		if remaining <= 0 {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many failed attempts, please request a new code"})
			return
		}

		c.JSON(http.StatusUnauthorized, gin.H{
			"error":              "invalid verification code",
			"attempts_remaining": remaining,
		})
		return
	}

	if err := h.DB.MarkUserEmailVerified(ctx, user.ID); err != nil {
		log.Printf("[OTP Verify] Failed to mark user %s verified: %v", user.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update verification status"})
		return
	}

	if err := h.DB.DeleteOTPsByUserID(ctx, user.ID); err != nil {
		log.Printf("[OTP Verify] Failed to delete used OTP: %v", err)
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "email verified successfully",
	})
}

type otpEmailData struct {
	Code      string
	Digits    []string
	ExpiresIn int
}

var otpHTML = template.Must(template.New("otp").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <meta name="supported-color-schemes" content="dark">
  <title>Verify your email</title>
</head>
<body style="margin:0;padding:0;background-color:#1f2937;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:#1f2937;">
    Your TypeRush verification code is {{.Code}}. It expires in {{.ExpiresIn}} minutes.
  </div>

  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#1f2937;">
    <tr>
      <td align="center" style="padding:40px 16px;">

        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;background-color:#111827;border:1px solid #374151;border-radius:8px;">
          <tr>
            <td style="height:3px;line-height:3px;font-size:0;background-color:#d97706;border-radius:8px 8px 0 0;">&nbsp;</td>
          </tr>

          <tr>
            <td style="padding:36px 32px 8px 32px;font-family:'JetBrains Mono','SFMono-Regular',Consolas,'Courier New',monospace;">
              <p style="margin:0;font-size:12px;font-weight:700;letter-spacing:4px;text-transform:uppercase;color:#d97706;">
                {&nbsp;typerush&nbsp;}
              </p>
              <h1 style="margin:20px 0 0 0;font-size:26px;line-height:1.3;font-weight:700;color:#f3f4f6;">
                Verify your email
              </h1>
              <p style="margin:14px 0 0 0;font-size:14px;line-height:1.7;color:#9ca3af;">
                Enter this code to finish creating your account and start tracking your speed and accuracy.
              </p>
            </td>
          </tr>

          <tr>
            <td align="center" style="padding:28px 32px 8px 32px;">
              <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 auto;">
                <tr>
                  {{range $i, $d := .Digits}}
                  {{if $i}}<td style="width:8px;font-size:0;line-height:0;">&nbsp;</td>{{end}}
                  <td align="center" width="46" style="width:46px;height:58px;background-color:#1f2937;border:1px solid #4b5563;border-radius:6px;font-family:'JetBrains Mono','SFMono-Regular',Consolas,'Courier New',monospace;font-size:28px;font-weight:700;color:#f59e0b;">
                    {{$d}}
                  </td>
                  {{end}}
                </tr>
              </table>
            </td>
          </tr>

          <tr>
            <td style="padding:20px 32px 0 32px;font-family:'JetBrains Mono','SFMono-Regular',Consolas,'Courier New',monospace;" align="center">
              <p style="margin:0;font-size:13px;line-height:1.7;color:#9ca3af;">
                This code expires in <strong style="color:#f59e0b;">{{.ExpiresIn}} minutes</strong>.
              </p>
            </td>
          </tr>

          <tr>
            <td style="padding:28px 32px 0 32px;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#0b1220;border:1px solid #374151;border-radius:6px;">
                <tr>
                  <td style="padding:14px 16px;font-family:'JetBrains Mono','SFMono-Regular',Consolas,'Courier New',monospace;font-size:13px;line-height:1.6;color:#6b7280;">
                    <span style="color:#e5e7eb;">the quick brown fox </span><span style="color:#f59e0b;">|</span>jumps over the lazy dog
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <tr>
            <td style="padding:28px 32px 36px 32px;font-family:'JetBrains Mono','SFMono-Regular',Consolas,'Courier New',monospace;">
              <div style="border-top:1px solid #374151;padding-top:20px;">
                <p style="margin:0;font-size:12px;line-height:1.7;color:#6b7280;">
                  Didn&rsquo;t sign up for TypeRush? You can safely ignore this email.
                  Never share this code with anyone &mdash; we will never ask for it.
                </p>
              </div>
            </td>
          </tr>
        </table>

        <p style="margin:20px 0 0 0;font-family:'JetBrains Mono','SFMono-Regular',Consolas,'Courier New',monospace;font-size:11px;color:#6b7280;">
          &copy; TypeRush
        </p>

      </td>
    </tr>
  </table>
</body>
</html>`))

func renderOTPHTML(data otpEmailData) (string, error) {
	var buf bytes.Buffer
	if err := otpHTML.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func SendVerificationEmail(_ context.Context, to, code string, expiresInMinutes int) error {
	from := os.Getenv("SMTP_EMAIL")
	password := os.Getenv("SMTP_APP_PASSWORD")
	if from == "" || password == "" {
		return errors.New("SMTP_EMAIL or SMTP_APP_PASSWORD is not set")
	}

	data := otpEmailData{
		Code:      code,
		Digits:    splitDigits(code),
		ExpiresIn: expiresInMinutes,
	}

	html, err := renderOTPHTML(data)
	if err != nil {
		return fmt.Errorf("render email: %w", err)
	}

	subject := fmt.Sprintf("%s is your TypeRush verification code", code)
	msg := []byte(fmt.Sprintf(
		"From: TypeRush <%s>\r\n"+
			"To: %s\r\n"+
			"Subject: %s\r\n"+
			"MIME-Version: 1.0\r\n"+
			"Content-Type: text/html; charset=\"UTF-8\"\r\n\r\n"+
			"%s",
		from, to, subject, html,
	))

	auth := smtp.PlainAuth("", from, password, "smtp.gmail.com")
	if err := smtp.SendMail("smtp.gmail.com:587", auth, from, []string{to}, msg); err != nil {
		return fmt.Errorf("send email: %w", err)
	}
	return nil
}

func splitDigits(code string) []string {
	digits := make([]string, 0, len(code))
	for _, r := range code {
		digits = append(digits, string(r))
	}
	return digits
}