package api

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"c2ray/internal/auth"
)

type passwordPayload struct {
	Password        string `json:"password"`
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	SetupToken      string `json:"setup_token"`
}

func writeRateLimitError(w http.ResponseWriter, rl *auth.RateLimitError) {
	secs := rl.RetryAfterSeconds()
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{
		"error":           rl.Error(),
		"retry_after_sec": secs,
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	configured, err := s.auth.IsConfigured(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to check auth status"})
		return
	}
	_, authenticated := s.sessionTokenFromRequest(r)
	loopbackBypass := s.isLoopbackBypass(r)
	ip := s.clientIP(r)
	resp := map[string]any{
		"configured":           configured,
		"authenticated":        authenticated || loopbackBypass,
		"loopback_bypass":      loopbackBypass,
		"setup_token_required": !configured && !auth.IsPrivateIP(ip),
	}
	if rem := s.auth.LockoutRemaining(ip); rem > 0 {
		rl := &auth.RateLimitError{RetryAfter: rem}
		resp["lockout_sec"] = rl.RetryAfterSeconds()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var body passwordPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	ip := s.clientIP(r)
	token, err := s.auth.SetupPasswordFromIP(r.Context(), body.Password, body.SetupToken, ip)
	if err != nil {
		var rlErr *auth.RateLimitError
		switch {
		case errors.As(err, &rlErr):
			writeRateLimitError(w, rlErr)
		case errors.Is(err, auth.ErrInvalidSetupToken):
			s.log.Warn("auth_failed", "reason", "invalid_setup_token", "client_ip", ip)
			resp := map[string]any{"error": err.Error()}
			if rem := s.auth.LockoutRemaining(ip); rem > 0 {
				rl := &auth.RateLimitError{RetryAfter: rem}
				w.Header().Set("Retry-After", strconv.Itoa(rl.RetryAfterSeconds()))
				resp["retry_after_sec"] = rl.RetryAfterSeconds()
			}
			writeJSON(w, http.StatusForbidden, resp)
		case errors.Is(err, auth.ErrWeakPassword):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, auth.ErrAlreadyConfigured):
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to configure password"})
		}
		return
	}

	s.setSessionCookie(w, r, token)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var body passwordPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	ip := s.clientIP(r)
	token, err := s.auth.Login(r.Context(), body.Password, ip)
	if err != nil {
		var rlErr *auth.RateLimitError
		switch {
		case errors.As(err, &rlErr):
			writeRateLimitError(w, rlErr)
		case errors.Is(err, auth.ErrNotConfigured):
			writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "setup_required"})
		case errors.Is(err, auth.ErrInvalidPassword):
			s.log.Warn("auth_failed", "reason", "invalid_password", "client_ip", ip)
			resp := map[string]any{"error": "invalid password"}
			if rem := s.auth.LockoutRemaining(ip); rem > 0 {
				rl := &auth.RateLimitError{RetryAfter: rem}
				w.Header().Set("Retry-After", strconv.Itoa(rl.RetryAfterSeconds()))
				resp["retry_after_sec"] = rl.RetryAfterSeconds()
			}
			writeJSON(w, http.StatusUnauthorized, resp)
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "login failed"})
		}
		return
	}

	s.setSessionCookie(w, r, token)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(auth.SessionCookieName); err == nil {
		s.auth.RevokeSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isHTTPS(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthChangePassword(w http.ResponseWriter, r *http.Request) {
	var body passwordPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	token, err := s.auth.ChangePassword(r.Context(), body.CurrentPassword, body.NewPassword)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrWeakPassword):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, auth.ErrInvalidPassword):
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "current password is incorrect"})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to change password"})
		}
		return
	}

	s.setSessionCookie(w, r, token)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) sessionTokenFromRequest(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(auth.SessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	if !s.auth.ValidateSession(cookie.Value) {
		return "", false
	}
	return cookie.Value, true
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   7 * 24 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isHTTPS(r),
	})
}

func (s *Server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.isTrustedProxy(s.peerIP(r)) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

func (s *Server) peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (s *Server) isTrustedProxy(rawIP string) bool {
	if len(s.trustedProxies) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range s.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	peer := s.peerIP(r)
	if !s.isTrustedProxy(peer) {
		return peer
	}
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		if addr, err := netip.ParseAddr(cf); err == nil {
			return addr.Unmap().String()
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		var leftmost string
		for i := len(parts) - 1; i >= 0; i-- {
			hop := strings.TrimSpace(parts[i])
			addr, err := netip.ParseAddr(hop)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			sAddr := addr.String()
			leftmost = sAddr
			if !s.isTrustedProxy(sAddr) {
				return sAddr
			}
		}
		if leftmost != "" {
			return leftmost
		}
	}
	return peer
}

// isLoopbackBypass returns true only for direct loopback requests (127.0.0.1 / ::1 / localhost)
// without proxy forwarding headers and addressed to a loopback Host header.
func (s *Server) isLoopbackBypass(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" ||
		strings.TrimSpace(r.Header.Get("CF-Connecting-IP")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Real-IP")) != "" {
		return false
	}

	peerRaw := strings.TrimSuffix(strings.TrimPrefix(s.peerIP(r), "["), "]")
	peerAddr, err := netip.ParseAddr(peerRaw)
	if err != nil || !peerAddr.Unmap().IsLoopback() {
		return false
	}

	clientRaw := strings.TrimSuffix(strings.TrimPrefix(s.clientIP(r), "["), "]")
	clientAddr, err := netip.ParseAddr(clientRaw)
	if err != nil || !clientAddr.Unmap().IsLoopback() {
		return false
	}

	host := strings.TrimSpace(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	hostAddr, err := netip.ParseAddr(host)
	return err == nil && hostAddr.Unmap().IsLoopback()
}
