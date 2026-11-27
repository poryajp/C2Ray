package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"c2ray/internal/store"
)

const (
	SessionCookieName    = "c2ray_session"
	sessionTTL           = 7 * 24 * time.Hour
	argonConcurrency     = 3
	maxTrackedIPs        = 10000
	publicMaxFailures    = 3
	publicFailureWindow  = 10 * time.Minute
	publicStrikeDecay    = 24 * time.Hour
	privateMaxFailures   = 5
	privateFailureWindow = 10 * time.Minute
	privateStrikeDecay   = 30 * time.Minute
	publicGlobalLimit    = 20
	publicGlobalWindow   = 1 * time.Minute
	publicGlobalCooldown = 30 * time.Second
)

var (
	publicLockoutDurations  = []time.Duration{5 * time.Minute, 15 * time.Minute, 1 * time.Hour, 6 * time.Hour, 24 * time.Hour}
	privateLockoutDurations = []time.Duration{60 * time.Second, 2 * time.Minute, 5 * time.Minute}
)

var (
	ErrAlreadyConfigured = errors.New("password already configured")
	ErrNotConfigured     = errors.New("password not configured yet")
	ErrInvalidPassword   = errors.New("invalid password")
	ErrWeakPassword      = errors.New("password must be at least 6 characters")
	ErrInvalidSetupToken = errors.New("invalid or missing setup token")
)

// RateLimitError is returned when an IP exceeds failed login attempts.
type RateLimitError struct {
	RetryAfter time.Duration
}

// RetryAfterSeconds returns RetryAfter rounded up to whole seconds (minimum 1).
func (e *RateLimitError) RetryAfterSeconds() int {
	secs := int(math.Ceil(e.RetryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return secs
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("too many failed attempts; try again in %ds", e.RetryAfterSeconds())
}

type failBucket struct {
	attempts    []time.Time
	lockedUntil time.Time
	strikes     int
	lastFailure time.Time
}

// Service manages password verification, Argon2id hashing, sessions, and brute-force throttling.
type Service struct {
	repo                *store.AuthRepo
	mu                  sync.Mutex
	sessions            map[string]time.Time
	failures            map[string]*failBucket
	publicFails         []time.Time
	publicCooldownUntil time.Time
	setupToken          string
	argonSem            chan struct{}
	nowFn               func() time.Time
	sleepFn             func(context.Context, time.Duration)
}

// NewService creates an Auth Service backed by AuthRepo.
func NewService(repo *store.AuthRepo) *Service {
	return &Service{
		repo:       repo,
		sessions:   make(map[string]time.Time),
		failures:   make(map[string]*failBucket),
		setupToken: generateSetupToken(),
		argonSem:   make(chan struct{}, argonConcurrency),
		nowFn:      time.Now,
		sleepFn:    defaultSleep,
	}
}

func defaultSleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func generateSetupToken() string {
	var buf [18]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

// IsPrivateIP reports whether rawIP belongs to loopback, RFC1918/ULA private, or link-local ranges.
// Unknown or unparseable addresses return false so they receive strict public rate limits.
func IsPrivateIP(rawIP string) bool {
	s := strings.TrimSpace(rawIP)
	if s == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()
}

// SetupToken returns the current one-time setup token (empty once password is configured).
func (s *Service) SetupToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setupToken
}

func (s *Service) clearSetupToken() {
	s.mu.Lock()
	s.setupToken = ""
	s.mu.Unlock()
}

func (s *Service) acquireArgon(ctx context.Context) (func(), error) {
	if s.argonSem == nil {
		return func() {}, nil
	}
	select {
	case s.argonSem <- struct{}{}:
		return func() { <-s.argonSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SeedFromEnv initializes the password from C2RAY_PASSWORD if none is stored yet.
func (s *Service) SeedFromEnv(ctx context.Context, rawPassword string) error {
	rawPassword = strings.TrimSpace(rawPassword)
	if rawPassword == "" {
		return nil
	}
	existing, err := s.repo.GetPasswordHash(ctx)
	if err != nil {
		return err
	}
	if existing != "" {
		s.clearSetupToken()
		return nil
	}
	release, err := s.acquireArgon(ctx)
	if err != nil {
		return err
	}
	hash, err := HashPassword(rawPassword)
	release()
	if err != nil {
		return err
	}
	if err := s.repo.SetPasswordHash(ctx, hash); err != nil {
		return err
	}
	s.clearSetupToken()
	return nil
}

// IsConfigured reports whether a master password has been set.
func (s *Service) IsConfigured(ctx context.Context) (bool, error) {
	hash, err := s.repo.GetPasswordHash(ctx)
	if err != nil {
		return false, err
	}
	if hash != "" {
		s.clearSetupToken()
	}
	return hash != "", nil
}

// SetupPassword sets the initial master password (only allowed when none is configured) and returns a session token.
func (s *Service) SetupPassword(ctx context.Context, password string) (string, error) {
	return s.SetupPasswordFromIP(ctx, password, "", "127.0.0.1")
}

// SetupPasswordFromIP sets the initial master password, requiring setupToken when called from a public IP.
func (s *Service) SetupPasswordFromIP(ctx context.Context, password, setupToken, clientIP string) (string, error) {
	if err := s.CheckRateLimit(clientIP); err != nil {
		return "", err
	}
	existing, err := s.repo.GetPasswordHash(ctx)
	if err != nil {
		return "", err
	}
	if existing != "" {
		s.clearSetupToken()
		return "", ErrAlreadyConfigured
	}
	if !IsPrivateIP(clientIP) {
		expected := s.SetupToken()
		provided := strings.TrimSpace(setupToken)
		if expected == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			lockRem, failCount, isPrivate := s.recordFailureDetail(clientIP)
			s.applyPublicFailDelay(ctx, failCount, isPrivate, lockRem)
			return "", ErrInvalidSetupToken
		}
	}
	if len(password) < 6 {
		return "", ErrWeakPassword
	}
	release, err := s.acquireArgon(ctx)
	if err != nil {
		return "", err
	}
	hash, err := HashPassword(password)
	release()
	if err != nil {
		return "", err
	}
	if err := s.repo.SetPasswordHash(ctx, hash); err != nil {
		return "", err
	}
	s.clearSetupToken()
	s.clearFailures(clientIP)
	return s.newSession()
}

// Login verifies the password for clientIP, enforcing rate limiting, and creates a session token.
func (s *Service) Login(ctx context.Context, password, clientIP string) (string, error) {
	if err := s.CheckRateLimit(clientIP); err != nil {
		return "", err
	}

	hash, err := s.repo.GetPasswordHash(ctx)
	if err != nil {
		return "", err
	}
	if hash == "" {
		return "", ErrNotConfigured
	}

	release, err := s.acquireArgon(ctx)
	if err != nil {
		return "", err
	}
	ok, err := VerifyPassword(password, hash)
	release()
	if err != nil || !ok {
		lockRem, failCount, isPrivate := s.recordFailureDetail(clientIP)
		s.applyPublicFailDelay(ctx, failCount, isPrivate, lockRem)
		return "", ErrInvalidPassword
	}

	s.clearFailures(clientIP)
	return s.newSession()
}

// ChangePassword verifies currentPassword and stores newPassword, invalidating older sessions except the newly issued one.
func (s *Service) ChangePassword(ctx context.Context, currentPassword, newPassword string) (string, error) {
	if len(newPassword) < 6 {
		return "", ErrWeakPassword
	}
	hash, err := s.repo.GetPasswordHash(ctx)
	if err != nil {
		return "", err
	}
	if hash == "" {
		return "", ErrNotConfigured
	}
	release, err := s.acquireArgon(ctx)
	if err != nil {
		return "", err
	}
	ok, err := VerifyPassword(currentPassword, hash)
	release()
	if err != nil || !ok {
		return "", ErrInvalidPassword
	}

	release, err = s.acquireArgon(ctx)
	if err != nil {
		return "", err
	}
	nextHash, err := HashPassword(newPassword)
	release()
	if err != nil {
		return "", err
	}
	if err := s.repo.SetPasswordHash(ctx, nextHash); err != nil {
		return "", err
	}

	s.mu.Lock()
	s.sessions = make(map[string]time.Time)
	s.mu.Unlock()

	return s.newSession()
}

// ValidateSession returns true if token exists and has not expired.
func (s *Service) ValidateSession(token string) bool {
	if token == "" {
		return false
	}
	now := s.nowFn()
	s.mu.Lock()
	defer s.mu.Unlock()

	exp, ok := s.sessions[token]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(s.sessions, token)
		return false
	}
	return true
}

// RevokeSession invalidates a single session token.
func (s *Service) RevokeSession(token string) {
	if token == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

func (s *Service) newSession() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate session token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(buf[:])
	s.mu.Lock()
	s.sessions[token] = s.nowFn().Add(sessionTTL)
	s.mu.Unlock()
	return token, nil
}

// CheckRateLimit returns *RateLimitError if clientIP is currently throttled or locked out.
func (s *Service) CheckRateLimit(clientIP string) error {
	if rem := s.LockoutRemaining(clientIP); rem > 0 {
		return &RateLimitError{RetryAfter: rem}
	}
	return nil
}

// LockoutRemaining returns any active lockout or global cooldown duration remaining for clientIP.
func (s *Service) LockoutRemaining(clientIP string) time.Duration {
	if clientIP == "" {
		clientIP = "unknown"
	}
	isPrivate := IsPrivateIP(clientIP)
	now := s.nowFn()

	s.mu.Lock()
	defer s.mu.Unlock()

	var rem time.Duration
	if !isPrivate && now.Before(s.publicCooldownUntil) {
		rem = s.publicCooldownUntil.Sub(now)
	}
	if b, ok := s.failures[clientIP]; ok && now.Before(b.lockedUntil) {
		if bRem := b.lockedUntil.Sub(now); bRem > rem {
			rem = bRem
		}
	}
	return rem
}

// RecordFailure records an authentication failure for clientIP (e.g., invalid Bearer token or password)
// and returns the remaining lockout/cooldown duration if clientIP is now blocked.
func (s *Service) RecordFailure(clientIP string) time.Duration {
	rem, _, _ := s.recordFailureDetail(clientIP)
	return rem
}

func ipPolicy(isPrivate bool) (maxFails int, window, decay time.Duration, durations []time.Duration) {
	if isPrivate {
		return privateMaxFailures, privateFailureWindow, privateStrikeDecay, privateLockoutDurations
	}
	return publicMaxFailures, publicFailureWindow, publicStrikeDecay, publicLockoutDurations
}

func (s *Service) recordFailureDetail(clientIP string) (lockRemaining time.Duration, failCount int, isPrivate bool) {
	if clientIP == "" {
		clientIP = "unknown"
	}
	isPrivate = IsPrivateIP(clientIP)
	maxFails, window, decay, durations := ipPolicy(isPrivate)
	now := s.nowFn()
	cutoff := now.Add(-window)

	s.mu.Lock()
	defer s.mu.Unlock()

	b, ok := s.failures[clientIP]
	if !ok {
		s.evictIfFullLocked(now)
		b = &failBucket{}
		s.failures[clientIP] = b
	}

	if !b.lastFailure.IsZero() && !now.Before(b.lockedUntil) && now.Sub(b.lastFailure) >= decay {
		b.strikes = 0
		b.attempts = nil
	}

	kept := b.attempts[:0]
	for _, ts := range b.attempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	b.attempts = kept
	b.lastFailure = now
	failCount = len(b.attempts)

	if len(b.attempts) >= maxFails {
		idx := b.strikes
		if idx >= len(durations) {
			idx = len(durations) - 1
		}
		b.lockedUntil = now.Add(durations[idx])
		b.strikes++
		b.attempts = nil
	}

	if !isPrivate {
		globalCutoff := now.Add(-publicGlobalWindow)
		gKept := s.publicFails[:0]
		for _, ts := range s.publicFails {
			if ts.After(globalCutoff) {
				gKept = append(gKept, ts)
			}
		}
		gKept = append(gKept, now)
		s.publicFails = gKept
		if len(s.publicFails) >= publicGlobalLimit {
			cooldownEnd := now.Add(publicGlobalCooldown)
			if cooldownEnd.After(s.publicCooldownUntil) {
				s.publicCooldownUntil = cooldownEnd
			}
			s.publicFails = nil
		}
	}

	if now.Before(b.lockedUntil) {
		lockRemaining = b.lockedUntil.Sub(now)
	}
	if !isPrivate && now.Before(s.publicCooldownUntil) {
		if gRem := s.publicCooldownUntil.Sub(now); gRem > lockRemaining {
			lockRemaining = gRem
		}
	}
	return lockRemaining, failCount, isPrivate
}

func (s *Service) evictIfFullLocked(now time.Time) {
	if len(s.failures) < maxTrackedIPs {
		return
	}
	for ip, b := range s.failures {
		_, _, decay, _ := ipPolicy(IsPrivateIP(ip))
		if !now.Before(b.lockedUntil) && now.Sub(b.lastFailure) >= decay {
			delete(s.failures, ip)
		}
	}
	if len(s.failures) < maxTrackedIPs {
		return
	}
	var oldestIP string
	var oldestTime time.Time
	for ip, b := range s.failures {
		if oldestIP == "" || b.lastFailure.Before(oldestTime) {
			oldestIP = ip
			oldestTime = b.lastFailure
		}
	}
	if oldestIP != "" {
		delete(s.failures, oldestIP)
	}
}

func (s *Service) applyPublicFailDelay(ctx context.Context, failCount int, isPrivate bool, lockRemaining time.Duration) {
	if isPrivate || lockRemaining > 0 || s.sleepFn == nil {
		return
	}
	switch failCount {
	case 1:
		s.sleepFn(ctx, 1*time.Second)
	case 2:
		s.sleepFn(ctx, 2*time.Second)
	}
}

func (s *Service) clearFailures(clientIP string) {
	if clientIP == "" {
		return
	}
	s.mu.Lock()
	delete(s.failures, clientIP)
	s.mu.Unlock()
}

// HashPassword encodes a password using Argon2id in PHC string format.
func HashPassword(password string) (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	const (
		memory  = 64 * 1024
		timeC   = 3
		threads = 2
		keyLen  = 32
	)
	hash := argon2.IDKey([]byte(password), salt[:], timeC, memory, threads, keyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt[:])
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memory, timeC, threads, b64Salt, b64Hash), nil
}

// VerifyPassword checks password against a PHC Argon2id hash string in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	var memory uint32
	var timeC uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeC, &threads); err != nil {
		return false, fmt.Errorf("parse argon2id params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	actualHash := argon2.IDKey([]byte(password), salt, timeC, memory, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1, nil
}
