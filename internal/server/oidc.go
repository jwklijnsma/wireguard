package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Single sign-on with any OpenID Connect provider (authentik, Keycloak, ...).
//
// Authorization-code flow with PKCE. The user is identified through the provider's
// userinfo endpoint, called with the access token that came straight from the token
// endpoint over TLS, so no ID-token signature handling is needed. The provider
// is the second factor: SSO users skip the local TOTP. Local accounts are never linked
// by name; an SSO user is matched on the provider's `sub` claim only.

const (
	oidcCookie  = "wg2fa_oidc"
	oidcTimeout = 10 * time.Second
)

type oidcDiscovery struct {
	Issuer      string `json:"issuer"`
	AuthURL     string `json:"authorization_endpoint"`
	TokenURL    string `json:"token_endpoint"`
	UserinfoURL string `json:"userinfo_endpoint"`
}

type oidcClaims struct {
	Sub               string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username"`
	Email             string   `json:"email"`
	Groups            []string `json:"groups"`
}

type oidcAuth struct {
	issuer, clientID, secret, redirect string
	allowed, admin                     []string
	hc                                 *http.Client

	mu      sync.Mutex
	disc    *oidcDiscovery
	discAt  time.Time
	pending map[string]time.Time // state -> expiry
	verif   map[string]string    // state -> PKCE verifier
}

// newOIDC returns nil unless issuer, client id, client secret and public URL are all set.
func newOIDC(c Config) (*oidcAuth, error) {
	if c.OIDCIssuer == "" && c.OIDCClientID == "" && c.OIDCClientSecret == "" {
		return nil, nil
	}
	if c.OIDCIssuer == "" || c.OIDCClientID == "" || c.OIDCClientSecret == "" || c.PublicURL == "" {
		return nil, errors.New("OIDC needs WG2FA_OIDC_ISSUER, WG2FA_OIDC_CLIENT_ID, WG2FA_OIDC_CLIENT_SECRET and WG2FA_PUBLIC_URL together")
	}
	pu, err := url.Parse(c.PublicURL)
	if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
		return nil, fmt.Errorf("WG2FA_PUBLIC_URL %q is not a valid http(s) URL", c.PublicURL)
	}
	admin := c.OIDCAdminGroups
	if len(admin) == 0 {
		admin = c.OIDCAllowedGroups // by default everybody who may log in is an admin
	}
	return &oidcAuth{
		issuer: strings.TrimRight(c.OIDCIssuer, "/"), clientID: c.OIDCClientID, secret: c.OIDCClientSecret,
		redirect: strings.TrimRight(c.PublicURL, "/") + "/auth/callback",
		allowed:  c.OIDCAllowedGroups, admin: admin,
		hc:      &http.Client{Timeout: oidcTimeout},
		pending: map[string]time.Time{}, verif: map[string]string{},
	}, nil
}

func (o *oidcAuth) discover(ctx context.Context) (*oidcDiscovery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.disc != nil && time.Since(o.discAt) < time.Hour {
		return o.disc, nil
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, o.issuer+"/.well-known/openid-configuration", nil)
	res, err := o.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery: HTTP %d", res.StatusCode)
	}
	var d oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&d); err != nil {
		return nil, err
	}
	if strings.TrimRight(d.Issuer, "/") != o.issuer {
		return nil, fmt.Errorf("discovery: issuer %q does not match WG2FA_OIDC_ISSUER", d.Issuer)
	}
	if d.AuthURL == "" || d.TokenURL == "" || d.UserinfoURL == "" {
		return nil, errors.New("discovery: authorization, token or userinfo endpoint missing")
	}
	o.disc, o.discAt = &d, time.Now()
	return o.disc, nil
}

func (o *oidcAuth) begin(verifier string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	for k, exp := range o.pending {
		if now.After(exp) {
			delete(o.pending, k)
			delete(o.verif, k)
		}
	}
	state := randToken()
	o.pending[state] = now.Add(10 * time.Minute)
	o.verif[state] = verifier
	return state
}

// take consumes a state (single use) and returns its PKCE verifier.
func (o *oidcAuth) take(state string) (string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	exp, ok := o.pending[state]
	v := o.verif[state]
	delete(o.pending, state)
	delete(o.verif, state)
	return v, ok && time.Now().Before(exp)
}

func (o *oidcAuth) exchange(ctx context.Context, d *oidcDiscovery, code, verifier string) (*oidcClaims, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {o.redirect},
		"client_id": {o.clientID}, "client_secret": {o.secret}, "code_verifier": {verifier}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := o.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint: HTTP %d", res.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&tok); err != nil || tok.AccessToken == "" {
		return nil, errors.New("token endpoint: no access token")
	}
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, d.UserinfoURL, nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	res2, err := o.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo: HTTP %d", res2.StatusCode)
	}
	var c oidcClaims
	if err := json.NewDecoder(io.LimitReader(res2.Body, 1<<20)).Decode(&c); err != nil {
		return nil, err
	}
	if c.Sub == "" {
		return nil, errors.New("userinfo: no sub claim")
	}
	return &c, nil
}

func inAny(have, want []string) bool {
	for _, h := range have {
		for _, w := range want {
			if subtle.ConstantTimeCompare([]byte(h), []byte(w)) == 1 {
				return true
			}
		}
	}
	return false
}

func (c *oidcClaims) username() string {
	n := strings.TrimSpace(c.PreferredUsername)
	if n == "" {
		n = strings.TrimSpace(c.Email)
	}
	return n
}

func (s *Server) oidcFail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	s.render(w, r, "login", page{Title: "Sign in", Error: msg, Data: true})
}

// GET /auth/login: send the browser to the provider.
func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	o := s.oidc
	if o == nil {
		http.NotFound(w, r)
		return
	}
	d, err := o.discover(r.Context())
	if err != nil {
		s.oidcFail(w, r, http.StatusBadGateway, "Single sign-on is not reachable right now.")
		return
	}
	verifier := randToken()
	stateTok := o.begin(verifier)
	sum := sha256.Sum256([]byte(verifier))
	// Lax: the cookie has to come back on the top-level redirect from the provider.
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: stateTok, Path: "/auth/", HttpOnly: true,
		Secure: s.isHTTPS(r), SameSite: http.SameSiteLaxMode, MaxAge: 600})
	q := url.Values{"response_type": {"code"}, "client_id": {o.clientID}, "redirect_uri": {o.redirect},
		"scope": {"openid profile email"}, "state": {stateTok},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	sep := "?"
	if strings.Contains(d.AuthURL, "?") {
		sep = "&"
	}
	http.Redirect(w, r, d.AuthURL+sep+q.Encode(), http.StatusFound)
}

// GET /auth/callback: finish the login and open a web session.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	o := s.oidc
	if o == nil {
		http.NotFound(w, r)
		return
	}
	ip := s.clientIP(r)
	if s.limit.blocked("ip:" + ip) {
		s.oidcFail(w, r, http.StatusTooManyRequests, "Too many failed attempts. Try again in 15 minutes.")
		return
	}
	fail := func(status int, msg, detail string) {
		s.limit.failed("ip:" + ip)
		_ = s.store.Update(func(st *state) error { st.audit("sso", "web.login.failed", detail, ip); return nil })
		http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/auth/", MaxAge: -1, Secure: true})
		s.oidcFail(w, r, status, msg)
	}
	c, err := r.Cookie(oidcCookie)
	q := r.URL.Query()
	gotState := q.Get("state")
	if err != nil || gotState == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(gotState)) != 1 {
		fail(http.StatusBadRequest, "The sign-in session expired. Start again.", "state cookie mismatch")
		return
	}
	verifier, ok := o.take(gotState)
	if !ok {
		fail(http.StatusBadRequest, "The sign-in session expired. Start again.", "unknown state")
		return
	}
	if e := q.Get("error"); e != "" || q.Get("code") == "" {
		fail(http.StatusForbidden, "Single sign-on was cancelled or refused.", "provider error "+e)
		return
	}
	d, err := o.discover(r.Context())
	if err != nil {
		fail(http.StatusBadGateway, "Single sign-on is not reachable right now.", err.Error())
		return
	}
	cl, err := o.exchange(r.Context(), d, q.Get("code"), verifier)
	if err != nil {
		fail(http.StatusBadGateway, "Single sign-on failed.", err.Error())
		return
	}
	if len(o.allowed) > 0 && !inAny(cl.Groups, o.allowed) {
		fail(http.StatusForbidden, "Your account is not allowed to use this VPN.", "not in an allowed group: "+cl.username())
		return
	}
	name := cl.username()
	if name == "" {
		fail(http.StatusForbidden, "Your account has no username or email.", "no username claim")
		return
	}
	isAdmin := len(o.admin) > 0 && inAny(cl.Groups, o.admin)

	var uid, denied string
	err = s.store.Update(func(st *state) error {
		var u *User
		for _, x := range st.Users {
			if x.OIDCSub != "" && x.OIDCSub == cl.Sub {
				u = x
				break
			}
		}
		if u == nil {
			if st.userByName(name) != nil {
				denied = "A local account called " + name + " already exists; it is not linked to single sign-on."
				return nil
			}
			if len(st.Profiles) == 0 {
				denied = "No VPN profile exists yet."
				return nil
			}
			u = &User{ID: newID(), Username: name, PassHash: HashPassword(randToken()), SSO: true, OIDCSub: cl.Sub,
				ProfileID: st.Profiles[0].ID, CreatedAt: time.Now().UTC()}
			st.Users = append(st.Users, u)
		}
		if u.Disabled {
			denied = "This account is disabled."
			return nil
		}
		u.IsAdmin = isAdmin // the provider decides who is admin
		uid = u.ID
		st.audit(u.Username, "web.login", "single sign-on", ip)
		return nil
	})
	if err != nil {
		fail(http.StatusInternalServerError, "Could not store the account.", err.Error())
		return
	}
	if denied != "" {
		fail(http.StatusForbidden, denied, denied)
		return
	}
	s.limit.reset("ip:" + ip)
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/auth/", MaxAge: -1, Secure: true})
	s.setSessionCookie(w, r, s.sess.create(uid, false, webTTL))
	// Not a 303: the session cookie is SameSite=Strict and a redirect chain that started at the
	// provider would not send it. A same-site page that links on does.
	dest := s.landing(uid)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>Signing in</title><a href="%s">Continue</a>`, dest, dest)
}
