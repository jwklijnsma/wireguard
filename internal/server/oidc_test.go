package server

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fakeIdP serves discovery, token and userinfo for one user.
func fakeIdP(t *testing.T, claims map[string]any) *httptest.Server {
	t.Helper()
	var idp *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize",
			"token_endpoint": idp.URL + "/token", "userinfo_endpoint": idp.URL + "/userinfo"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("code") != "good" || r.Form.Get("code_verifier") == "" || r.Form.Get("client_secret") != "s3cret" {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(claims)
	})
	idp = httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	return idp
}

func oidcServer(t *testing.T, idp *httptest.Server, groups string) (*Server, *httptest.Server) {
	t.Helper()
	s, err := New(Config{DataDir: t.TempDir(), Iface: "wg0", Endpoint: "vpn.example.nl", Port: 51820,
		Subnet: "10.8.0.0/24", MTU: 1420, DryRun: true, AdminUser: "admin", AdminPassword: "correct-horse-battery",
		OIDCIssuer: idp.URL, OIDCClientID: "wg", OIDCClientSecret: "s3cret", PublicURL: "https://vpn.example.nl",
		OIDCAllowedGroups: splitGroups(groups)})
	if err != nil {
		t.Fatal(err)
	}
	s.wg.routes = map[string]bool{}
	ts := httptest.NewServer(s.routes())
	t.Cleanup(ts.Close)
	return s, ts
}

func splitGroups(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// startLogin hits /auth/login and returns the state sent to the provider plus the cookie jar.
func startLogin(t *testing.T, ts *httptest.Server) (*http.Client, string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Get(ts.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || err != nil {
		t.Fatalf("login: %d %v", res.StatusCode, err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("redirect_uri") != "https://vpn.example.nl/auth/callback" {
		t.Fatalf("bad authorize request: %v", q)
	}
	return c, q.Get("state")
}

func TestOIDCLoginCreatesAdminSession(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"sub": "u1", "preferred_username": "jw", "groups": []string{"vpn-admins"}})
	s, ts := oidcServer(t, idp, "vpn-admins")
	c, stateTok := startLogin(t, ts)
	res, err := c.Get(ts.URL + "/auth/callback?code=good&state=" + stateTok)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("callback: %v %v", res, err)
	}
	var u *User
	s.store.View(func(st *state) { u = st.userByName("jw") })
	if u == nil || !u.SSO || !u.IsAdmin || u.OIDCSub != "u1" {
		t.Fatalf("user not provisioned as SSO admin: %+v", u)
	}
	// session works and no local 2FA enrolment is demanded
	res, err = c.Get(ts.URL + "/admin/users")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("admin page: %v %v", res.StatusCode, err)
	}
}

func TestOIDCRejectsWrongGroup(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"sub": "u2", "preferred_username": "eve", "groups": []string{"other"}})
	s, ts := oidcServer(t, idp, "vpn-admins")
	c, stateTok := startLogin(t, ts)
	res, _ := c.Get(ts.URL + "/auth/callback?code=good&state=" + stateTok)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403, got %d", res.StatusCode)
	}
	s.store.View(func(st *state) {
		if st.userByName("eve") != nil {
			t.Fatal("account created for a user outside the allowed groups")
		}
	})
}

func TestOIDCRejectsBadStateAndReplay(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"sub": "u3", "preferred_username": "bob", "groups": []string{"g"}})
	_, ts := oidcServer(t, idp, "")
	c, stateTok := startLogin(t, ts)
	if res, _ := c.Get(ts.URL + "/auth/callback?code=good&state=wrong"); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong state: %d", res.StatusCode)
	}
	// the failed attempt cleared the cookie; a fresh login works once, a replay does not
	c, stateTok = startLogin(t, ts)
	if res, _ := c.Get(ts.URL + "/auth/callback?code=good&state=" + stateTok); res.StatusCode != http.StatusOK {
		t.Fatalf("first use: %d", res.StatusCode)
	}
	if res, _ := c.Get(ts.URL + "/auth/callback?code=good&state=" + stateTok); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("replay: %d", res.StatusCode)
	}
}

func TestOIDCDoesNotLinkLocalAccountByName(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"sub": "u4", "preferred_username": "admin", "groups": []string{"g"}})
	_, ts := oidcServer(t, idp, "")
	c, stateTok := startLogin(t, ts)
	res, _ := c.Get(ts.URL + "/auth/callback?code=good&state=" + stateTok)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("local admin must not be taken over by name: %d", res.StatusCode)
	}
}

func TestOIDCNeedsAllSettings(t *testing.T) {
	_, err := New(Config{DataDir: t.TempDir(), Iface: "wg0", Endpoint: "vpn.example.nl", Port: 51820,
		Subnet: "10.8.0.0/24", MTU: 1420, DryRun: true, OIDCIssuer: "https://idp.example"})
	if err == nil {
		t.Fatal("partial OIDC settings must be refused")
	}
}
