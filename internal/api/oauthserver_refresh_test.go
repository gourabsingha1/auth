package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

func TestOAuthServerRefreshTokenReuseE2E(t *testing.T) {
	for _, tc := range []struct {
		name            string
		algVersion      int
		rotationEnabled bool
	}{
		{name: "v1_rotation_enabled", algVersion: 1, rotationEnabled: true},
		{name: "v1_rotation_disabled", algVersion: 1, rotationEnabled: false},
		{name: "v2_rotation_enabled", algVersion: 2, rotationEnabled: true},
		{name: "v2_rotation_disabled", algVersion: 2, rotationEnabled: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, config, err := setupAPIForTestWithCallback(func(cfg *conf.GlobalConfiguration, _ *storage.Connection) {
				if cfg != nil {
					cfg.OAuthServer.Enabled = true
					cfg.OAuthServer.AllowDynamicRegistration = true
					cfg.OAuthServer.AuthorizationPath = "/oauth/consent"
					cfg.Security.RefreshTokenAlgorithmVersion = tc.algVersion
					cfg.Security.RefreshTokenRotationEnabled = tc.rotationEnabled
					cfg.Security.RefreshTokenReuseInterval = 10
					cfg.Security.RefreshTokenAllowReuse = false
				}
			})
			require.NoError(t, err)
			defer api.db.Close()

			require.NoError(t, models.TruncateAll(api.db))

			clock := time.Now()
			api.tokenService.SetTimeFunc(func() time.Time { return clock })
			defer api.tokenService.SetTimeFunc(time.Now)

			user, err := models.NewUser("", "oauth-reuse@example.com", "password", config.JWT.Aud, nil)
			require.NoError(t, err)
			now := clock
			user.EmailConfirmedAt = &now
			require.NoError(t, api.db.Create(user))

			// User session JWT to approve consent in the OAuth authorization flow.
			userSession, err := models.NewSession(user.ID, nil)
			require.NoError(t, err)
			require.NoError(t, api.db.Create(userSession))
			userJWT, err := jwt.NewWithClaims(jwt.SigningMethodHS256, &AccessTokenClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject:   user.ID.String(),
					Audience:  jwt.ClaimStrings{config.JWT.Aud},
					ExpiresAt: jwt.NewNumericDate(clock.Add(time.Hour)),
				},
				Role:      "authenticated",
				SessionId: userSession.ID.String(),
			}).SignedString([]byte(config.JWT.Secret))
			require.NoError(t, err)

			// 1. Dynamically register a public client (token_endpoint_auth_method: none).
			regBody, err := json.Marshal(map[string]any{
				"client_name":                "Public CLI",
				"redirect_uris":              []string{"https://client.example.com/callback"},
				"token_endpoint_auth_method": "none",
				"grant_types":                []string{"authorization_code", "refresh_token"},
			})
			require.NoError(t, err)
			regReq := httptest.NewRequest(http.MethodPost, "http://localhost/oauth/clients/register", bytes.NewReader(regBody))
			regReq.Header.Set("Content-Type", "application/json")
			regW := httptest.NewRecorder()
			api.handler.ServeHTTP(regW, regReq)
			require.Equal(t, http.StatusCreated, regW.Code, regW.Body.String())

			var regResp struct {
				ClientID string `json:"client_id"`
			}
			require.NoError(t, json.Unmarshal(regW.Body.Bytes(), &regResp))
			require.NotEmpty(t, regResp.ClientID)

			// 2. Start authorization with PKCE S256 and approve consent.
			verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
			sum := sha256.Sum256([]byte(verifier))
			challenge := base64.RawURLEncoding.EncodeToString(sum[:])

			authQuery := url.Values{
				"response_type":         {"code"},
				"client_id":             {regResp.ClientID},
				"redirect_uri":          {"https://client.example.com/callback"},
				"scope":                 {"email profile"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			}
			authReq := httptest.NewRequest(http.MethodGet, "http://localhost/oauth/authorize?"+authQuery.Encode(), nil)
			authW := httptest.NewRecorder()
			api.handler.ServeHTTP(authW, authReq)
			require.Equal(t, http.StatusFound, authW.Code)
			authLoc, err := url.Parse(authW.Header().Get("Location"))
			require.NoError(t, err)
			authID := authLoc.Query().Get("authorization_id")
			require.NotEmpty(t, authID)

			// Bind the authorization to the authenticated user via GET /oauth/authorizations/{id} first.
			getAuthReq := httptest.NewRequest(http.MethodGet, "http://localhost/oauth/authorizations/"+authID, nil)
			getAuthReq.Header.Set("Authorization", "Bearer "+userJWT)
			getAuthReq.Header.Set("Origin", config.SiteURL)
			getAuthW := httptest.NewRecorder()
			api.handler.ServeHTTP(getAuthW, getAuthReq)
			require.Equal(t, http.StatusOK, getAuthW.Code, getAuthW.Body.String())

			consentReq := httptest.NewRequest(
				http.MethodPost,
				"http://localhost/oauth/authorizations/"+authID+"/consent",
				strings.NewReader(`{"action":"approve"}`),
			)
			consentReq.Header.Set("Content-Type", "application/json")
			consentReq.Header.Set("Authorization", "Bearer "+userJWT)
			consentReq.Header.Set("Origin", config.SiteURL)
			consentW := httptest.NewRecorder()
			api.handler.ServeHTTP(consentW, consentReq)
			require.Equal(t, http.StatusOK, consentW.Code, consentW.Body.String())

			var consentResp struct {
				RedirectURL string `json:"redirect_url"`
			}
			require.NoError(t, json.Unmarshal(consentW.Body.Bytes(), &consentResp))
			callbackURL, err := url.Parse(consentResp.RedirectURL)
			require.NoError(t, err)
			code := callbackURL.Query().Get("code")
			require.NotEmpty(t, code)

			postToken := func(form url.Values) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "http://localhost/oauth/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w := httptest.NewRecorder()
				api.handler.ServeHTTP(w, req)
				return w
			}

			// 3. Exchange authorization code -> access_token + R1.
			exW := postToken(url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {code},
				"redirect_uri":  {"https://client.example.com/callback"},
				"client_id":     {regResp.ClientID},
				"code_verifier": {verifier},
			})
			require.Equal(t, http.StatusOK, exW.Code, exW.Body.String())
			var tok1 struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			require.NoError(t, json.Unmarshal(exW.Body.Bytes(), &tok1))
			require.NotEmpty(t, tok1.RefreshToken)

			// 4. Rotate R1 -> R2.
			clock = clock.Add(2 * time.Second)
			refW := postToken(url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {regResp.ClientID},
				"refresh_token": {tok1.RefreshToken},
			})
			require.Equal(t, http.StatusOK, refW.Code, refW.Body.String())
			var tok2 struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			require.NoError(t, json.Unmarshal(refW.Body.Bytes(), &tok2))
			require.NotEqual(t, tok1.RefreshToken, tok2.RefreshToken)

			// Confirm the OAuth access token works before reuse detection.
			infoReq := httptest.NewRequest(http.MethodGet, "http://localhost/oauth/userinfo", nil)
			infoReq.Header.Set("Authorization", "Bearer "+tok2.AccessToken)
			infoW := httptest.NewRecorder()
			api.handler.ServeHTTP(infoW, infoReq)
			require.Equal(t, http.StatusOK, infoW.Code, infoW.Body.String())

			// 5. Replaying R1 within the reuse interval returns R2 (200 OK).
			clock = clock.Add(3 * time.Second)
			withinW := postToken(url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {regResp.ClientID},
				"refresh_token": {tok1.RefreshToken},
			})
			require.Equal(t, http.StatusOK, withinW.Code, withinW.Body.String())
			var tokWithin struct {
				RefreshToken string `json:"refresh_token"`
			}
			require.NoError(t, json.Unmarshal(withinW.Body.Bytes(), &tokWithin))
			require.Equal(t, tok2.RefreshToken, tokWithin.RefreshToken)

			// 6. Wait past the 10s reuse interval, then replay R1 (N-1).
			clock = clock.Add(15 * time.Second)
			replayW := postToken(url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {regResp.ClientID},
				"refresh_token": {tok1.RefreshToken},
			})
			require.Equal(t, http.StatusBadRequest, replayW.Code, replayW.Body.String())
			var oauthErr struct {
				Error string `json:"error"`
			}
			require.NoError(t, json.Unmarshal(replayW.Body.Bytes(), &oauthErr))
			require.Equal(t, "invalid_grant", oauthErr.Error)

			// 7. Both the newest refresh token R2 and active access token must now be revoked.
			afterW := postToken(url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {regResp.ClientID},
				"refresh_token": {tok2.RefreshToken},
			})
			require.Equal(t, http.StatusBadRequest, afterW.Code, afterW.Body.String())
			require.NoError(t, json.Unmarshal(afterW.Body.Bytes(), &oauthErr))
			require.Equal(t, "invalid_grant", oauthErr.Error)

			infoAfterReq := httptest.NewRequest(http.MethodGet, "http://localhost/oauth/userinfo", nil)
			infoAfterReq.Header.Set("Authorization", "Bearer "+tok2.AccessToken)
			infoAfterW := httptest.NewRecorder()
			api.handler.ServeHTTP(infoAfterW, infoAfterReq)
			require.Equal(t, http.StatusForbidden, infoAfterW.Code, infoAfterW.Body.String())
		})
	}

	t.Run("banned_user_returns_access_denied", func(t *testing.T) {
		api, config, err := setupAPIForTestWithCallback(func(cfg *conf.GlobalConfiguration, _ *storage.Connection) {
			if cfg != nil {
				cfg.OAuthServer.Enabled = true
				cfg.OAuthServer.AllowDynamicRegistration = true
				cfg.Security.RefreshTokenAlgorithmVersion = 2
			}
		})
		require.NoError(t, err)
		defer api.db.Close()

		require.NoError(t, models.TruncateAll(api.db))

		user, err := models.NewUser("", "oauth-banned@example.com", "password", config.JWT.Aud, nil)
		require.NoError(t, err)
		now := time.Now()
		user.EmailConfirmedAt = &now
		require.NoError(t, api.db.Create(user))

		oauthClient := &models.OAuthServerClient{
			ID:               user.ID,
			RegistrationType: "dynamic",
			ClientType:       models.OAuthServerClientTypePublic,
			RedirectURIs:     "https://client.example.com/callback",
			GrantTypes:       "authorization_code,refresh_token",
		}
		require.NoError(t, models.CreateOAuthServerClient(api.db, oauthClient))

		req := httptest.NewRequest(http.MethodPost, "http://localhost/oauth/token", nil)
		initial, err := api.tokenService.IssueRefreshToken(
			req,
			make(http.Header),
			api.db,
			user,
			models.OAuthProviderAuthorizationCode,
			models.GrantParams{OAuthClientID: &oauthClient.ID},
		)
		require.NoError(t, err)

		bannedUntil := now.Add(time.Hour)
		user.BannedUntil = &bannedUntil
		require.NoError(t, api.db.UpdateOnly(user, "banned_until"))

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {oauthClient.ID.String()},
			"refresh_token": {initial.RefreshToken},
		}
		banReq := httptest.NewRequest(http.MethodPost, "http://localhost/oauth/token", strings.NewReader(form.Encode()))
		banReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		banW := httptest.NewRecorder()
		api.handler.ServeHTTP(banW, banReq)
		require.Equal(t, http.StatusBadRequest, banW.Code, banW.Body.String())

		var oauthErr struct {
			Error string `json:"error"`
		}
		require.NoError(t, json.Unmarshal(banW.Body.Bytes(), &oauthErr))
		require.Equal(t, "access_denied", oauthErr.Error)
	})
}
