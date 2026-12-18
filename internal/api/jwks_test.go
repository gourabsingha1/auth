package api

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

func TestJwks(t *testing.T) {
	// generate RSA key pair for testing
	rsaPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaJwkPrivate, err := jwk.FromRaw(rsaPrivateKey)
	require.NoError(t, err)
	rsaJwkPublic, err := rsaJwkPrivate.PublicKey()
	require.NoError(t, err)
	kid := rsaJwkPublic.KeyID()

	cases := []struct {
		desc        string
		config      conf.JWTConfiguration
		expectedLen int
	}{
		{
			desc: "hmac key should not be returned",
			config: conf.JWTConfiguration{
				Aud:    "authenticated",
				Secret: "test-secret",
			},
			expectedLen: 0,
		},
		{
			desc: "rsa public key returned",
			config: conf.JWTConfiguration{
				Aud:    "authenticated",
				Secret: "test-secret",
				Keys: conf.JwtKeysDecoder{
					kid: conf.JwkInfo{
						PublicKey:  rsaJwkPublic,
						PrivateKey: rsaJwkPrivate,
					},
				},
			},
			expectedLen: 1,
		},
	}

	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			mockAPI, _, err := setupAPIForTest()
			require.NoError(t, err)
			mockAPI.config.JWT = c.config

			req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
			w := httptest.NewRecorder()
			mockAPI.handler.ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			var data map[string]interface{}
			require.NoError(t, json.NewDecoder(w.Body).Decode(&data))
			require.Len(t, data["keys"], c.expectedLen)

			for _, key := range data["keys"].([]interface{}) {
				bytes, err := json.Marshal(key)
				require.NoError(t, err)
				actualKey, err := jwk.ParseKey(bytes)
				require.NoError(t, err)
				require.Equal(t, c.config.Keys[kid].PublicKey, actualKey)
			}
		})
	}
}

func TestWellKnownDiscoveryIncludesRevocationEndpointAndRouteWorks(t *testing.T) {
	mockAPI, _, err := setupAPIForTestWithCallback(func(config *conf.GlobalConfiguration, _ *storage.Connection) {
		if config != nil {
			config.OAuthServer.Enabled = true
			config.JWT.Issuer = "https://auth.example.com"
		}
	})
	require.NoError(t, err)

	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		mockAPI.handler.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)

		var doc OpenIDConfigurationResponse
		require.NoError(t, json.NewDecoder(w.Body).Decode(&doc))
		require.Equal(t, "https://auth.example.com/oauth/revoke", doc.RevocationEndpoint)
		require.Equal(t, []string{"client_secret_basic", "client_secret_post", "none"}, doc.RevocationEndpointAuthMethodsSupported)
	}

	// End-to-end public client authentication + revocation through API router
	client := &models.OAuthServerClient{
		ID:                      uuid.Must(uuid.NewV4()),
		ClientType:              models.OAuthServerClientTypePublic,
		RegistrationType:        "dynamic",
		TokenEndpointAuthMethod: models.TokenEndpointAuthMethodNone,
		RedirectURIs:            "http://localhost/cb",
		GrantTypes:              "authorization_code,refresh_token",
	}
	require.NoError(t, mockAPI.db.Create(client))

	userID := uuid.Must(uuid.NewV4())
	user, err := models.NewUser("", "e2e-revoke-"+userID.String()+"@example.com", "pw", "authenticated", nil)
	require.NoError(t, err)
	require.NoError(t, mockAPI.db.Create(user))
	t.Cleanup(func() {
		_ = mockAPI.db.Destroy(client)
		_ = mockAPI.db.Destroy(user)
	})

	rt, err := models.GrantAuthenticatedUser(mockAPI.db, user, models.GrantParams{
		OAuthClientID: &client.ID,
	})
	require.NoError(t, err)
	require.NotNil(t, rt.SessionId)

	form := url.Values{}
	form.Set("client_id", client.ID.String())
	form.Set("token", rt.Token)
	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	mockAPI.handler.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	_, err = models.FindSessionByID(mockAPI.db, *rt.SessionId, false)
	require.Error(t, err)
}
