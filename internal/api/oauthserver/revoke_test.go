package oauthserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/gofrs/uuid"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/api/shared"
	"github.com/supabase/auth/internal/hooks/v0hooks"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/tokens"
)

func (ts *OAuthClientTestSuite) createOAuthGrant(user *models.User, client *models.OAuthServerClient) (*models.RefreshToken, string) {
	rt, err := models.GrantAuthenticatedUser(ts.DB, user, models.GrantParams{
		OAuthClientID: &client.ID,
	})
	require.NoError(ts.T(), err)
	require.NotNil(ts.T(), rt.SessionId)

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	accessToken, _, err := ts.Server.getTokenService().GenerateAccessToken(req, ts.DB, tokens.GenerateAccessTokenParams{
		User:      user,
		SessionID: rt.SessionId,
		ClientID:  &client.ID,
	})
	require.NoError(ts.T(), err)

	return rt, accessToken
}

func (ts *OAuthClientTestSuite) TestOAuthRevokeRefreshTokenEndsSingleSession() {
	user := ts.createTestUser("revoke-rt@example.com")
	client, _ := ts.createTestOAuthClient()

	rt1, _ := ts.createOAuthGrant(user, client)
	rt2, _ := ts.createOAuthGrant(user, client)

	form := url.Values{}
	form.Set("token", rt1.Token)
	form.Set("token_type_hint", TokenTypeHintRefreshToken)

	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(shared.WithOAuthServerClient(req.Context(), client))
	w := httptest.NewRecorder()

	err := ts.Server.OAuthRevoke(w, req)
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), http.StatusOK, w.Code)

	// Target session is deleted
	_, err = models.FindSessionByID(ts.DB, *rt1.SessionId, false)
	assert.Error(ts.T(), err)

	// Second session for the same client/user stays alive
	stillActive, err := models.FindSessionByID(ts.DB, *rt2.SessionId, false)
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), rt2.SessionId.String(), stillActive.ID.String())
}

func (ts *OAuthClientTestSuite) TestOAuthRevokeAccessTokenIncludingExpiredAndWrongHint() {
	user := ts.createTestUser("revoke-at@example.com")
	client, _ := ts.createTestOAuthClient()

	rt1, accessToken1 := ts.createOAuthGrant(user, client)
	rt2, _ := ts.createOAuthGrant(user, client)

	// Revoke active access token via JSON body
	bodyBytes, err := json.Marshal(map[string]string{
		"token":           accessToken1,
		"token_type_hint": TokenTypeHintAccessToken,
	})
	require.NoError(ts.T(), err)

	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(shared.WithOAuthServerClient(req.Context(), client))
	w := httptest.NewRecorder()

	err = ts.Server.OAuthRevoke(w, req)
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), http.StatusOK, w.Code)

	_, err = models.FindSessionByID(ts.DB, *rt1.SessionId, false)
	assert.Error(ts.T(), err)

	// Build a signed but expired access token for session 2, and submit with swapped hint (refresh_token)
	expiredClaims := &v0hooks.AccessTokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID.String(),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-10 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-20 * time.Minute)),
		},
		SessionId: rt2.SessionId.String(),
		ClientID:  client.ID.String(),
	}
	expiredJWT := jwt.NewWithClaims(jwt.SigningMethodHS256, expiredClaims)
	expiredToken, err := expiredJWT.SignedString([]byte(ts.Config.JWT.Secret))
	require.NoError(ts.T(), err)

	form := url.Values{}
	form.Set("token", expiredToken)
	form.Set("token_type_hint", TokenTypeHintRefreshToken)

	req2 := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2 = req2.WithContext(shared.WithOAuthServerClient(req2.Context(), client))
	w2 := httptest.NewRecorder()

	err = ts.Server.OAuthRevoke(w2, req2)
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), http.StatusOK, w2.Code)

	_, err = models.FindSessionByID(ts.DB, *rt2.SessionId, false)
	assert.Error(ts.T(), err)
}

func (ts *OAuthClientTestSuite) TestOAuthRevokeCrossClientIsolationAndUnknownTokens() {
	user := ts.createTestUser("revoke-iso@example.com")
	clientA, _ := ts.createTestOAuthClient()
	clientB, _ := ts.createTestOAuthClient()

	rtA, accessTokenA := ts.createOAuthGrant(user, clientA)

	// Client B tries to revoke Client A's refresh token -> returns 200 without revoking
	form := url.Values{}
	form.Set("token", rtA.Token)
	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(shared.WithOAuthServerClient(req.Context(), clientB))
	w := httptest.NewRecorder()

	err := ts.Server.OAuthRevoke(w, req)
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), http.StatusOK, w.Code)

	// Client B tries to revoke Client A's access token -> returns 200 without revoking
	form2 := url.Values{}
	form2.Set("token", accessTokenA)
	form2.Set("token_type_hint", TokenTypeHintAccessToken)
	req2 := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form2.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2 = req2.WithContext(shared.WithOAuthServerClient(req2.Context(), clientB))
	w2 := httptest.NewRecorder()

	err = ts.Server.OAuthRevoke(w2, req2)
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), http.StatusOK, w2.Code)

	// Client A's session MUST still be intact
	stillAlive, err := models.FindSessionByID(ts.DB, *rtA.SessionId, false)
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), rtA.SessionId.String(), stillAlive.ID.String())

	// Unknown token returns 200 per RFC 7009
	form3 := url.Values{}
	form3.Set("token", "nonexistent-token-"+uuid.Must(uuid.NewV4()).String())
	req3 := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form3.Encode()))
	req3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req3 = req3.WithContext(shared.WithOAuthServerClient(req3.Context(), clientA))
	w3 := httptest.NewRecorder()

	err = ts.Server.OAuthRevoke(w3, req3)
	require.NoError(ts.T(), err)
	assert.Equal(ts.T(), http.StatusOK, w3.Code)
}

func (ts *OAuthClientTestSuite) TestOAuthRevokeValidationErrors() {
	client, _ := ts.createTestOAuthClient()

	// Missing client auth
	form := url.Values{}
	form.Set("token", "some-token")
	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	err := ts.Server.OAuthRevoke(w, req)
	require.Error(ts.T(), err)
	var oauthErr *apierrors.OAuthError
	require.ErrorAs(ts.T(), err, &oauthErr)
	assert.Equal(ts.T(), "invalid_client", oauthErr.Err)

	// Missing token
	req2 := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(""))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2 = req2.WithContext(shared.WithOAuthServerClient(req2.Context(), client))
	w2 := httptest.NewRecorder()

	err = ts.Server.OAuthRevoke(w2, req2)
	require.Error(ts.T(), err)
	require.ErrorAs(ts.T(), err, &oauthErr)
	assert.Equal(ts.T(), "invalid_request", oauthErr.Err)
}
