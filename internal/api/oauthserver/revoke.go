package oauthserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/gofrs/uuid"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/api/shared"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/hooks/v0hooks"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

const (
	TokenTypeHintAccessToken  = "access_token"
	TokenTypeHintRefreshToken = "refresh_token"
)

// OAuthRevokeParams represents the parameters for the RFC 7009 token revocation endpoint.
type OAuthRevokeParams struct {
	Token         string `json:"token" form:"token"`
	TokenTypeHint string `json:"token_type_hint" form:"token_type_hint"`
	ClientID      string `json:"client_id" form:"client_id"`
	ClientSecret  string `json:"client_secret" form:"client_secret"`
}

// OAuthRevoke handles POST /oauth/revoke per RFC 7009.
func (s *Server) OAuthRevoke(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()

	var params OAuthRevokeParams
	contentType := r.Header.Get("Content-Type")
	if strings.Contains(contentType, "application/json") {
		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			return apierrors.NewOAuthError("invalid_request", "Invalid JSON body")
		}
	} else {
		if err := r.ParseForm(); err != nil {
			return apierrors.NewOAuthError("invalid_request", "Failed to parse form data")
		}
		params.Token = r.FormValue("token")
		params.TokenTypeHint = r.FormValue("token_type_hint")
		params.ClientID = r.FormValue("client_id")
		params.ClientSecret = r.FormValue("client_secret")
	}

	client := shared.GetOAuthServerClient(ctx)
	if client == nil {
		return apierrors.NewOAuthError("invalid_client", "Client authentication required")
	}

	if params.Token == "" {
		return apierrors.NewOAuthError("invalid_request", "token is required")
	}

	db := s.db.WithContext(ctx)

	revoked, err := s.tryRevokeToken(ctx, db, r, client.ID, params.Token, params.TokenTypeHint)
	if err != nil {
		return err
	}
	_ = revoked

	w.WriteHeader(http.StatusOK)
	return nil
}

func (s *Server) tryRevokeToken(
	ctx context.Context,
	db *storage.Connection,
	r *http.Request,
	clientID uuid.UUID,
	rawToken string,
	hint string,
) (bool, error) {
	if hint == TokenTypeHintAccessToken {
		found, err := s.revokeByAccessToken(ctx, db, r, clientID, rawToken)
		if err != nil || found {
			return found, err
		}
		return s.revokeByRefreshToken(db, r, clientID, rawToken)
	}

	found, err := s.revokeByRefreshToken(db, r, clientID, rawToken)
	if err != nil || found {
		return found, err
	}
	return s.revokeByAccessToken(ctx, db, r, clientID, rawToken)
}

func (s *Server) revokeByRefreshToken(
	db *storage.Connection,
	r *http.Request,
	clientID uuid.UUID,
	rawToken string,
) (bool, error) {
	user, tokenObj, session, err := models.FindUserWithRefreshToken(db, s.config.Security.DBEncryption, rawToken, false)
	if err != nil {
		if models.IsNotFoundError(err) {
			return false, nil
		}
		return false, apierrors.NewInternalServerError("Error finding refresh token").WithInternalError(err)
	}

	if session == nil || session.OAuthClientID == nil || *session.OAuthClientID != clientID {
		return true, nil
	}

	var legacyToken *models.RefreshToken
	if rt, ok := tokenObj.(*models.RefreshToken); ok {
		legacyToken = rt
	}

	if err := s.endOAuthSession(db, r, user, session.ID, clientID, legacyToken); err != nil {
		return false, apierrors.NewInternalServerError("Error revoking OAuth session").WithInternalError(err)
	}
	return true, nil
}

func (s *Server) revokeByAccessToken(
	ctx context.Context,
	db *storage.Connection,
	r *http.Request,
	clientID uuid.UUID,
	rawToken string,
) (bool, error) {
	claims, ok := s.parseVerifiedAccessToken(ctx, rawToken)
	if !ok {
		return false, nil
	}

	if claims.SessionId == "" || claims.ClientID == "" {
		return true, nil
	}

	sessionID, err := uuid.FromString(claims.SessionId)
	if err != nil || sessionID == uuid.Nil {
		return true, nil
	}

	if claims.ClientID != clientID.String() {
		return true, nil
	}

	session, err := models.FindSessionByID(db, sessionID, false)
	if err != nil {
		if models.IsNotFoundError(err) {
			return true, nil
		}
		return false, apierrors.NewInternalServerError("Error finding session").WithInternalError(err)
	}

	if session.OAuthClientID == nil || *session.OAuthClientID != clientID {
		return true, nil
	}

	user, err := models.FindUserByID(db, session.UserID)
	if err != nil {
		if models.IsNotFoundError(err) {
			return true, nil
		}
		return false, apierrors.NewInternalServerError("Error finding user").WithInternalError(err)
	}

	if err := s.endOAuthSession(db, r, user, session.ID, clientID, nil); err != nil {
		return false, apierrors.NewInternalServerError("Error revoking OAuth session").WithInternalError(err)
	}
	return true, nil
}

func (s *Server) parseVerifiedAccessToken(ctx context.Context, rawToken string) (*v0hooks.AccessTokenClaims, bool) {
	jwtCfg := s.config.JWT
	parser := jwt.NewParser(jwt.WithValidMethods(jwtCfg.ValidMethods), jwt.WithoutClaimsValidation())
	claims := &v0hooks.AccessTokenClaims{}

	parsed, err := parser.ParseWithClaims(rawToken, claims, func(token *jwt.Token) (interface{}, error) {
		if kid, ok := token.Header["kid"]; ok {
			if kidStr, ok := kid.(string); ok {
				key, err := conf.FindPublicKeyByKid(ctx, kidStr, &jwtCfg)
				if err != nil {
					return nil, err
				}
				if key != nil {
					return key, nil
				}
			}
		}
		if alg, ok := token.Header["alg"]; ok && alg == jwt.SigningMethodHS256.Name {
			return []byte(jwtCfg.Secret), nil
		}
		return nil, fmt.Errorf("unrecognized JWT kid %v for algorithm %v", token.Header["kid"], token.Header["alg"])
	})
	if err != nil || !parsed.Valid {
		return nil, false
	}

	return claims, true
}

func (s *Server) endOAuthSession(
	db *storage.Connection,
	r *http.Request,
	user *models.User,
	sessionID uuid.UUID,
	clientID uuid.UUID,
	refreshToken *models.RefreshToken,
) error {
	return db.Transaction(func(tx *storage.Connection) error {
		if refreshToken != nil {
			if err := models.RevokeTokenFamily(tx, refreshToken); err != nil {
				return err
			}
		}
		if err := models.LogoutSession(tx, sessionID); err != nil {
			return err
		}
		return models.NewAuditLogEntry(s.config.AuditLog, r, tx, user, models.TokenRevokedAction, "", map[string]interface{}{
			"action":          "oauth_token_revoked",
			"oauth_client_id": clientID.String(),
			"session_id":      sessionID.String(),
		})
	})
}
