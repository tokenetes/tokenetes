package v1alpha1

import (
	"net/http"
	"testing"
	"time"

	"github.com/tokenetes/tokenetes/pkg/common"
)

func TestGettersBeforeTokenetesConfigIsSynced(t *testing.T) {
	gri := NewGenerationRulesImp(&http.Client{})

	if _, err := gri.GetSubjectTokenHandler(common.OIDC_ID_TOKEN_TYPE); err == nil {
		t.Error("expected error from GetSubjectTokenHandler when subject tokens are not configured")
	}

	if _, err := gri.GetTokenLifetime(); err == nil {
		t.Error("expected error from GetTokenLifetime when token is not configured")
	}

	if issuer := gri.GetIssuer(); issuer != "" {
		t.Errorf("expected empty issuer when token is not configured, got %q", issuer)
	}

	if audience := gri.GetAudience(); audience != "" {
		t.Errorf("expected empty audience when token is not configured, got %q", audience)
	}
}

func TestGettersWithoutTokenInTokenetesConfig(t *testing.T) {
	gri := NewGenerationRulesImp(&http.Client{})

	gri.UpdateTokenetesConfigRule(TokenetesConfigGenerationRule{})

	if _, err := gri.GetSubjectTokenHandler(common.OIDC_ID_TOKEN_TYPE); err == nil {
		t.Error("expected error from GetSubjectTokenHandler when subject tokens are not configured")
	}

	if _, err := gri.GetTokenLifetime(); err == nil {
		t.Error("expected error from GetTokenLifetime when token is not configured")
	}

	if issuer := gri.GetIssuer(); issuer != "" {
		t.Errorf("expected empty issuer when token is not configured, got %q", issuer)
	}

	if audience := gri.GetAudience(); audience != "" {
		t.Errorf("expected empty audience when token is not configured, got %q", audience)
	}
}

func TestGettersAfterTokenetesConfigIsSynced(t *testing.T) {
	gri := NewGenerationRulesImp(&http.Client{})

	gri.UpdateTokenetesConfigRule(TokenetesConfigGenerationRule{
		Token: &TokenetesConfigToken{
			Issuer:   "https://tokenetes.example.com",
			Audience: "example-audience",
			LifeTime: "15s",
		},
	})

	if issuer := gri.GetIssuer(); issuer != "https://tokenetes.example.com" {
		t.Errorf("unexpected issuer: %q", issuer)
	}

	if audience := gri.GetAudience(); audience != "example-audience" {
		t.Errorf("unexpected audience: %q", audience)
	}

	lifetime, err := gri.GetTokenLifetime()
	if err != nil {
		t.Fatalf("unexpected error from GetTokenLifetime: %v", err)
	}

	if lifetime != 15*time.Second {
		t.Errorf("unexpected token lifetime: %v", lifetime)
	}
}
