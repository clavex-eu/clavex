package handler

import (
	"bufio"
	"context"
	"fmt"
	"github.com/clavex-eu/clavex/internal/session"

	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// SP-06: exercise the valid repository outcomes separately from handler
// input rejection. This does not specify a transport or a confirmation UI.
func TestAccessReviewRepository_PersistsApprovedAndRevoked(t *testing.T) {
	reviewFixture(t, false)
}

func TestAccessReviewConfirmation(t *testing.T) { reviewFixture(t, true) }

// Setup and independent reads stay on the fixture pool. The restricted profile
// uses the actual runtime identity for the subject under test.
func securityRuntimePool(t *testing.T, setup *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL_RUNTIME")
	if dsn == "" {
		t.Log("setup-only integration, no restricted identity evidence")
		return setup
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "2s"
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func reviewFixture(t *testing.T, workflow bool) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated TEST_DATABASE_URL")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	if workflow {
		cfg.ConnConfig.RuntimeParams["lock_timeout"] = "2s"
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer pool.Close()
	// Hold a separate session so observations cannot see uncommitted writes.
	reader, err := pool.Acquire(ctx)
	require.NoError(t, err)
	defer reader.Release()
	runtimePool := securityRuntimePool(t, pool)
	users := repository.NewUserRepository(pool)
	repo := repository.NewAccessReviewRepository(pool)
	cases := []string{"approved", "revoked"}
	if workflow {
		cases = append(cases, "expired", "automatic", "browser", "authenticated")
	}
	for _, scenario := range cases {
		choice := scenario
		if scenario == "authenticated" {
			choice = "approved"
		}
		if scenario == "browser" || scenario == "expired" || scenario == "automatic" {
			choice = "revoked"
		}
		t.Run(scenario, func(t *testing.T) {
			var org *models.Organization
			var reviewer *models.User
			var cookies []*http.Cookie
			org, err = repository.NewOrgRepository(pool).Create(ctx, "Review fixture", "review-"+uuid.NewString(), nil)
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := pool.Exec(ctx, "DELETE FROM organizations WHERE id=$1", org.ID)
				require.NoError(t, err)
			})
			reviewer, err = users.Create(ctx, org.ID, uuid.NewString()+"@example.invalid", nil, nil)
			require.NoError(t, err)
			if scenario == "authenticated" {
				store := session.NewStore(vciTestRedis(t))
				sess := &session.SSOSession{ID: uuid.NewString(), UserID: reviewer.ID.String(), OrgID: org.ID.String(), OrgSlug: org.Slug, CreatedAt: time.Now()}
				require.NoError(t, store.SaveSSOSession(ctx, sess))
				current, err := store.GetSSOSession(ctx, sess.ID)
				require.NoError(t, err)
				require.NotNil(t, current)
				cookies = []*http.Cookie{{Name: "clavex_sso", Value: current.ID}}
			}
			user, err := users.Create(ctx, org.ID, uuid.NewString()+"@example.invalid", nil, nil)
			require.NoError(t, err)
			role, err := users.CreateRole(ctx, org.ID, "reviewed", nil)
			require.NoError(t, err)
			require.NoError(t, users.AssignRole(ctx, user.ID, role.ID))
			now := time.Now().UTC()
			campaign, err := repo.CreateCampaign(ctx, repository.CreateCampaignParams{
				OrgID: org.ID, Name: "Review", Frequency: "quarterly", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(24 * time.Hour), ReminderDays: []int{1},
			})
			require.NoError(t, err)
			require.NoError(t, repo.UpdateCampaignStatus(ctx, org.ID, campaign.ID, "active"))
			require.NoError(t, repo.BulkCreateItems(ctx, []repository.CreateItemParams{{
				CampaignID: campaign.ID, OrgID: org.ID, UserID: user.ID, RoleID: role.ID, ReviewerID: reviewer.ID,
			}}))
			items, err := repo.ListItems(ctx, org.ID, campaign.ID)
			require.NoError(t, err)
			require.Equal(t, 1, len(items))
			item := items[0]
			require.True(t, item.Token != "")
			check := func(expected string, decided bool) {
				t.Helper()
				var got string
				var dated bool
				err := reader.QueryRow(ctx, `SELECT decision,decided_at IS NOT NULL FROM identity.access_review_items
      WHERE id=$1 AND org_id=$2 AND campaign_id=$3 AND reviewer_id=$4 AND user_id=$5 AND role_id=$6`,
					item.ID, org.ID, campaign.ID, reviewer.ID, user.ID, role.ID).Scan(&got, &dated)
				require.NoError(t, err)
				require.Equal(t, expected, got)
				require.Equal(t, decided, dated)
			}
			check("pending", false)
			if !workflow {
				result, err := repo.DecideItem(ctx, item.Token, choice, "reviewed")
				require.NoError(t, err)
				require.NotNil(t, result)
				require.Equal(t, item.ID, result.ID)
				require.Equal(t, choice, result.Decision)

				check(choice, true)
				return
			}
			h := NewAccessReviewHandler(runtimePool, "")
			e := echo.New()
			e.GET("/access-review/decide", h.Decide)
			e.GET("/:org_slug/access-review/decide", h.Decide)
			e.POST("/:org_slug/access-review/decide", h.ConfirmReview)
			path := "/access-review/decide"
			link := path + "?token=" + item.Token + "&decision=" + choice
			serve := func(method, path, body string, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(method, path, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if origin != "" {
					req.Header.Set("Origin", origin)
				}
				for _, existing := range cookies {
					req.AddCookie(existing)
				}
				if cookie != nil {
					req.AddCookie(cookie)
				}
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				return rec
			}
			require.Equal(t, 404, serve("GET", "/other"+link, "", nil, "").Code)
			view := serve("GET", link, "", nil, "")
			require.Equal(t, 200, view.Code)
			require.Contains(t, view.Body.String(), "method=\"post\"")
			require.Len(t, view.Result().Cookies(), 1)
			cookie := view.Result().Cookies()[0]
			require.True(t, cookie.HttpOnly && cookie.Secure)
			require.Equal(t, http.SameSiteStrictMode, cookie.SameSite)
			check("pending", false)
			body := url.Values{"token": {item.Token}, "confirm": {choice}, "nonce": {cookie.Value}}.Encode()
			post := "/" + org.Slug + path
			require.Equal(t, 403, serve("POST", post, body, nil, "").Code)
			require.Equal(t, 403, serve("POST", post, body, cookie, "https://other.invalid").Code)
			require.Equal(t, 404, serve("POST", "/other"+path, body, cookie, "").Code)
			require.Equal(t, 400, serve("POST", post, "", cookie, "").Code)
			check("pending", false)
			switch scenario {
			case "expired", "automatic":
				_, err := pool.Exec(ctx, `UPDATE identity.access_review_campaigns SET ends_at=now()-interval '1 minute',auto_revoke=$2 WHERE id=$1`, campaign.ID, scenario == "automatic")
				require.NoError(t, err)
				require.Equal(t, 404, serve("POST", post, body, cookie, "").Code)
				check("pending", false)
				if scenario == "expired" {
					require.Error(t, repository.NewAccessReviewRepository(runtimePool).AutoRevokeItem(ctx, item.ID))
					return
				}
				require.NoError(t, repository.NewAccessReviewRepository(runtimePool).AutoRevokeItem(ctx, item.ID))
				choice = "auto_revoked"
			case "browser":
				driver := os.Getenv("CHROME")
				if driver == "" {
					t.Skip("requires isolated Playwright and CHROME")
				}
				srv := httptest.NewTLSServer(e)
				defer srv.Close()
				bctx, cancel := context.WithTimeout(ctx, 60*time.Second)
				defer cancel()
				cmd := exec.CommandContext(bctx, "python3", "../../scripts/review-confirmation-browser.py")
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "CHROME=" + os.Getenv("CHROME")}
				cmd.Stderr = os.Stderr
				input, err := cmd.StdinPipe()
				require.NoError(t, err)
				output, err := cmd.StdoutPipe()
				require.NoError(t, err)
				require.NoError(t, cmd.Start())
				_, err = fmt.Fprintln(input, srv.URL+link)
				require.NoError(t, err)
				version, err := bufio.NewReader(output).ReadString('\n')
				require.NoError(t, err)
				t.Log("Chromium", version)
				check("pending", false)
				_, err = fmt.Fprintln(input, "continue")
				require.NoError(t, err)
				require.NoError(t, cmd.Wait())
			default:
				if choice == "revoked" {
					// Force an assignment lock timeout after the decision UPDATE. Observe rollback before retry.
					block, err := reader.Begin(ctx)
					require.NoError(t, err)
					defer block.Rollback(ctx)
					var key string
					require.NoError(t, block.QueryRow(ctx, `SELECT user_id::text FROM identity.user_roles WHERE user_id=$1 AND role_id=$2 FOR UPDATE`, user.ID, role.ID).Scan(&key))
					require.Equal(t, 500, serve("POST", post, body, cookie, "").Code)
					require.NoError(t, block.Rollback(ctx))
					check("pending", false)
					var untouched bool
					require.NoError(t, reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.user_roles WHERE user_id=$1 AND role_id=$2) AND NOT EXISTS(SELECT 1 FROM audit.audit_logs WHERE resource_id=$3)`, user.ID, role.ID, item.ID.String()).Scan(&untouched))
					require.True(t, untouched)
				}
				results := make(chan int, 2)
				for range 2 {
					go func() { results <- serve("POST", post, body, cookie, "").Code }()
				}
				require.ElementsMatch(t, []int{200, 404}, []int{<-results, <-results})
			}
			require.Equal(t, 404, serve("GET", link, "", nil, "").Code)
			require.Equal(t, 404, serve("POST", post, body, cookie, "").Code)
			var assigned bool
			var count int
			err = reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.user_roles WHERE user_id=$1 AND role_id=$2),
(SELECT count(*) FROM audit.audit_logs WHERE org_id=$3 AND resource_id=$4 AND action=$5 AND metadata->>'reviewer_id'=$6)`, user.ID, role.ID, org.ID, item.ID.String(), "access_review."+choice, reviewer.ID.String()).Scan(&assigned, &count)
			require.NoError(t, err)
			require.Equal(t, choice == "approved", assigned)
			require.Equal(t, 1, count)
			check(choice, true)
		})
	}
}
