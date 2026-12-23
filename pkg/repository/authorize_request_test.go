package repository

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/ory/fosite"
	"go.etcd.io/bbolt"
)

func testAuthorizeRequest(id string, requestedAt time.Time) *fosite.AuthorizeRequest {
	return &fosite.AuthorizeRequest{
		ResponseTypes: fosite.Arguments{"code"},
		RedirectURI:   &url.URL{Scheme: "https", Host: "client.example", Path: "/cb"},
		State:         "state-value",
		Request: fosite.Request{
			ID:          id,
			RequestedAt: requestedAt,
			Client: &fosite.DefaultClient{
				ID:           "client-1",
				RedirectURIs: []string{"https://client.example/cb"},
				Scopes:       []string{"test"},
			},
			Form: url.Values{
				"client_id":     {"client-1"},
				"redirect_uri":  {"https://client.example/cb"},
				"response_type": {"code"},
				"state":         {"state-value"},
			},
			RequestedScope: fosite.Arguments{"test"},
		},
	}
}

func countKVSAuthorizeRequests(t *testing.T, repo Repository) int64 {
	t.Helper()
	r := repo.(*kvsRepository)
	var count int64
	err := r.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(r.bucketName)).ForEach(func(k, _ []byte) error {
			if bytes.HasPrefix(k, []byte("authorize_request-")) {
				count++
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("failed to count authorize requests: %v", err)
	}
	return count
}

func countSQLAuthorizeRequests(t *testing.T, repo Repository) int64 {
	t.Helper()
	r := repo.(*sqlRepository)
	var count int64
	if err := r.db.Model(&authorizeRequestRecord{}).Count(&count).Error; err != nil {
		t.Fatalf("failed to count authorize requests: %v", err)
	}
	return count
}

func TestAuthorizeRequestExpiry(t *testing.T) {
	backends := []struct {
		name  string
		new   func(t *testing.T) Repository
		count func(t *testing.T, repo Repository) int64
	}{
		{
			name: "kvs",
			new: func(t *testing.T) Repository {
				repo, err := NewKVSRepository(filepath.Join(t.TempDir(), "test.db"), "test")
				if err != nil {
					t.Fatalf("failed to create kvs repository: %v", err)
				}
				return repo
			},
			count: countKVSAuthorizeRequests,
		},
		{
			name: "sqlite",
			new: func(t *testing.T) Repository {
				repo, err := NewSQLRepository("sqlite", filepath.Join(t.TempDir(), "test.db"))
				if err != nil {
					t.Fatalf("failed to create sql repository: %v", err)
				}
				return repo
			},
			count: countSQLAuthorizeRequests,
		},
	}

	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			repo := backend.new(t)
			defer repo.Close()
			ctx := context.Background()
			expiredAt := time.Now().Add(-authorizeRequestTTL - time.Minute)

			if err := repo.CreateAuthorizeRequest(ctx, testAuthorizeRequest("expired-request", expiredAt)); err != nil {
				t.Fatalf("failed to create authorize request: %v", err)
			}
			if _, err := repo.GetAuthorizeRequest(ctx, "expired-request"); !errors.Is(err, fosite.ErrNotFound) {
				t.Fatalf("expected ErrNotFound for expired authorize request, got %v", err)
			}
			if got := backend.count(t, repo); got != 0 {
				t.Fatalf("expected expired authorize request to be deleted, found %d records", got)
			}

			if err := repo.CreateAuthorizeRequest(ctx, testAuthorizeRequest("stale-request", expiredAt)); err != nil {
				t.Fatalf("failed to create authorize request: %v", err)
			}
			if err := repo.CreateAuthorizeRequest(ctx, testAuthorizeRequest("fresh-request", time.Now())); err != nil {
				t.Fatalf("failed to create authorize request: %v", err)
			}
			if got := backend.count(t, repo); got != 1 {
				t.Fatalf("expected stale authorize request to be pruned on create, found %d records", got)
			}
			if _, err := repo.GetAuthorizeRequest(ctx, "fresh-request"); err != nil {
				t.Fatalf("expected fresh authorize request to be usable: %v", err)
			}
		})
	}
}
