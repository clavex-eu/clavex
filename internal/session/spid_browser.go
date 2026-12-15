package session

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/redis/go-redis/v9"
)

const prefixSPIDBrowser = "clavex:spid_browser:v1:"

type SPIDBrowserSession struct {
	Lineage                                        uuid.UUID
	Authority                                      *models.FederatedCodeProvenance `json:"authority,omitempty"`
	ID, OrgID, UserID, ClientID, Provider, Context string
	AuthTime, ExpiresAt                            time.Time
}

func (s *Store) SaveSPIDBrowserSession(ctx context.Context, row *SPIDBrowserSession) error {
	ttl := time.Until(row.ExpiresAt)
	if ttl <= 0 || ttl > 5*time.Minute {
		return errors.New("invalid SPID browser session lifetime")
	}
	data, err := json.Marshal(row)
	if err != nil {
		return err
	}
	return s.rdb.Set(ctx, prefixSPIDBrowser+row.ID, data, ttl).Err()
}

func (s *Store) GetSPIDBrowserSession(ctx context.Context, id string) (*SPIDBrowserSession, error) {
	raw, err := s.rdb.Get(ctx, prefixSPIDBrowser+id).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var row SPIDBrowserSession
	if err := json.Unmarshal(raw, &row); err != nil {
		return nil, err
	}
	if row.ID != id || !row.ExpiresAt.After(time.Now()) {
		return nil, nil
	}
	return &row, nil
}

func (s *Store) DeleteSPIDBrowserSession(ctx context.Context, id string) error {
	if s.human != nil {
		row, err := s.GetSPIDBrowserSession(ctx, id)
		if err != nil {
			return err
		}
		if row != nil {
			if err := repository.RevokeBrowser(ctx, s.human, row.OrgID, row.UserID, row.Lineage); err != nil {
				return err
			}
		}
	}
	return s.rdb.Del(ctx, prefixSPIDBrowser+id).Err()
}
