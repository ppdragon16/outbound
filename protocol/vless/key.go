package vless

import (
	"fmt"

	"github.com/daeuniverse/outbound/common"
	"github.com/google/uuid"
)

func Password2Key(password string) ([]byte, error) {
	id, err := uuid.Parse(password)
	if err != nil {
		id, err = uuid.Parse(common.StringToUUID5(password))
		if err != nil {
			return nil, fmt.Errorf("invalid UUID: %w", err)
		}
	}
	return id[:], nil
}
