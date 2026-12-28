package mock

import (
	"github.com/Heretek-AI/noosphere/server/fleet"
	kvmock "github.com/Heretek-AI/noosphere/server/mock/redis"
	akvmock "github.com/Heretek-AI/noosphere/server/mock/redis_advanced"
	svcmock "github.com/Heretek-AI/noosphere/server/mock/service"
)

//go:generate go run ./mockimpl/impl.go -o service/service_mock.go "s *Service" "fleet.Service"
//go:generate go run ./mockimpl/impl.go -o redis/key_value_store.go "kv *KeyValueStore" "fleet.KeyValueStore"
// We need to use a new folder to avoid multiple of the same functions
//go:generate go run ./mockimpl/impl.go -o redis_advanced/advanced_key_value_store.go "akv *AdvancedKeyValueStore" "fleet.AdvancedKeyValueStore"

var _ fleet.Service = new(svcmock.Service)

type KVStore struct {
	kvmock.KeyValueStore
}

type AdvancedKVStore struct {
	akvmock.AdvancedKeyValueStore
}
