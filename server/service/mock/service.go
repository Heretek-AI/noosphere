package mock

//go:generate go run ../../mock/mockimpl/impl.go -o service_pusher_factory.go "s *APNSPushProviderFactory" "github.com/Heretek-AI/noosphere/server/mdm/nanomdm/push.PushProviderFactory"
//go:generate go run ../../mock/mockimpl/impl.go -o service_push_provider.go "s *APNSPushProvider" "github.com/Heretek-AI/noosphere/server/mdm/nanomdm/push.PushProvider"
