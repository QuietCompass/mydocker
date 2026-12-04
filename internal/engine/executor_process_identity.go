package engine

import (
	"context"
	"errors"

	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// inspectRegisteredProcess consumes only an already-registered original Init
// receipt. Its caller has checked the lifecycle identity/target while holding a
// Store transaction, so routing cannot recursively load metadata. Actor-specific
// receipts require the actual actor; a dedicated node never downgrades one to a
// legacy process provider. General discovery still uses the full Store join.
func (engine *Engine) inspectRegisteredProcess(ctx context.Context, original ownership.Receipt) (provider.ResourceObservation, error) {
	request := provider.OwnedReceiptRequest{Owner: original.Owner, Receipt: original.Clone()}
	if err := request.ValidateFor(ownership.ProviderLinux, ownership.KindInitProcess); err != nil {
		return provider.ResourceObservation{}, err
	}
	if executorReceiptHasActorVocabulary(original) {
		if original.Attributes["profile"] != "executor-newborn-v1" {
			return provider.ResourceObservation{}, errors.New("registered Executor Init profile changed")
		}
		if engine.providers.Executor == nil {
			return provider.ResourceObservation{}, executorDispatcherUnavailable()
		}
		return engine.providers.Executor.InspectResource(ctx, request)
	}
	if engine.executorCatalog != nil || engine.providers.Executor != nil {
		return provider.ResourceObservation{}, errors.New("dedicated Executor node cannot verify a legacy Init receipt")
	}
	return engine.providers.Isolation.InspectProcess(ctx, request)
}
