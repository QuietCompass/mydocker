package logstore

import "context"

// QuotaObservation projects the control facts from one durable no-frame
// snapshot. Nil terminal authority never exposes Final; missing markers do not
// prove that no bytes were lost. Every failure returns no observation.
func (reader *Reader) QuotaObservation(ctx context.Context, request *SealRequest) (QuotaObservation, error) {
	snapshot, err := reader.ReadQuotaSnapshot(ctx, 0, 0, request)
	if err != nil {
		return QuotaObservation{}, err
	}
	return snapshot.Observation, nil
}
