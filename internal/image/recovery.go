package image

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sync"

	"mydocker/internal/content"
	"mydocker/internal/state"
	"mydocker/internal/unpack"
)

// RecoveryDiscovery retains both original storage inventories and the exact
// Image/operation state projection until one recovery attempt or Close consumes
// them. Copies share ownership. Callers keep lifecycle mutations quiescent;
// observation is neither a cross-component atomic snapshot nor permanent authority.
type RecoveryDiscovery struct{ state *recoveryDiscoveryState }

// recoveryDiscoveryState serializes verification, one consuming recovery and
// abandonment without allowing an old handle to close borrowed service stores.
type recoveryDiscoveryState struct {
	mu       sync.Mutex
	service  *Service
	content  content.RecoveryDiscovery
	unpack   unpack.RecoveryDiscovery
	original imageRecoveryState
	closed   bool
}

// imageRecoveryState freezes the entire Image and operation projections from
// one Store view, including terminal history that must not become new intent.
type imageRecoveryState struct {
	Images     []state.ImageRecord
	Operations []state.OperationRecord
}

// recoveryDiscoveryError preserves read-only unknown-entry counts when no
// usable discovery handle may be returned to the caller.
type recoveryDiscoveryError struct {
	report RecoveryReport
	cause  error
}

// Error retains the concrete failed observation for diagnostics.
func (err *recoveryDiscoveryError) Error() string { return err.cause.Error() }

// Unwrap keeps cancellation and corrupt-inventory classification available.
func (err *recoveryDiscoveryError) Unwrap() error { return err.cause }

// Discover opens mandatory original inventories before checking every retained
// Image and storage operation. Unknown evidence fails without cleanup, Sync or
// Store.Update, and all partially opened discovery handles are closed on error.
func (service *Service) Discover(ctx context.Context) (discovery *RecoveryDiscovery, resultErr error) {
	if ctx == nil || service == nil || service.store == nil || service.content == nil || service.chains == nil || service.catalog == nil {
		return nil, errors.New("image recovery discovery requires context and complete service dependencies")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := &recoveryDiscoveryState{service: service}
	defer func() {
		if resultErr != nil {
			var report RecoveryReport
			if !nilRecoveryHandle(s.content) {
				report.Content = s.content.Report()
			}
			resultErr = &recoveryDiscoveryError{report: report, cause: errors.Join(resultErr, s.closeLocked())}
			discovery = nil
		}
	}()
	var err error
	s.original, err = service.readRecoveryState(ctx)
	if err != nil {
		return nil, err
	}
	s.content, err = service.content.Discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("discover image content: %w", err)
	}
	if nilRecoveryHandle(s.content) {
		return nil, errors.New("content discovery returned no original inventory")
	}
	if s.content.Report().Preserved != 0 {
		return nil, fmt.Errorf("content discovery retained unknown entries: %w", content.ErrUnknownInventory)
	}
	if err := s.content.Verify(ctx); err != nil {
		return nil, fmt.Errorf("verify discovered image content: %w", err)
	}
	s.unpack, err = service.chains.Discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("discover unpacked images: %w", err)
	}
	if nilRecoveryHandle(s.unpack) {
		return nil, errors.New("unpack discovery returned no original inventory")
	}
	if err := service.validateRecoveryState(ctx, s.original); err != nil {
		return nil, err
	}
	if err := s.verifyLocked(ctx); err != nil {
		return nil, err
	}
	return &RecoveryDiscovery{state: s}, nil
}

// nilRecoveryHandle rejects typed nil dependency results before their methods
// can accidentally bypass the mandatory original-inventory boundary.
func nilRecoveryHandle(value any) bool {
	if value == nil {
		return true
	}
	kind := reflect.ValueOf(value).Kind()
	return (kind == reflect.Pointer || kind == reflect.Interface) && reflect.ValueOf(value).IsNil()
}

// readRecoveryState clones one coherent original Image and operation projection
// without keeping a state read lock across storage or catalog callbacks.
func (service *Service) readRecoveryState(ctx context.Context) (snapshot imageRecoveryState, resultErr error) {
	resultErr = service.store.View(ctx, func(reader state.Reader) error {
		images, err := reader.ListImages()
		if err != nil {
			return err
		}
		operations, err := reader.ListOperations()
		if err != nil {
			return err
		}
		snapshot.Images = make([]state.ImageRecord, len(images))
		for index, record := range images {
			snapshot.Images[index] = record.Clone()
		}
		snapshot.Operations = make([]state.OperationRecord, len(operations))
		for index, record := range operations {
			snapshot.Operations[index] = record.Clone()
		}
		return nil
	})
	return snapshot, resultErr
}

// verifyState rejects any changed original record, including a new valid Image
// or operation; schema migration may only persist the already exposed projection.
func (s *recoveryDiscoveryState) verifyState(ctx context.Context) error {
	current, err := s.service.readRecoveryState(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, s.original) {
		return fmt.Errorf("Image recovery state differs from its original projection: %w", state.ErrRevisionConflict)
	}
	return nil
}

// Verify repeats original storage and state checks without adopting a later
// valid graph. A consumed or closed handle never authorizes another recovery.
func (discovery *RecoveryDiscovery) Verify(ctx context.Context) error {
	if discovery == nil || discovery.state == nil {
		return os.ErrClosed
	}
	s := discovery.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyLocked(ctx)
}

// verifyLocked brackets storage observations with original state checks and
// repeats the earlier content inventory after unpack callbacks have completed.
func (s *recoveryDiscoveryState) verifyLocked(ctx context.Context) error {
	if s.closed {
		return os.ErrClosed
	}
	if ctx == nil {
		return errors.New("image recovery context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.verifyState(ctx); err != nil {
		return err
	}
	if err := s.content.Verify(ctx); err != nil {
		return fmt.Errorf("verify original image content: %w", err)
	}
	if err := s.unpack.Verify(ctx); err != nil {
		return fmt.Errorf("verify original unpack inventory: %w", err)
	}
	if err := s.content.Verify(ctx); err != nil {
		return fmt.Errorf("reverify original image content: %w", err)
	}
	return s.verifyState(ctx)
}

// Recover consumes the original inventories once, retains partial cleanup
// counts on every error, and verifies the untouched unpack graph again after
// content cleanup. Import resumes only after both storage handles close cleanly.
func (discovery *RecoveryDiscovery) Recover(ctx context.Context) (report RecoveryReport, resultErr error) {
	if discovery == nil || discovery.state == nil {
		return report, os.ErrClosed
	}
	s := discovery.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return report, os.ErrClosed
	}
	defer func() { resultErr = errors.Join(resultErr, s.closeLocked()) }()
	if err := s.verifyLocked(ctx); err != nil {
		return report, err
	}
	var err error
	report.Content, err = s.content.Recover(ctx)
	if err != nil {
		return report, fmt.Errorf("recover original image content: %w", err)
	}
	if err := s.verifyState(ctx); err != nil {
		return report, err
	}
	if err := s.unpack.Verify(ctx); err != nil {
		return report, fmt.Errorf("verify untouched unpack inventory: %w", err)
	}
	if err := s.verifyState(ctx); err != nil {
		return report, err
	}
	report.Unpack, err = s.unpack.Recover(ctx)
	if err != nil {
		return report, fmt.Errorf("recover original unpack inventory: %w", err)
	}
	if err := s.verifyLocked(ctx); err != nil {
		return report, err
	}
	if err := s.closeLocked(); err != nil {
		return report, err
	}
	if err := s.verifyState(ctx); err != nil {
		return report, err
	}
	if err := s.content.VerifyFinal(ctx); err != nil {
		return report, fmt.Errorf("verify closed original content inventory: %w", err)
	}
	if err := s.unpack.VerifyFinal(ctx); err != nil {
		return report, fmt.Errorf("verify closed original unpack inventory: %w", err)
	}
	if err := s.content.VerifyFinal(ctx); err != nil {
		return report, fmt.Errorf("reverify closed original content inventory: %w", err)
	}
	for _, record := range s.original.Operations {
		if record.HostProfile != state.HostProfileStorageM4A || !record.Operation.State.Active() {
			continue
		}
		// The first import follows the final native gate directly. Once it has
		// changed state, later intents still need their own original-record check.
		if report.OperationsResumed != 0 {
			if err := s.service.verifyRecoveryOperation(ctx, record); err != nil {
				return report, err
			}
		}
		response, err := decodeDurableResponse(record.Operation.Response)
		if err != nil {
			return report, err
		}
		_, err = s.service.Import(ctx, ImportRequest{OperationID: record.Operation.ID,
			LayoutID: response.Intent.LayoutID, ExpectedDigest: response.Intent.ExpectedDigest, Reference: response.Intent.Reference})
		if err != nil {
			var terminal *OperationFailure
			if !errors.As(err, &terminal) {
				return report, err
			}
		}
		report.OperationsResumed++
	}
	return report, nil
}

// verifyRecoveryOperation keeps each still-pending import bound to its original
// record while earlier resumed imports may legitimately publish their own state.
func (service *Service) verifyRecoveryOperation(ctx context.Context, original state.OperationRecord) error {
	return service.store.View(ctx, func(reader state.Reader) error {
		current, err := reader.GetOperation(original.Operation.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current.Clone(), original) {
			return fmt.Errorf("pending image import changed after discovery: %w", state.ErrRevisionConflict)
		}
		return nil
	})
}

// Close abandons or finishes a shared discovery without closing borrowed stores
// or removing files; repeated calls after recovery or through copies are safe.
func (discovery *RecoveryDiscovery) Close() error {
	if discovery == nil || discovery.state == nil {
		return nil
	}
	s := discovery.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeLocked()
}

// closeLocked consumes owned discovery handles exactly once, joining all close
// failures while preserving the service and its underlying borrowed stores.
func (s *recoveryDiscoveryState) closeLocked() error {
	if s.closed {
		return nil
	}
	s.closed = true
	var unpackErr, contentErr error
	if !nilRecoveryHandle(s.unpack) {
		unpackErr = s.unpack.Close()
	}
	if !nilRecoveryHandle(s.content) {
		contentErr = s.content.Close()
	}
	return errors.Join(unpackErr, contentErr)
}
