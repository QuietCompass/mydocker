package lifecycle

import (
	"testing"

	"mydocker/internal/operation"
)

// TestExecutorBirthStageOrdering keeps coordinator recovery monotonic across
// the newborn-before-source path while preserving the old image stage order.
func TestExecutorBirthStageOrdering(t *testing.T) {
	for _, stages := range [][]operation.Stage{
		{operation.StagePrepareStreams, operation.StageExecutorNewborn, operation.StageExecutorNamespaces, operation.StageExecutorNamespacePin, operation.StageSnapshotPrepare, operation.StageOverlayMount, operation.StageBundlePrepare, operation.StagePrepareRootfs, operation.StageAttachCgroup, operation.StageAdmitIO, operation.StageReleaseStartGate},
		{operation.StagePrepareStreams, operation.StageSnapshotPrepare, operation.StageOverlayMount, operation.StageCreateProcess, operation.StagePrepareNamespaces, operation.StageBundlePrepare, operation.StagePrepareRootfs},
	} {
		for i, stage := range stages {
			if !stage.Valid() || lifecycleStageRank(stage) < 0 {
				t.Fatalf("unsupported stage %s", stage)
			}
			if i > 0 && lifecycleStageRank(stages[i-1]) >= lifecycleStageRank(stage) {
				t.Fatalf("stage %s regresses", stage)
			}
		}
	}
}
