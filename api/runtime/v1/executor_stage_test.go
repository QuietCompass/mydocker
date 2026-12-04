package v1

import "testing"

// TestExecutorStageResponseVocabulary accepts only the three published newborn
// checkpoints through both response validators, without admitting arbitrary stages.
func TestExecutorStageResponseVocabulary(t *testing.T) {
	for _, stage := range []string{"executor_newborn", "executor_namespaces", "executor_namespace_pin"} {
		t.Run(stage, func(t *testing.T) {
			op := validResponseOperation("operation-executor", "create", "container", "container-one")
			op.State = "running"
			op.Stage = stage
			op.Result = "pending"
			event := validResponseEvent(1)
			event.Stage = stage
			event.Result = "pending"
			if err := (OperationResponse{Operation: op}).Validate(); err != nil {
				t.Fatal(err)
			}
			if err := event.Validate(); err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{stage + "_unknown", " " + stage, stage + " ", "Executor" + stage[len("executor"):]} {
				op.Stage = bad
				event.Stage = bad
				if err := (OperationResponse{Operation: op}).Validate(); err == nil {
					t.Fatalf("accepted operation stage %q", bad)
				}
				if err := event.Validate(); err == nil {
					t.Fatalf("accepted event stage %q", bad)
				}
			}
		})
	}
}
