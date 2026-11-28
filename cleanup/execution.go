package cleanup

import (
	"context"
	"errors"
	"fmt"
)

func (e *Engine) runRound(ctx context.Context, preview Preview, job Job, manifest Manifest, batchSize int) (ExecutionResult, error) {
	if job.PreviewID != preview.ID {
		return ExecutionResult{}, errors.New("job and preview do not match")
	}
	if job.NextIndex < 0 || job.NextIndex > len(preview.Items) {
		return ExecutionResult{}, errors.New("job cursor is invalid")
	}

	currentPermissions, err := e.permissions.ListPermissions(ctx)
	if err != nil {
		return ExecutionResult{}, err
	}
	byID := make(map[string]Permission, len(currentPermissions))
	for _, permission := range currentPermissions {
		byID[permission.ID] = permission
	}
	changeIndexes := make(map[string]int, len(manifest.Changes))
	for index := range manifest.Changes {
		changeIndexes[manifest.Changes[index].PermissionID] = index
	}

	round := Round{
		Number:      len(job.Rounds) + 1,
		Status:      RoundPartial,
		StartedAt:   e.now(),
		CursorStart: job.NextIndex,
		CursorEnd:   job.NextIndex,
	}
	job.Status = JobRunning
	job.LastFailure = ""

	for job.NextIndex < len(preview.Items) && round.Applied < batchSize {
		item := preview.Items[job.NextIndex]
		if item.Action == ActionNone {
			job.NextIndex++
			round.CursorEnd = job.NextIndex
			continue
		}
		if item.Action != ActionDeletePermission && item.Action != ActionMovePermission {
			return ExecutionResult{}, fmt.Errorf("permission %s has unsupported action %q", item.PermissionID, item.Action)
		}

		change, index, found := findChange(manifest.Changes, changeIndexes, item)
		if !found {
			manifest.Changes = append(manifest.Changes, Change{
				PermissionID: item.PermissionID,
				UserID:       item.UserID,
				Category:     item.Category,
				Action:       item.Action,
				Kind:         item.Kind,
				OldPath:      item.OldPath,
				NewPath:      item.NewPath,
				Status:       ChangePending,
			})
			index = len(manifest.Changes) - 1
			changeIndexes[item.PermissionID] = index
			change = &manifest.Changes[index]
		}
		change.Attempts++

		if applyErr := e.applyItem(ctx, item, byID); applyErr != nil {
			change.Status = ChangeFailed
			change.LastError = applyErr.Error()
			round.Failed++
			round.Status = RoundFailed
			round.Failure = applyErr.Error()
			round.CursorEnd = job.NextIndex
			round.FinishedAt = e.now()
			job.Status = JobFailed
			job.LastFailure = applyErr.Error()
			job.Rounds = append(job.Rounds, round)
			job.UpdatedAt = round.FinishedAt
			manifest.UpdatedAt = round.FinishedAt
			if err := e.saveCheckpoint(job, manifest); err != nil {
				return ExecutionResult{}, err
			}
			return ExecutionResult{Job: job, Manifest: manifest}, nil
		}

		appliedAt := e.now()
		change.Status = ChangeApplied
		change.LastError = ""
		change.AppliedAt = &appliedAt
		round.Applied++
		job.NextIndex++
		round.CursorEnd = job.NextIndex
		job.UpdatedAt = appliedAt
		manifest.UpdatedAt = appliedAt
		if err := e.saveCheckpoint(job, manifest); err != nil {
			return ExecutionResult{}, err
		}
	}

	round.FinishedAt = e.now()
	job.UpdatedAt = round.FinishedAt
	manifest.UpdatedAt = round.FinishedAt
	switch {
	case job.NextIndex >= len(preview.Items):
		job.Status = JobCompleted
		round.Status = RoundCompleted
	case round.Applied >= batchSize:
		job.Status = JobPartial
		round.Status = RoundPartial
	default:
		job.Status = JobPartial
		round.Status = RoundPartial
	}
	job.Rounds = append(job.Rounds, round)
	if err := e.saveCheckpoint(job, manifest); err != nil {
		return ExecutionResult{}, err
	}
	return ExecutionResult{Job: job, Manifest: manifest}, nil
}

func findChange(changes []Change, indexes map[string]int, item PreviewItem) (*Change, int, bool) {
	index, ok := indexes[item.PermissionID]
	if !ok || index < 0 || index >= len(changes) {
		return nil, 0, false
	}
	return &changes[index], index, true
}

func (e *Engine) applyItem(ctx context.Context, item PreviewItem, current map[string]Permission) error {
	permission, exists := current[item.PermissionID]
	switch item.Action {
	case ActionDeletePermission:
		if !exists {
			// A resumed delete is a no-op once the permission is gone.
			return nil
		}
		if permission.Path != item.OldPath {
			return fmt.Errorf("%w: permission %s moved from %q to %q", ErrPermissionChanged, item.PermissionID, item.OldPath, permission.Path)
		}
		if err := e.permissions.DeletePermission(ctx, item.PermissionID); err != nil {
			return fmt.Errorf("delete permission %s: %w", item.PermissionID, err)
		}
		delete(current, item.PermissionID)
		return nil

	case ActionMovePermission:
		if item.NewPath == "" {
			return fmt.Errorf("permission %s has no destination path", item.PermissionID)
		}
		if !exists {
			return fmt.Errorf("%w: permission %s", ErrPermissionNotFound, item.PermissionID)
		}
		if permission.Path == item.NewPath {
			// A resumed move is a no-op once the new path is stored.
			return nil
		}
		if permission.Path != item.OldPath {
			return fmt.Errorf("%w: permission %s moved from %q to %q", ErrPermissionChanged, item.PermissionID, item.OldPath, permission.Path)
		}
		if err := e.permissions.MovePermission(ctx, item.PermissionID, item.NewPath); err != nil {
			return fmt.Errorf("move permission %s: %w", item.PermissionID, err)
		}
		permission.Path = item.NewPath
		current[item.PermissionID] = permission
		return nil

	default:
		return fmt.Errorf("unsupported action %q", item.Action)
	}
}

func (e *Engine) saveCheckpoint(job Job, manifest Manifest) error {
	job.UpdatedAt = e.now()
	manifest.UpdatedAt = job.UpdatedAt
	if err := e.state.SaveManifest(manifest); err != nil {
		return fmt.Errorf("save manifest checkpoint: %w", err)
	}
	if err := e.state.SaveJob(job); err != nil {
		return fmt.Errorf("save job checkpoint: %w", err)
	}
	return nil
}
