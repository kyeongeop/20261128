package cleanup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

type UserProvider interface {
	LoadUsers(context.Context) ([]User, error)
}

type ResourceProvider interface {
	LoadResources(context.Context) ([]Resource, error)
}

// StateStore persists previews, jobs, and manifests so execution survives a
// process restart and can resume after a failed round.
type StateStore interface {
	SavePreview(Preview) error
	LoadPreview(string) (Preview, error)
	SaveJob(Job) error
	LoadJob(string) (Job, error)
	SaveManifest(Manifest) error
	LoadManifest(string) (Manifest, error)
}

// EngineConfig supplies the filesystem root and persistence boundaries.
type EngineConfig struct {
	Root        string
	Permissions PermissionStore
	Users       UserProvider
	Resources   ResourceProvider
	State       StateStore
	Now         func() time.Time
	NewID       func() string
}

// Engine coordinates previews and resumable executions.
type Engine struct {
	root        string
	permissions PermissionStore
	users       UserProvider
	resources   ResourceProvider
	state       StateStore
	now         func() time.Time
	newID       func() string
	mu          sync.Mutex
}

func NewEngine(config EngineConfig) (*Engine, error) {
	if config.Root == "" {
		return nil, errors.New("root is required")
	}
	if config.Permissions == nil {
		return nil, errors.New("permission store is required")
	}
	if config.Users == nil {
		return nil, errors.New("user provider is required")
	}
	if config.State == nil {
		return nil, errors.New("state store is required")
	}
	if config.Now == nil {
		config.Now = func() time.Time { return time.Now().UTC() }
	}
	if config.NewID == nil {
		config.NewID = randomID
	}
	return &Engine{
		root:        config.Root,
		permissions: config.Permissions,
		users:       config.Users,
		resources:   config.Resources,
		state:       config.State,
		now:         config.Now,
		newID:       config.NewID,
	}, nil
}

// Preview evaluates the current dataset without modifying permissions.
func (e *Engine) Preview(ctx context.Context) (Preview, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return Preview{}, err
	}
	permissions, err := e.permissions.ListPermissions(ctx)
	if err != nil {
		return Preview{}, err
	}
	users, err := e.users.LoadUsers(ctx)
	if err != nil {
		return Preview{}, err
	}
	var resources []Resource
	if e.resources != nil {
		resources, err = e.resources.LoadResources(ctx)
		if err != nil {
			return Preview{}, err
		}
	}
	if err := validateDataset(permissions, users, resources); err != nil {
		return Preview{}, err
	}

	items, summary, err := inspect(inspectInput{
		root:        e.root,
		permissions: permissions,
		users:       users,
		resources:   resources,
	})
	if err != nil {
		return Preview{}, err
	}
	preview := Preview{
		ID:        "preview_" + e.newID(),
		CreatedAt: e.now(),
		Root:      e.root,
		Summary:   summary,
		Items:     items,
		Total:     len(items),
	}
	for _, item := range items {
		if item.Action != ActionNone {
			preview.Executable++
		}
	}
	if err := e.state.SavePreview(preview); err != nil {
		return Preview{}, fmt.Errorf("save preview: %w", err)
	}
	return preview, nil
}

// Execute starts a job from a reviewed preview. The first round is run
// immediately; call Resume with the returned job ID to continue a partial or
// failed job.
func (e *Engine) Execute(ctx context.Context, previewID string, options ExecuteOptions) (ExecutionResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	batchSize, err := options.normalized()
	if err != nil {
		return ExecutionResult{}, err
	}
	preview, err := e.state.LoadPreview(previewID)
	if err != nil {
		return ExecutionResult{}, err
	}
	if preview.ID == "" || preview.Total != len(preview.Items) {
		return ExecutionResult{}, errors.New("preview is incomplete")
	}

	now := e.now()
	job := Job{
		ID:         "job_" + e.newID(),
		PreviewID:  preview.ID,
		CreatedAt:  now,
		UpdatedAt:  now,
		Status:     JobRunning,
		TotalItems: preview.Total,
	}
	manifest := Manifest{
		JobID:     job.ID,
		PreviewID: preview.ID,
		CreatedAt: now,
		UpdatedAt: now,
		Changes:   plannedChanges(preview.Items),
	}
	if err := e.state.SaveManifest(manifest); err != nil {
		return ExecutionResult{}, fmt.Errorf("save initial manifest: %w", err)
	}
	if err := e.state.SaveJob(job); err != nil {
		return ExecutionResult{}, fmt.Errorf("save job: %w", err)
	}
	return e.runRound(ctx, preview, job, manifest, batchSize)
}

// GetPreview returns a previously generated, reviewed preview.
func (e *Engine) GetPreview(ctx context.Context, previewID string) (Preview, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return Preview{}, err
	}
	return e.state.LoadPreview(previewID)
}

// Resume continues a job from its persisted cursor. Completed jobs are
// idempotent and simply return their final job and manifest.
func (e *Engine) Resume(ctx context.Context, jobID string, options ExecuteOptions) (ExecutionResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	batchSize, err := options.normalized()
	if err != nil {
		return ExecutionResult{}, err
	}
	job, err := e.state.LoadJob(jobID)
	if err != nil {
		return ExecutionResult{}, err
	}
	manifest, err := e.state.LoadManifest(jobID)
	if err != nil {
		return ExecutionResult{}, err
	}
	if job.Status == JobCompleted {
		return ExecutionResult{Job: job, Manifest: manifest}, nil
	}
	preview, err := e.state.LoadPreview(job.PreviewID)
	if err != nil {
		return ExecutionResult{}, err
	}
	return e.runRound(ctx, preview, job, manifest, batchSize)
}

// GetExecution returns the durable state of an execution.
func (e *Engine) GetExecution(ctx context.Context, jobID string) (ExecutionResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return ExecutionResult{}, err
	}
	job, err := e.state.LoadJob(jobID)
	if err != nil {
		return ExecutionResult{}, err
	}
	manifest, err := e.state.LoadManifest(jobID)
	if err != nil {
		return ExecutionResult{}, err
	}
	return ExecutionResult{Job: job, Manifest: manifest}, nil
}

func plannedChanges(items []PreviewItem) []Change {
	changes := make([]Change, 0)
	for _, item := range items {
		if item.Action == ActionNone {
			continue
		}
		changes = append(changes, Change{
			PermissionID: item.PermissionID,
			UserID:       item.UserID,
			Category:     item.Category,
			Action:       item.Action,
			Kind:         item.Kind,
			OldPath:      item.OldPath,
			NewPath:      item.NewPath,
			Status:       ChangePending,
		})
	}
	return changes
}

func validateDataset(permissions []Permission, users []User, resources []Resource) error {
	permissionIDs := make(map[string]struct{}, len(permissions))
	for _, permission := range permissions {
		if permission.ID == "" {
			return errors.New("permission ID is empty")
		}
		if _, duplicate := permissionIDs[permission.ID]; duplicate {
			return fmt.Errorf("duplicate permission ID %q", permission.ID)
		}
		permissionIDs[permission.ID] = struct{}{}
	}
	userIDs := make(map[string]struct{}, len(users))
	for _, user := range users {
		if user.ID == "" {
			return errors.New("user ID is empty")
		}
		if _, duplicate := userIDs[user.ID]; duplicate {
			return fmt.Errorf("duplicate user ID %q", user.ID)
		}
		userIDs[user.ID] = struct{}{}
	}
	resourceIDs := make(map[string]struct{}, len(resources))
	for _, resource := range resources {
		if resource.ID == "" {
			return errors.New("resource ID is empty")
		}
		if _, duplicate := resourceIDs[resource.ID]; duplicate {
			return fmt.Errorf("duplicate resource ID %q", resource.ID)
		}
		resourceIDs[resource.ID] = struct{}{}
	}
	return nil
}

func randomID() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		panic(fmt.Sprintf("generate ID: %v", err))
	}
	return hex.EncodeToString(value[:])
}
