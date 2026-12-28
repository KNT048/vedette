package ai

import (
	"context"

	"github.com/knt048/vedette/core/api/oas"
)

// AiGetAiLogsTest implements GET /ai/logs/test (viewer): the test of the models that would watch the logs.
func (h *AIHandlers) AiGetAiLogsTest(ctx context.Context) (*oas.AiGetAiLogsTestOK, error) {
	v, err := h.svc.LogModelTests(ctx)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiGetAiLogsTestOK](struct {
		Profiles map[string]LogModelTest `json:"profiles"`
	}{v})
}

// AiPostAiLogsTestProfile implements POST /ai/logs/test/{profile} (admin): test this model again.
func (h *AIHandlers) AiPostAiLogsTestProfile(ctx context.Context, params oas.AiPostAiLogsTestProfileParams) (*oas.AiPostAiLogsTestProfileOK, error) {
	who, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.TestLogModel(ctx, who, params.Profile)
	if err != nil {
		return nil, err
	}
	return convert[oas.AiPostAiLogsTestProfileOK](v)
}
