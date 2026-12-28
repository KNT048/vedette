package ai

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/ai/provider"
)

func TestRunLimitsAreByJob(t *testing.T) {
	t.Parallel()
	for job, want := range map[Job]loopLimits{
		JobLogDigest:      {10, 6, 4, 24 << 10, 96 << 10, 120_000, 4 * time.Minute},
		JobLogInvestigate: {16, 10, 4, 24 << 10, 144 << 10, 200_000, 5 * time.Minute},
		JobAskMyData:      {12, 6, 4, 16 << 10, 64 << 10, 80_000, 2 * time.Minute},
	} {
		if got := limitsOf(job); got != want {
			t.Errorf("%s: %+v, want %+v", job, got, want)
		}
	}
}

func TestALogJobOnAModelInsideTheNetworkGetsMoreTime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		job          Job
		internal     bool
		run, request time.Duration
	}{
		{JobLogDigest, true, 20 * time.Minute, 8 * time.Minute},
		{JobLogInvestigate, true, 20 * time.Minute, 8 * time.Minute},
		{JobLogDigest, false, 4 * time.Minute, 0},
		{JobAskMyData, true, 2 * time.Minute, 0}, // a person waits for it
	} {
		where := LocationCloud
		if tc.internal {
			where = LocationInternal
		}
		if run, req := runTime(tc.job, tc.internal), callFloor(tc.job, Profile{Location: where}); run != tc.run || req != tc.request {
			t.Errorf("%s internal=%v: run %v request %v", tc.job, tc.internal, run, req)
		}
	}
}

func TestAPromptIsCutWhenFarLessWasReadThanSent(t *testing.T) {
	t.Parallel()
	sent := func(n int) provider.Request {
		return provider.Request{System: strings.Repeat("s", n/4), Messages: []provider.Message{
			{Role: provider.RoleUser, Text: strings.Repeat("é", n/4)}, // characters, not bytes
			{Role: provider.RoleAssistant, Text: strings.Repeat("a", n/8), Raw: []byte(`["` + strings.Repeat("x", 90_000) + `"]`), ToolCalls: []provider.ToolCall{{Arguments: []byte(strings.Repeat("c", n/8))}}},
			{Role: provider.RoleTool, ToolResults: []provider.ToolResult{{Content: strings.Repeat("r", n/4)}}},
		}}
	}
	for _, tc := range []struct {
		chars, in int
		cut       bool
	}{
		{48_000, 4_000, true}, // a model with a window of 4k read a tenth of it
		{48_000, 7_999, true},
		{48_000, 8_000, false},
		{48_000, 16_000, false},
		{48_000, 0, false}, // a provider that reports nothing
		{4_000, 14, false}, // too small for any server to cut
	} {
		if got := (JobSpec{}).promptCut(sent(tc.chars), tc.in); got != tc.cut {
			t.Errorf("%d characters, %d tokens read: cut = %v", tc.chars, tc.in, got)
		}
	}
}

func TestAPromptCutIsItsOwnError(t *testing.T) {
	t.Parallel()
	err := errPromptCut()
	e, ok := apierr.As(err)
	if !errors.Is(err, ErrPromptCut) || !ok || !strings.HasPrefix(e.Message, "This model reads too little at once (at least 32,000 tokens are needed)") {
		t.Fatalf("%v", err)
	}
}

func TestNotesOfALogJobKeepTheNewestThatFit(t *testing.T) {
	t.Parallel()
	mc := memCall{ids: []string{"a", "b", "c"}, block: Untrusted(SourceMemory, "notes", "- "+strings.Repeat("a", 98)+"\n- "+strings.Repeat("b", 98)+"\n- "+strings.Repeat("c", 98))}
	got := mc.capped(205)
	if strings.Join(got.ids, ",") != "b,c" || len(got.block.Text) != 201 || !strings.HasPrefix(got.block.Text, "- bbb") {
		t.Fatalf("%v %d", got.ids, len(got.block.Text))
	}
	if all := mc.capped(2000); len(all.ids) != 3 || all.block.Text != mc.block.Text {
		t.Fatalf("%v", all.ids)
	}
	if none := mc.capped(50); len(none.ids) != 0 || none.block.Text != "" {
		t.Fatalf("%v %q", none.ids, none.block.Text)
	}
}
