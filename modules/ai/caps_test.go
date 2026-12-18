package ai

import "testing"

// A cut answer is asked again with twice the limit, up to a ceiling that depends on how the profile is called: a streamed provider
// (the OpenAI style) can take a long answer, a reasoning model's thinking included; a non-streamed one keeps the lower ceiling.
func TestTheRetryCeilingFollowsHowTheProfileIsCalled(t *testing.T) {
	cases := []struct {
		p    Profile
		n    int
		want int
	}{
		{Profile{Kind: "openai"}, 12000, 24000},
		{Profile{Kind: "custom", APIStyle: "openai"}, 16000, 32000},
		{Profile{Kind: "openai-compatible"}, 32000, 32000},
		{Profile{Kind: "anthropic"}, 12000, 16000},
		{Profile{Kind: "gemini"}, 16000, 16000},
		{Profile{Kind: "custom", APIStyle: "anthropic"}, 6000, 12000},
	}
	for _, c := range cases {
		if got := retryLimit(c.n, answerCeiling(c.p)); got != c.want {
			t.Errorf("%s/%s from %d: %d, want %d", c.p.Kind, c.p.APIStyle, c.n, got, c.want)
		}
	}
}
