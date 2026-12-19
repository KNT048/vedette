package ai_test

import (
	"strconv"
	"sync/atomic"

	"github.com/knt048/vedette/modules/ai"
)

// askN numbers the questions the tests name, so every background call a test makes is a new question unless it says otherwise.
var askN atomic.Int64

func freshAsk(kind ai.AskKind) *ai.AskQuery {
	n := strconv.FormatInt(askN.Add(1), 10)
	return &ai.AskQuery{Asked: ai.Asked{Kind: kind, Item: "test-" + n, Print: "print-" + n}, Have: true}
}

// sysAsk is a new question for a background RunJob of a test.
func sysAsk() []ai.AskQuery { return []ai.AskQuery{*freshAsk(ai.AskSoftware)} }

// withAsk is req as a new research question.
func withAsk(req ai.ResearchRequest) ai.ResearchRequest {
	req.Ask = freshAsk(ai.AskResearch)
	return req
}

func askItems(items []ai.IdentifyItem) []ai.IdentifyItem {
	for i := range items {
		items[i].Ask = freshAsk(ai.AskSoftware)
	}
	return items
}

func askDevices(items []ai.DeviceTextItem) []ai.DeviceTextItem {
	for i := range items {
		items[i].Ask = freshAsk(ai.AskDeviceText)
	}
	return items
}
