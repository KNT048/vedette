package logs

import "time"

// Names of the events that carry a story to notify and an answer back.
const (
	// EventStoryChanged is the state of a story of medium or higher after it changed. It is relayed at least once and may be handed again;
	// the newest rev is the newest state.
	EventStoryChanged = "logs.story.changed"
	// EventIncidentAnswered is notify's: a person answered the question of an incident, or the incident of a story was closed.
	EventIncidentAnswered = "notify.incident.answered"
)

// StoryEvent is the data of logs.story.changed: the whole state, never what changed. Texts are plain and cut to what notify takes.
type StoryEvent struct {
	Story string `json:"story"` // "st-…"
	Rev   int64  `json:"rev"`
	Kind  string `json:"kind"`           // story.KindActor, KindDoor, KindInside, KindLearned
	Level string `json:"level"`          // medium | high | critical
	Rose  string `json:"rose,omitempty"` // the level it reached for the first time with this state
	Title string `json:"title"`
	What  string `json:"what"`
	// Action is what to do now, at most three lines.
	Action  string `json:"action"`
	Account string `json:"account,omitempty"`
	Address string `json:"address,omitempty"`
	Link    string `json:"link"` // the Logs page with the steps of the story
	First   string `json:"first"`
	Last    string `json:"last"`
	Weighty string `json:"weighty,omitempty"` // the time of the last step of medium or higher
	Once    bool   `json:"once,omitempty"`
	// Devices are the devices the story touched, in the order they joined: at most 20, MoreDevices the others.
	Devices     []DeviceInfo   `json:"devices"`
	MoreDevices int            `json:"more_devices,omitempty"`
	Steps       []StoryStep    `json:"steps"` // at most 40, in order; MoreSteps the others
	MoreSteps   int            `json:"more_steps,omitempty"`
	Question    *StoryQuestion `json:"question,omitempty"` // the open question; none: nothing to ask, or it was answered
}

// StoryStep is one step of a story.
type StoryStep struct {
	Key   string `json:"key"`
	At    string `json:"at"`
	Until string `json:"until,omitempty"`
	// News is when what is new in the step was told, when that is later than At: a finding on an older line, an event that waited.
	News    string `json:"news,omitempty"`
	N       int    `json:"n"`
	Type    string `json:"type"`
	Level   string `json:"level,omitempty"` // "" for a step that is only how the rest came about
	Text    string `json:"text"`
	Detail  string `json:"detail,omitempty"` // what exactly was done, as the device wrote it: a stranger's text, plain and on one line
	Account string `json:"account,omitempty"`
	Address string `json:"address,omitempty"`
	// SourceID and Source are the log source; Line and LineAt name the stored line that shows the step (lineRef; "" when it was not saved).
	SourceID string `json:"source_id,omitempty"`
	Source   string `json:"source,omitempty"`
	Line     string `json:"line,omitempty"`
	LineAt   string `json:"line_at,omitempty"`
	// Activity is the row of the diary a person can say "This was not us" about: set for each address of a learned source (KindLearned).
	Activity string `json:"activity,omitempty"`
	Tell     bool   `json:"tell,omitempty"`
}

// StoryQuestion is what a story asks.
type StoryQuestion struct {
	Kind     string `json:"kind"` // signin | scan | learned | noticed
	Account  string `json:"account,omitempty"`
	Address  string `json:"address,omitempty"`
	SourceID string `json:"source_id,omitempty"`
	Source   string `json:"source,omitempty"`
	Class    string `json:"class,omitempty"`
	What     string `json:"what,omitempty"` // noticed: what the AI thinks it is
	// Level is the level of the story that the person is shown with a noticed question: a yes covers that level and lower.
	Level string `json:"level,omitempty"`
	// IfNot are the things to do once the person answered no, one a line: whoever takes the answer says what the story will say.
	IfNot string `json:"if_not,omitempty"`
}

// AnswerEvent is the data of notify.incident.answered.
type AnswerEvent struct {
	Incident string `json:"incident"`
	Story    string `json:"story"`
	Answer   string `json:"answer"`             // yes | no | closed
	Remember string `json:"remember,omitempty"` // with yes: address | account
	By       string `json:"by"`
	At       string `json:"at"` // when; an incident that was opened again can be closed again
	// Question is the question that was answered, as the incident showed it; empty when it asked none.
	Question StoryQuestion `json:"question"`
}

// KnownKeep is how long a sign-in a person said is theirs is not asked about again.
const KnownKeep = 90 * 24 * time.Hour
