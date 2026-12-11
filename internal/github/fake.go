package github

import (
	"context"
	"fmt"
	"sync"

	"github.com/actions/scaleset"
)

// Fake is an in-memory scale set service for manager tests. Tests push
// messages; the fake records acquisitions, JIT configs, and removals.
type Fake struct {
	mu        sync.Mutex
	nextID    int64
	scaleSets map[string]int
	labels    map[string][]string
	Runners   map[int64]string // registered runner id -> name
	Removed   []int64
	Acquired  []int64
	JITs      []string // runner names that received a JIT config
	queue     chan *Message
	stats     Statistics
	// feeds give named scale sets their own messages and statistics;
	// every other scale set shares queue and stats.
	feeds map[string]*feed
	// FailJIT makes the next GenerateJIT fail.
	FailJIT     error
	removeError error
	busyRunners map[int64]error
	closed      bool
}

// NewFake returns an empty fake.
func NewFake() *Fake {
	return &Fake{scaleSets: map[string]int{}, labels: map[string][]string{}, Runners: map[int64]string{}, busyRunners: map[int64]error{}, queue: make(chan *Message, 64)}
}

// feed is one scale set's own message queue, statistics, and call counts.
type feed struct {
	queue       chan *Message
	stats       Statistics
	polls, acks int
}

// feed returns the named scale set's own feed, creating it on first use.
// The caller holds f.mu.
func (f *Fake) feed(scaleSet string) *feed {
	if f.feeds == nil {
		f.feeds = map[string]*feed{}
	}
	fd, ok := f.feeds[scaleSet]
	if !ok {
		fd = &feed{queue: make(chan *Message, 64)}
		f.feeds[scaleSet] = fd
	}
	return fd
}

// PushTo queues a message for the named scale set's session only. Create
// each feed before its session opens; Statistics default as in Push.
func (f *Fake) PushTo(scaleSet string, m *Message) {
	f.mu.Lock()
	fd := f.feed(scaleSet)
	if m.Statistics == nil {
		s := fd.stats
		m.Statistics = &s
	} else {
		fd.stats = *m.Statistics
	}
	f.mu.Unlock()
	fd.queue <- m
}

// SetStatisticsFor sets what the named scale set's idle polls report.
func (f *Fake) SetStatisticsFor(scaleSet string, s Statistics) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.feed(scaleSet).stats = s
}

// Polls counts the named scale set's started polls.
func (f *Fake) Polls(scaleSet string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.feed(scaleSet).polls
}

// Acks counts the named scale set's acknowledged messages.
func (f *Fake) Acks(scaleSet string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.feed(scaleSet).acks
}

// Push queues a message for the next Poll. Statistics default to the fake's
// current counts when the message carries none.
func (f *Fake) Push(m *Message) {
	f.mu.Lock()
	if m.Statistics == nil {
		s := f.stats
		m.Statistics = &s
	} else {
		f.stats = *m.Statistics
	}
	f.mu.Unlock()
	f.queue <- m
}

// SetStatistics sets what idle polls report.
func (f *Fake) SetStatistics(s Statistics) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stats = s
}

// Ensure implements ScaleSets. Like GitHub, labels are fixed at creation.
func (f *Fake) Ensure(_ context.Context, name, _ string, labels []string) (ScaleSet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.scaleSets[name]
	if !ok {
		id = len(f.scaleSets) + 100
		f.scaleSets[name] = id
		f.labels[name] = append([]string(nil), labels...)
	}
	return ScaleSet{ID: id, Labels: append([]string(nil), f.labels[name]...)}, nil
}

// ScaleSetLabels returns the labels a scale set was created with.
func (f *Fake) ScaleSetLabels(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.labels[name]...)
}

// Open implements ScaleSets.
func (f *Fake) Open(_ context.Context, id int, _ string) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name, ssID := range f.scaleSets {
		if ssID == id {
			return &fakeSession{f: f, scaleSet: name}, nil
		}
	}
	return &fakeSession{f: f}, nil
}

// GenerateJIT implements ScaleSets.
func (f *Fake) GenerateJIT(_ context.Context, _ int, runnerName, _ string) (JITConfig, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.FailJIT != nil {
		err := f.FailJIT
		f.FailJIT = nil
		return JITConfig{}, err
	}
	f.nextID++
	f.Runners[f.nextID] = runnerName
	f.JITs = append(f.JITs, runnerName)
	return JITConfig{RunnerID: f.nextID, RunnerName: runnerName, Encoded: []byte(fmt.Sprintf("jit-for-%s-%d", runnerName, f.nextID))}, nil
}

// RemoveRunner implements ScaleSets.
func (f *Fake) RemoveRunner(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removeError != nil {
		return f.removeError
	}
	if err := f.busyRunners[id]; err != nil {
		return err
	}
	delete(f.Runners, id)
	f.Removed = append(f.Removed, id)
	return nil
}

// SetRemoveError makes removals fail until cleared, for cleanup retry tests.
func (f *Fake) SetRemoveError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeError = err
}

// RunnerByName implements ScaleSets.
func (f *Fake) RunnerByName(_ context.Context, name string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, n := range f.Runners {
		if n == name {
			return id, nil
		}
	}
	return 0, nil
}

// AcquiredIDs returns the request IDs acquired so far.
func (f *Fake) AcquiredIDs() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.Acquired...)
}

// JITNames returns the runner names that received a JIT config so far.
func (f *Fake) JITNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.JITs...)
}

// Registered reports whether a runner name is still registered.
func (f *Fake) Registered(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.Runners {
		if n == name {
			return true
		}
	}
	return false
}

// Closed reports whether the last session was closed.
func (f *Fake) Closed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

type fakeSession struct {
	f        *Fake
	scaleSet string
}

// own returns the session's own feed, or nil when it shares the default.
// The caller holds f.mu.
func (s *fakeSession) own() *feed {
	return s.f.feeds[s.scaleSet]
}

func (s *fakeSession) Poll(ctx context.Context, _, _ int) (*Message, error) {
	s.f.mu.Lock()
	queue := s.f.queue
	if fd := s.own(); fd != nil {
		fd.polls++
		queue = fd.queue
	}
	s.f.mu.Unlock()
	select {
	case m := <-queue:
		return m, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *fakeSession) Ack(context.Context, int) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if fd := s.own(); fd != nil {
		fd.acks++
	}
	return nil
}

func (s *fakeSession) Acquire(_ context.Context, ids []int64) ([]int64, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.f.Acquired = append(s.f.Acquired, ids...)
	return ids, nil
}

func (s *fakeSession) Statistics() *Statistics {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	st := s.f.stats
	if fd := s.own(); fd != nil {
		st = fd.stats
	}
	return &st
}

func (s *fakeSession) Close(context.Context) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.f.closed = true
	return nil
}

// JobAvailable builds a JobAvailable message body for tests.
func JobAvailable(requestID int64, repo string) *scaleset.JobAvailable {
	j := &scaleset.JobAvailable{}
	j.MessageType = scaleset.MessageTypeJobAvailable
	j.RunnerRequestID = requestID
	j.RepositoryName = repo
	j.OwnerName = "example-org"
	j.JobDisplayName = "macOS aarch64"
	return j
}

// JobStarted builds a JobStarted message body for tests.
func JobStarted(requestID int64, runnerName string) *scaleset.JobStarted {
	j := &scaleset.JobStarted{RunnerName: runnerName}
	j.MessageType = scaleset.MessageTypeJobStarted
	j.RunnerRequestID = requestID
	j.WorkflowRunID = requestID * 1000
	return j
}

// JobAssigned builds a JobAssigned message body for tests; its run ID is
// requestID*1000, matching JobStarted.
func JobAssigned(requestID int64) *scaleset.JobAssigned {
	j := &scaleset.JobAssigned{}
	j.MessageType = scaleset.MessageTypeJobAssigned
	j.RunnerRequestID = requestID
	j.WorkflowRunID = requestID * 1000
	return j
}

// JobCompleted builds a JobCompleted message body for tests.
func JobCompleted(requestID int64, runnerName, result string) *scaleset.JobCompleted {
	j := &scaleset.JobCompleted{RunnerName: runnerName, Result: result}
	j.MessageType = scaleset.MessageTypeJobCompleted
	j.RunnerRequestID = requestID
	return j
}

// Check implements JITRunners.
func (f *Fake) Check(context.Context, string) error { return nil }

// GenerateRunnerJIT implements JITRunners.
func (f *Fake) GenerateRunnerJIT(ctx context.Context, name, _ string, _ []string, work string) (JITConfig, error) {
	return f.GenerateJIT(ctx, 0, name, work)
}

// SetRunnerRemoveError makes one registration remain busy until cleared.
func (f *Fake) SetRunnerRemoveError(id int64, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.busyRunners[id] = err
}
