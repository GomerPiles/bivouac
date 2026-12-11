package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

// age sets an object's last use, which eviction reads from its file.
func age(t *testing.T, s *Store, key string, ago time.Duration) {
	t.Helper()
	at := time.Now().Add(-ago)
	if err := os.Chtimes(s.path(identity(key)), at, at); err != nil {
		t.Fatal(err)
	}
}

func present(s *Store, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.entries[identity(key)]
	return ok
}

// save stores an object the way upload storage does: committed, never read.
func save(t *testing.T, s *Store, key, text string) {
	t.Helper()
	st := s.newStage()
	if err := st.grow(int64(len(text))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.commit(context.Background(), key, fill(text)); err != nil {
		t.Fatal(err)
	}
}

func TestStoreKeepsReusedObjectsThroughUnreadSaves(t *testing.T) {
	s, err := Open(t.TempDir(), 30, 10, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	readObject(t, s, "hot", 10, fill(strings.Repeat("h", 10)))
	for range 4 {
		readObject(t, s, "hot", 10, fill("wrong"))
	}
	age(t, s, "hot", 3*time.Hour)
	// A burst of saves nobody restores, each newer than the last read of hot.
	for i, key := range []string{"save-1", "save-2", "save-3", "save-4"} {
		save(t, s, key, strings.Repeat("s", 10))
		age(t, s, key, 2*time.Hour-time.Duration(i)*time.Minute)
	}
	if !present(s, "hot") {
		t.Fatal("a reused object was evicted for saves never read")
	}
	if present(s, "save-1") || present(s, "save-2") {
		t.Fatal("older unread saves survived")
	}
	d := s.Diagnostics()
	if d.Evictions != 2 || d.EvictedUnread != 2 || d.EvictedUnreadBytes != 20 {
		t.Fatalf("unread evictions not counted: %+v", d)
	}
}

func TestStoreEvictsRecentObjectsLast(t *testing.T) {
	s, err := Open(t.TempDir(), 20, 10, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	readObject(t, s, "popular", 10, fill(strings.Repeat("p", 10)))
	for range 3 {
		readObject(t, s, "popular", 10, fill("wrong"))
	}
	age(t, s, "popular", 2*time.Hour)
	// A fresh save waiting for the rest of its workflow run.
	save(t, s, "fresh", strings.Repeat("f", 10))
	age(t, s, "fresh", 10*time.Minute)
	readObject(t, s, "new", 10, fill(strings.Repeat("n", 10)))
	if present(s, "popular") || !present(s, "fresh") {
		t.Fatal("a recent object was evicted before an older one")
	}
	// Only recent objects remain: they leave in last-use order.
	age(t, s, "new", 5*time.Minute)
	readObject(t, s, "newer", 10, fill(strings.Repeat("m", 10)))
	if present(s, "fresh") || !present(s, "new") {
		t.Fatal("recent objects were not evicted by last use")
	}
}

func TestStoreAgesOutObjectsThatStopBeingRead(t *testing.T) {
	s, err := Open(t.TempDir(), 20, 10, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	readObject(t, s, "old-favorite", 10, fill(strings.Repeat("o", 10)))
	readObject(t, s, "old-favorite", 10, fill("wrong"))
	age(t, s, "old-favorite", 48*time.Hour)
	// Each round evicts the round before it and raises the floor, until new
	// objects outrank the old favorite that nobody reads any more.
	for i := range 6 {
		key := "round-" + string(rune('a'+i))
		readObject(t, s, key, 10, fill(strings.Repeat("r", 10)))
		age(t, s, key, 2*time.Hour)
	}
	if present(s, "old-favorite") {
		t.Fatal("an object no longer read never aged out")
	}
	s.mu.Lock()
	floor := s.floor
	s.mu.Unlock()
	if floor <= 2*value(10) {
		t.Fatalf("floor did not rise: %v", floor)
	}
}

func TestStorePrefersEvictingLargeObjects(t *testing.T) {
	s, err := Open(t.TempDir(), 96<<20, 60<<20, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	small := strings.Repeat("s", 1<<20)
	large := strings.Repeat("l", 48<<20)
	readObject(t, s, "small", int64(len(small)), fill(small))
	readObject(t, s, "large", int64(len(large)), fill(large))
	age(t, s, "small", 3*time.Hour) // Older, and read as often.
	age(t, s, "large", 2*time.Hour)
	readObject(t, s, "next", int64(len(large)), fill(large))
	if !present(s, "small") || present(s, "large") {
		t.Fatal("a small object was evicted before a large one read as often")
	}
}

func TestStoreRanksPersistAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 30, 10, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	readObject(t, s, "kept", 10, fill(strings.Repeat("k", 10)))
	readObject(t, s, "kept", 10, fill("wrong"))
	save(t, s, "unread", strings.Repeat("u", 10))
	s, err = Open(dir, 30, 10, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	kept, unread, floor := s.entries[identity("kept")], s.entries[identity("unread")], s.floor
	s.mu.Unlock()
	if kept.Reads != 2 || unread.Reads != 0 || kept.Priority <= unread.Priority || floor != unread.Priority {
		t.Fatalf("ranks lost across restart: %+v %+v floor %v", kept, unread, floor)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasPrefix(f.Name(), "fill-") {
			t.Fatal("descriptor update left a temporary file")
		}
	}
}

func TestStoreUnrankedDescriptorsStartAsOneSave(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 30, 10, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	readObject(t, s, "legacy", 4, fill("aaaa"))
	sum := sha256.Sum256([]byte("aaaa"))
	if err = os.WriteFile(s.path(identity("legacy"))+".json", []byte(`{"size":4,"digest":"`+hex.EncodeToString(sum[:])+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, 30, 10, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.entries[identity("legacy")]; got.Priority != value(4) || got.Reads != 0 {
		t.Fatalf("legacy descriptor not ranked: %+v", got)
	}
	if !readObject(t, s, "legacy", 4, fill("wrong")) {
		t.Fatal("legacy object lost")
	}
}

func TestStoreRefusesContentThatDoesNotMatchItsDigest(t *testing.T) {
	s, err := Open(t.TempDir(), 30, 10, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("good"))
	want := hex.EncodeToString(sum[:])
	if _, _, err = s.get(context.Background(), "blob", 4, want, fill("evil")); err == nil {
		t.Fatal("mismatched content was stored")
	}
	if reason, _ := failureDetails(err); reason != "digest_mismatch" {
		t.Fatalf("unexpected failure %q", reason)
	}
	if n, used, reserved := s.Stats(); n != 0 || used != 0 || reserved != 0 {
		t.Fatalf("failed fill left state: %d %d %d", n, used, reserved)
	}
	f, hit, err := s.get(context.Background(), "blob", 4, want, fill("good"))
	if err != nil || hit {
		t.Fatal(err, hit)
	}
	data, _ := io.ReadAll(f)
	_ = f.Close()
	if string(data) != "good" {
		t.Fatal("wrong content")
	}
}
