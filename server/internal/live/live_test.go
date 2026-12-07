package live

import (
	"testing"
	"time"
)

func TestBrowserDepartureCannotEndPendingRecording(t *testing.T) {
	now := time.Now()
	v := &view{id: "leave-while-starting", viewer: "officer", polled: now.Add(-viewerGone), recordingPending: true}
	state.mu.Lock()
	state.views[v.id] = v
	state.mu.Unlock()
	t.Cleanup(func() {
		state.mu.Lock()
		delete(state.views, v.id)
		state.mu.Unlock()
	})
	if !v.followed(now) {
		t.Fatal("a recording being started must keep its viewing alive")
	}
	if _, claimed := claim(v.id, v.viewer, true); claimed {
		t.Fatal("browser departure claimed a recording being started")
	}
	if _, claimed := claim(v.id, v.viewer, false); !claimed {
		t.Fatal("explicit stop could not claim a recording being started")
	}
}
