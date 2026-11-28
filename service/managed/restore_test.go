package managed

import (
	"bytes"
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/safing/portmaster/mgmt/server"
)

func TestServerRestore(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	_, err := e.m.Enroll(ctx, e.enrollReq())
	if err != nil {
		t.Fatal(err)
	}

	// Backup while the server runs, restore on a "new host".
	var buf bytes.Buffer
	_, err = server.Backup(e.srv.Dir, &buf, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Changes after the backup: the computer is ahead of the backup.
	for _, v := range []int{55, 56, 57} {
		err = e.srv.Store.SetGroupPolicy("office", map[string]any{keyAskTimeout: v}, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "restored")
	_, err = server.Restore(&buf, dir)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := server.Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restored.Store.Close() })
	ts := httptest.NewUnstartedServer(restored.Handler())
	ts.TLS = restored.TLSConfig()
	ts.StartTLS()
	t.Cleanup(ts.Close)
	e.ts.Close()

	// The computer reaches the new host under the same name; here the
	// port differs, so the URL is changed in its state.
	st, err := e.m.dir.loadState()
	if err != nil {
		t.Fatal(err)
	}
	st.Server = ts.URL
	err = e.m.dir.saveState(st)
	if err != nil {
		t.Fatal(err)
	}
	// The first pull refuses the older version; its report moves the
	// sequence of the restored server above, the next pull applies.
	err = e.m.pull(ctx)
	if err == nil {
		t.Fatal("policy of the older backup applied without a higher version")
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatalf("second pull from the restored server: %v", err)
	}
	if v := e.a.effectiveValue(keyAskTimeout); sameValue(v, 57) {
		t.Fatal("policy of the restored server not applied")
	}
	err = restored.Store.SetGroupPolicy("office", map[string]any{keyAskTimeout: 77}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatalf("pull from the restored server: %v", err)
	}
	if v := e.a.effectiveValue(keyAskTimeout); !sameValue(v, 77) {
		t.Fatalf("policy of the restored server not applied: %v", v)
	}
	list, _ := restored.Store.Computers()
	if len(list) != 1 || list[0].LastReport.IsZero() {
		t.Fatalf("report not stored on the restored server: %+v", list)
	}
}
