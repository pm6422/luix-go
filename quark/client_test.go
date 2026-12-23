package quark

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeQuark serves folders by id and counts calls.
type fakeQuark struct {
	mu      sync.Mutex
	folders map[string][]map[string]any
	calls   map[string]int
	handle  func(w http.ResponseWriter, r *http.Request) bool
}

func (f *fakeQuark) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[r.URL.Path]++
	if f.handle != nil && f.handle(w, r) {
		return
	}
	if strings.HasSuffix(r.URL.Path, "/file/sort") {
		items := f.folders[r.URL.Query().Get("pdir_fid")]
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"list": items}})
		return
	}
	fmt.Fprint(w, `{"code":0,"data":{}}`)
}

func newFake(t *testing.T) (*fakeQuark, *Client) {
	f := &fakeQuark{folders: map[string][]map[string]any{}, calls: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, NewClient("a=1; __puus=old", nil, WithBaseURL(srv.URL))
}

func dir(fid, name string) map[string]any {
	return map[string]any{"fid": fid, "file_name": name, "dir": true, "updated_at": 1700000000000}
}

func file(fid, name string) map[string]any {
	return map[string]any{"fid": fid, "file_name": name, "file_type": 1, "size": "12", "updated_at": 1700000000000}
}

type call struct {
	path string
	body map[string]any
}

// record keeps the bodies of all POST requests. answer may reply to a request itself; what
// it returns is the "data" of the response.
func (f *fakeQuark) record(answer func(path string, r *http.Request) (data string)) *[]call {
	calls := &[]call{}
	f.handle = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			*calls = append(*calls, call{r.URL.Path, body})
		}
		if answer != nil {
			if data := answer(r.URL.Path, r); data != "" {
				fmt.Fprintf(w, `{"code":0,"data":%s}`, data)
				return true
			}
		}
		return false
	}
	return calls
}

func TestCookieRotation(t *testing.T) {
	f, c := newFake(t)
	var saved string
	c.onRotate = func(s string) { saved = s }
	f.handle = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Add("Set-Cookie", "__puus=fresh; Path=/; HttpOnly")
		return false
	}
	if _, err := c.ListFolder(t.Context(), "0"); err != nil {
		t.Fatal(err)
	}
	if want := "a=1; __puus=fresh"; c.Cookie() != want || saved != want {
		t.Errorf("cookie %q, saved %q", c.Cookie(), saved)
	}
	// A late answer to a request sent with the previous login changes nothing.
	f.handle = func(w http.ResponseWriter, r *http.Request) bool {
		c.SetCookie("b=2")
		w.Header().Add("Set-Cookie", "__puus=late")
		return false
	}
	if _, err := c.ListFolder(t.Context(), "0"); err != nil {
		t.Fatal(err)
	}
	if c.Cookie() != "b=2" {
		t.Errorf("cookie %q", c.Cookie())
	}
}

func TestAPIErrors(t *testing.T) {
	f, c := newFake(t)
	f.handle = func(w http.ResponseWriter, r *http.Request) bool {
		fmt.Fprint(w, `{"code":32003,"message":"capacity limit"}`)
		return true
	}
	_, err := c.ListFolder(t.Context(), "0")
	if StatusOf(err) != 32003 || err.Error() != "capacity limit" {
		t.Errorf("got %v", err)
	}
	if _, err := NewClient("", nil).ListFolder(t.Context(), "0"); StatusOf(err) != 401 {
		t.Errorf("got %v", err)
	}
}

// Missing files would be taken for deleted ones, so a listing is complete or an error.
func TestListingIsComplete(t *testing.T) {
	names := func(from, to int) (items []map[string]any) {
		for i := from; i < to; i++ {
			items = append(items, file(fmt.Sprint("f", i), fmt.Sprint(i, ".mkv")))
		}
		return items
	}
	for _, tc := range []struct {
		name  string
		pages [][]map[string]any
		total int
		want  int // -1 for an error
		calls int
	}{
		{"one page", [][]map[string]any{names(0, 3)}, 3, 3, 1},
		{"no total", [][]map[string]any{names(0, 3)}, 0, 3, 1},
		{"full pages without a total", [][]map[string]any{names(0, 200), names(200, 210)}, 0, 210, 2},
		{"exactly one full page", [][]map[string]any{names(0, 200)}, 200, 200, 1},
		{"short page in the middle", [][]map[string]any{names(0, 150), names(150, 230)}, 230, 230, 2},
		{"empty folder", nil, 0, 0, 1},
		{"falsely empty", nil, 5, -1, 1},
		{"files missing", [][]map[string]any{names(0, 150)}, 230, -1, 2},
		{"shifted between pages", [][]map[string]any{names(0, 200), names(199, 209)}, 210, -1, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newFake(t)
			f.handle = func(w http.ResponseWriter, r *http.Request) bool {
				var page int
				_, _ = fmt.Sscan(r.URL.Query().Get("_page"), &page)
				items := []map[string]any{}
				if page <= len(tc.pages) {
					items = tc.pages[page-1]
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0, "data": map[string]any{"list": items}, "metadata": map[string]any{"_total": tc.total},
				})
				return true
			}
			entries, err := c.ListFolder(t.Context(), "0")
			if tc.want < 0 {
				if StatusOf(err) != http.StatusBadGateway {
					t.Errorf("got %d entries, %v", len(entries), err)
				}
			} else if err != nil || len(entries) != tc.want {
				t.Errorf("got %d entries, %v, want %d", len(entries), err, tc.want)
			}
			calls := 0
			for _, n := range f.calls {
				calls += n
			}
			if calls != tc.calls {
				t.Errorf("%d requests, want %d", calls, tc.calls)
			}
			if _, err := c.ListShare(t.Context(), "s", "t", "0"); err != nil {
				t.Errorf("listing a share: %v", err)
			}
		})
	}
}

// Records can take a moment to appear in the recycle bin, and may be on a later page.
func TestPurgeFindsLateRecords(t *testing.T) {
	f, c := newFake(t)
	lists := 0
	calls := f.record(func(path string, r *http.Request) string {
		if path != "/1/clouddrive/file/recycle/list" {
			return ""
		}
		lists++
		switch {
		case lists == 1:
			return `{"list":[]}`
		case r.URL.Query().Get("_page") == "1":
			return `{"list":[` + strings.Repeat(`{"fid":"x","record_id":"rx"},`, 99) + `{"fid":"1","record_id":"r1"}]}`
		}
		return `{"list":[{"fid":"2","record_id":"r2"}]}`
	})
	n, err := c.PurgeTrashed(t.Context(), []string{"1", "2", ""})
	if err != nil || n != 2 {
		t.Fatalf("purged %d, %v", n, err)
	}
	if got := (*calls)[0].body["record_list"]; !reflect.DeepEqual(got, []any{"r1", "r2"}) {
		t.Errorf("purged %v", got)
	}
}

func TestSaveShared(t *testing.T) {
	f, c := newFake(t)
	tasks := []string{`{"status":0}`, `{"status":2}`}
	calls := f.record(func(path string, r *http.Request) string {
		switch path {
		case "/1/clouddrive/share/sharepage/save":
			return `{"task_id":"t1"}`
		case "/1/clouddrive/task":
			if r.URL.Query().Get("task_id") != "t1" {
				t.Errorf("asked for task %q", r.URL.Query().Get("task_id"))
			}
			status := tasks[0]
			tasks = tasks[1:]
			return status
		}
		return ""
	})
	files := []Entry{{FID: "1", ShareFIDToken: "k1"}, {FID: "2", ShareFIDToken: "k2"}}
	save := func() error { return c.SaveShared(t.Context(), "share", "token", files, "to") }
	if err := save(); err != nil || len(tasks) != 0 { // it waits for the task
		t.Errorf("%v, %d answers left", err, len(tasks))
	}
	want := map[string]any{
		"fid_list": []any{"1", "2"}, "fid_token_list": []any{"k1", "k2"}, "to_pdir_fid": "to",
		"pwd_id": "share", "stoken": "token", "pdir_fid": "0", "scene": "link",
	}
	if got := (*calls)[0].body; !reflect.DeepEqual(got, want) {
		t.Errorf("sent %v", got)
	}
	tasks = []string{`{"status":3,"message":"capacity limit"}`}
	if err := save(); err == nil || err.Error() != "capacity limit" {
		t.Errorf("a failed task: %v", err)
	}
	tasks = []string{`{"status":0}`}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := c.SaveShared(ctx, "share", "token", files, "to"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a task that takes too long: %v", err)
	}
}

func TestShareToken(t *testing.T) {
	f, c := newFake(t)
	data := `{"stoken":" abc "}`
	calls := f.record(func(string, *http.Request) string { return data })
	if token, err := c.ShareToken(t.Context(), "id", "code"); err != nil || token != "abc" {
		t.Errorf("got %q, %v", token, err)
	}
	if got, want := (*calls)[0].body, map[string]any{"pwd_id": "id", "passcode": "code"}; !reflect.DeepEqual(got, want) {
		t.Errorf("sent %v", got)
	}
	data = `{}`
	if _, err := c.ShareToken(t.Context(), "id", ""); err == nil {
		t.Error("an empty token was accepted")
	}
}

func TestCookieCheck(t *testing.T) {
	f, c := newFake(t)
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		ok      bool
		message string
	}{
		{"signed in", 200, `{"success":true,"data":{"nickname":" Lou "}}`, true, "Connected as Lou"},
		{"signed out", 200, `{"success":true,"data":{}}`, false, "Cookie expired or invalid (not signed in)"},
		{"refused", 200, `{"success":false,"data":{"nickname":"Lou"}}`, false, "Cookie expired or invalid (not signed in)"},
		{"not JSON", 200, `<html>`, false, "Cookie expired or invalid (not signed in)"},
		{"unauthorized", 401, ``, false, "Cookie expired or invalid (HTTP 401)"},
		{"another error", 429, ``, false, "Connection error: HTTP 429"},
	} {
		f.handle = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
			return true
		}
		clear(f.calls)
		if ok, message, _ := c.TestCookie(t.Context()); ok != tc.ok || message != tc.message || f.calls["/account/info"] != 1 {
			t.Errorf("%s: %v %q after %d calls", tc.name, ok, message, f.calls["/account/info"])
		}
	}

	// An error of the server is tried again.
	clear(f.calls)
	f.handle = func(w http.ResponseWriter, _ *http.Request) bool {
		if f.calls["/account/info"] == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return true
		}
		fmt.Fprint(w, `{"success":true,"data":{"nickname":"Lou"}}`)
		return true
	}
	if ok, message, nickname := c.TestCookie(t.Context()); !ok || nickname != "Lou" {
		t.Errorf("after an error: %v %q", ok, message)
	}
	c.SetCookie("")
	if ok, message, _ := c.TestCookie(t.Context()); ok || message != "Quark cookie is not configured" {
		t.Errorf("without a cookie: %v %q", ok, message)
	}
}

// The address of a failed request holds secrets, so it must not end up in logs.
func TestNetworkErrorsHideTheURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer srv.Close()
	c := NewClient("a=1", nil, WithBaseURL(srv.URL))
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.ListShare(ctx, "id", "secret-token", ""); StatusOf(err) != http.StatusGatewayTimeout || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("a timeout: %v", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	if _, err := c.ListShare(ctx, "id", "secret-token", ""); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled request: %v", err)
	}
	srv.CloseClientConnections()
	srv.Close()
	if _, err := c.ListShare(t.Context(), "id", "secret-token", ""); StatusOf(err) != http.StatusBadGateway || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("no connection: %v", err)
	}
}

func TestTranscodedStreams(t *testing.T) {
	f, c := newFake(t)
	f.record(func(path string, _ *http.Request) string {
		if path != "/1/clouddrive/file/v2/play/project" {
			return `{"video_list":[]}` // the second address is tried when the first has nothing
		}
		return `{"video_list":[
			{"resolution":"low","video_info":{"url":"u1","width":"640","height":360}},
			{"resolution":"","video_info":{"url":"u2","resolution":"SUPER","format":"M3U8"}},
			{"resolution":"4k","video_info":{"url":" "}},
			{"resolution":"hdr","video_info":{"url":"u3"}},
			{"video_info":{"url":"u4"}}]}`
	})
	streams, err := c.TranscodedStreams(t.Context(), "f")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range streams {
		got = append(got, s.Resolution+" "+s.Label+" "+s.URL)
	}
	if want := []string{"super 1080P u2", "low 360P u1", "hdr HDR u3", "unknown Stream u4"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if streams[0].Format != "m3u8" || streams[1].Width != 640 || streams[1].Height != 360 {
		t.Errorf("got %+v", streams[:2])
	}
}

func TestListFolder(t *testing.T) {
	f, c := newFake(t)
	f.folders["0"] = []map[string]any{file("1", " a.mp3 "), dir("d", "Book")}
	entries, err := c.ListFolder(t.Context(), "")
	want := []Entry{
		{FID: "d", Name: "Book", IsDir: true, Modified: "2023-11-14T22:13:20Z"},
		{FID: "1", Name: "a.mp3", Size: 12, Modified: "2023-11-14T22:13:20Z"},
	}
	if err != nil || !slices.Equal(entries, want) {
		t.Errorf("got %+v, %v", entries, err)
	}
}

func TestFileOperations(t *testing.T) {
	f, c := newFake(t)
	tasks := 0
	calls := f.record(func(path string, _ *http.Request) string {
		switch path {
		case "/1/clouddrive/file":
			return `{"fid":" new "}`
		case "/1/clouddrive/file/move", "/1/clouddrive/file/delete":
			return `{"task_id":"t1"}`
		case "/1/clouddrive/task":
			tasks++
			return `{"status":2}`
		}
		return ""
	})
	if fid, err := c.CreateFolder(t.Context(), "", "New"); err != nil || fid != "new" {
		t.Errorf("created %q, %v", fid, err)
	}
	if err := errors.Join(
		c.Rename(t.Context(), "1", "b.mp3"),
		c.Move(t.Context(), []string{"1"}, "new"),
		c.Trash(t.Context(), []string{"1"}),
	); err != nil {
		t.Fatal(err)
	}
	want := []call{
		{"/1/clouddrive/file", map[string]any{"pdir_fid": "0", "file_name": "New", "dir_path": "", "dir_init_lock": false}},
		{"/1/clouddrive/file/rename", map[string]any{"fid": "1", "file_name": "b.mp3"}},
		{"/1/clouddrive/file/move", map[string]any{"action_type": 1.0, "to_pdir_fid": "new", "filelist": []any{"1"}, "exclude_fids": []any{}}},
		{"/1/clouddrive/file/delete", map[string]any{"action_type": 1.0, "filelist": []any{"1"}, "exclude_fids": []any{}}},
	}
	if !reflect.DeepEqual(*calls, want) || tasks != 2 {
		t.Errorf("sent %+v and waited for %d tasks", *calls, tasks)
	}
}

// A link carries the cookie it was issued for, whatever the client uses by then.
func TestDownloadLink(t *testing.T) {
	f, c := newFake(t)
	data := `[{"download_url":" http://cdn/x?Expires=1700000000 ","size":"5"}]`
	during := func() {}
	f.handle = func(w http.ResponseWriter, _ *http.Request) bool {
		during()
		w.Header().Add("Set-Cookie", "__puus=fresh")
		fmt.Fprintf(w, `{"code":0,"data":%s}`, data)
		return true
	}
	link, err := c.DownloadLink(t.Context(), "x")
	if err != nil || link.URL != "http://cdn/x?Expires=1700000000" || link.Size != 5 || link.Expires().Unix() != 1700000000 {
		t.Errorf("got %+v, %v", link, err)
	}
	if got := link.Header.Get("Cookie"); got != "a=1; __puus=fresh" || got != c.Cookie() {
		t.Errorf("the link has cookie %q, the client %q", got, c.Cookie())
	}
	if link.Header.Get("User-Agent") == "" || link.Header.Get("Referer") == "" || link.Header.Get("Origin") != "" {
		t.Errorf("the link has headers %v", link.Header)
	}

	during = func() { c.SetCookie("b=2") }
	link, err = c.DownloadLink(t.Context(), "x")
	if got := link.Header.Get("Cookie"); err != nil || got != "a=1; __puus=fresh" || c.Cookie() != "b=2" {
		t.Errorf("the link has cookie %q, the client %q, %v", got, c.Cookie(), err)
	}

	for _, data = range []string{`[]`, `[{"download_url":" "}]`} {
		if _, err := c.DownloadLink(t.Context(), "x"); err == nil {
			t.Errorf("%s was accepted", data)
		}
	}
	for _, u := range []string{"http://cdn/", "http://cdn/?Expires=abc"} {
		if e := (Link{URL: u}).Expires(); !e.IsZero() {
			t.Errorf("%s expires at %v", u, e)
		}
	}
	if e := (Link{URL: "http://cdn/?expires=5"}).Expires(); e.Unix() != 5 {
		t.Errorf("expires at %v", e)
	}
}

func TestMergeCookie(t *testing.T) {
	for cookie, want := range map[string]string{
		"":                     "__puus=NEW",
		"a=1":                  "a=1; __puus=NEW",
		"__puus=old":           "__puus=NEW",
		"a=1;__puus=old; b=2;": "a=1; __puus=NEW; b=2",
		"flag; a=b=c":          "flag; a=b=c; __puus=NEW",
		" __puus =x":           "__puus=NEW",
	} {
		if got := mergeCookie(cookie, "__puus", "NEW"); got != want {
			t.Errorf("%q: got %q, want %q", cookie, got, want)
		}
	}
}
