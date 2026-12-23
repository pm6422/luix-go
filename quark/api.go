package quark

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	listPageSize = 200
	listMaxPages = 500

	taskPoll    = 800 * time.Millisecond
	taskTimeout = 60 * time.Second
)

// Entry is a file or folder as the API reports it.
type Entry struct {
	FID           string
	Name          string
	IsDir         bool
	Size          int64
	Modified      string // 2006-01-02T15:04:05Z, or "" when unknown
	ShareFIDToken string
}

type listItem struct {
	FID           string  `json:"fid"`
	FileName      string  `json:"file_name"`
	Dir           flexInt `json:"dir"`
	Size          flexInt `json:"size"`
	LUpdatedAt    flexInt `json:"l_updated_at"`
	UpdatedAt     flexInt `json:"updated_at"`
	CreatedAt     flexInt `json:"created_at"`
	ShareFIDToken string  `json:"share_fid_token"`
}

func (it listItem) entry() Entry {
	return Entry{
		FID:           strings.TrimSpace(it.FID),
		Name:          strings.TrimSpace(it.FileName),
		IsDir:         it.Dir != 0,
		Size:          int64(it.Size),
		Modified:      formatMillis(int64(max(it.LUpdatedAt, it.UpdatedAt, it.CreatedAt))),
		ShareFIDToken: it.ShareFIDToken,
	}
}

func formatMillis(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05Z")
}

// list reads all pages of a listing, folders first and newest first.
func (c *Client) list(ctx context.Context, endpoint string, params url.Values) ([]Entry, error) {
	entries, _, err := c.listAll(ctx, endpoint, params)
	return entries, err
}

// listAll is like list and also reports whether entries are missing: fewer than Quark
// itself counts.
func (c *Client) listAll(ctx context.Context, endpoint string, params url.Values) (entries []Entry, missing int, err error) {
	seen := map[string]bool{} // an entry shows up twice when the folder changes between two pages
	total, counted := 0, 0
	params.Set("_size", strconv.Itoa(listPageSize))
	params.Set("_fetch_total", "1")
	params.Set("_sort", "file_type:asc,updated_at:desc")
	for page := 1; page <= listMaxPages; page++ {
		params.Set("_page", strconv.Itoa(page))
		var body struct {
			Data struct {
				List []listItem `json:"list"`
			} `json:"data"`
			Metadata struct {
				Total flexInt `json:"_total"`
			} `json:"metadata"`
		}
		if err := c.call(ctx, http.MethodGet, endpoint, params, nil, &body); err != nil {
			return nil, 0, err
		}
		before := counted
		for _, it := range body.Data.List {
			e := it.entry()
			if e.FID != "" && seen[e.FID] {
				continue
			}
			seen[e.FID] = true
			counted++
			if e.FID != "" && e.Name != "" {
				entries = append(entries, e)
			}
		}
		// A short page is only the last one if nothing is missing.
		total = int(body.Metadata.Total)
		complete := counted >= total && (total > 0 || len(body.Data.List) < listPageSize)
		if complete || counted == before {
			break
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return entries[i].Modified > entries[j].Modified
	})
	return entries, max(0, total-counted), nil
}

// ListFolder lists a folder of the user's own drive; "0" is the root. An incomplete listing
// is an error: the missing files would be taken for deleted ones.
func (c *Client) ListFolder(ctx context.Context, fid string) ([]Entry, error) {
	entries, missing, err := c.listAll(ctx, c.driveBase+"/1/clouddrive/file/sort", url.Values{
		"pdir_fid":        {orRoot(fid)},
		"_fetch_sub_dirs": {"0"},
	})
	if err == nil && missing > 0 {
		return nil, &Error{Message: fmt.Sprintf("Quark returned an incomplete folder listing (%d missing)", missing), Status: http.StatusBadGateway}
	}
	return entries, err
}

func orRoot(fid string) string {
	if fid == "" {
		return "0"
	}
	return fid
}

// ShareToken opens a share link and returns the token needed to browse it.
func (c *Client) ShareToken(ctx context.Context, shareID, passcode string) (string, error) {
	var body struct {
		Data struct {
			Stoken string `json:"stoken"`
		} `json:"data"`
	}
	err := c.call(ctx, http.MethodPost, c.driveBase+"/1/clouddrive/share/sharepage/token", nil,
		map[string]any{"pwd_id": shareID, "passcode": passcode}, &body)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(body.Data.Stoken)
	if token == "" {
		return "", &Error{Message: "Failed to obtain Quark share token (check link or passcode)"}
	}
	return token, nil
}

// ListShare lists a folder inside a share.
func (c *Client) ListShare(ctx context.Context, shareID, token, fid string) ([]Entry, error) {
	return c.list(ctx, c.driveBase+"/1/clouddrive/share/sharepage/detail", url.Values{
		"pwd_id":        {shareID},
		"stoken":        {token},
		"pdir_fid":      {orRoot(fid)},
		"force":         {"0"},
		"_fetch_banner": {"0"},
		"_fetch_share":  {"0"},
	})
}

// taskCall posts a request that may start a background task and returns its id.
func (c *Client) taskCall(ctx context.Context, endpoint string, body any) (string, error) {
	var out struct {
		Data struct {
			TaskID string `json:"task_id"`
		} `json:"data"`
	}
	err := c.call(ctx, http.MethodPost, c.driveBase+endpoint, nil, body, &out)
	return strings.TrimSpace(out.Data.TaskID), err
}

// SaveShared copies files of a share into a folder of the drive and waits for it.
func (c *Client) SaveShared(ctx context.Context, shareID, token string, files []Entry, toFID string) error {
	fids, tokens := make([]string, len(files)), make([]string, len(files))
	for i, f := range files {
		fids[i], tokens[i] = f.FID, f.ShareFIDToken
	}
	task, err := c.taskCall(ctx, "/1/clouddrive/share/sharepage/save", map[string]any{
		"fid_list":       fids,
		"fid_token_list": tokens,
		"to_pdir_fid":    toFID,
		"pwd_id":         shareID,
		"stoken":         token,
		"pdir_fid":       "0",
		"scene":          "link",
	})
	if err != nil {
		return err
	}
	return c.waitTask(ctx, task)
}

func (c *Client) waitTask(ctx context.Context, taskID string) error {
	if taskID == "" {
		return nil
	}
	deadline := time.Now().Add(taskTimeout)
	for retry := 0; time.Now().Before(deadline); retry++ {
		var body struct {
			Data struct {
				Status  flexInt `json:"status"`
				Message string  `json:"message"`
			} `json:"data"`
		}
		err := c.call(ctx, http.MethodGet, c.driveBase+"/1/clouddrive/task", url.Values{
			"task_id":     {taskID},
			"retry_index": {strconv.Itoa(retry)},
		}, nil, &body)
		if err != nil {
			return err
		}
		switch body.Data.Status {
		case 2:
			return nil
		case 3:
			if body.Data.Message == "" {
				body.Data.Message = "Quark task failed"
			}
			return &Error{Message: body.Data.Message}
		}
		if err := sleep(ctx, taskPoll); err != nil {
			return err
		}
	}
	return &Error{Message: "Timed out waiting for Quark task to complete"}
}

// Rename changes the name of a file or folder.
func (c *Client) Rename(ctx context.Context, fid, name string) error {
	return c.call(ctx, http.MethodPost, c.driveBase+"/1/clouddrive/file/rename", nil,
		map[string]any{"fid": fid, "file_name": name}, nil)
}

// CreateFolder creates a folder and returns its id.
func (c *Client) CreateFolder(ctx context.Context, parentFID, name string) (string, error) {
	var out struct {
		Data struct {
			FID string `json:"fid"`
		} `json:"data"`
	}
	err := c.call(ctx, http.MethodPost, c.driveBase+"/1/clouddrive/file", nil, map[string]any{
		"pdir_fid": orRoot(parentFID), "file_name": name, "dir_path": "", "dir_init_lock": false,
	}, &out)
	return strings.TrimSpace(out.Data.FID), err
}

// Move moves files into a folder and waits for it.
func (c *Client) Move(ctx context.Context, fids []string, toFID string) error {
	task, err := c.taskCall(ctx, "/1/clouddrive/file/move", map[string]any{
		"action_type": 1, "to_pdir_fid": orRoot(toFID), "filelist": fids, "exclude_fids": []string{},
	})
	if err != nil {
		return err
	}
	return c.waitTask(ctx, task)
}

// Trash moves files to the recycle bin and waits for it.
func (c *Client) Trash(ctx context.Context, fids []string) error {
	task, err := c.taskCall(ctx, "/1/clouddrive/file/delete", map[string]any{
		"action_type": 1, "filelist": fids, "exclude_fids": []string{},
	})
	if err != nil {
		return err
	}
	return c.waitTask(ctx, task)
}

type recycleItem struct {
	FID      string `json:"fid"`
	RecordID string `json:"record_id"`
}

func (c *Client) listRecycleBin(ctx context.Context, page, size int) ([]recycleItem, error) {
	var out struct {
		Data struct {
			List []recycleItem `json:"list"`
		} `json:"data"`
	}
	err := c.call(ctx, http.MethodGet, c.driveBase+"/1/clouddrive/file/recycle/list", url.Values{
		"_page": {strconv.Itoa(page)}, "_size": {strconv.Itoa(size)},
	}, nil, &out)
	return out.Data.List, err
}

// PurgeTrashed permanently deletes the recycle bin records of the given files and
// returns how many it found. New records can take a moment to appear.
func (c *Client) PurgeTrashed(ctx context.Context, fids []string) (int, error) {
	const pageSize = 100
	wanted := map[string]bool{}
	for _, f := range fids {
		if f != "" {
			wanted[f] = true
		}
	}
	matched := map[string]string{}
	for attempt := 0; attempt < 3 && len(matched) < len(wanted); attempt++ {
		if attempt > 0 {
			if err := sleep(ctx, 300*time.Millisecond); err != nil {
				return 0, err
			}
		}
		for page := 1; page <= 5 && len(matched) < len(wanted); page++ {
			items, err := c.listRecycleBin(ctx, page, pageSize)
			if err != nil {
				return 0, err
			}
			for _, it := range items {
				if wanted[it.FID] && it.RecordID != "" && matched[it.FID] == "" {
					matched[it.FID] = it.RecordID
				}
			}
			if len(items) < pageSize {
				break
			}
		}
	}
	var records []string
	for _, id := range matched {
		records = append(records, id)
	}
	slices.Sort(records)
	records = slices.Compact(records)
	for chunk := range slices.Chunk(records, 100) {
		task, err := c.taskCall(ctx, "/1/clouddrive/file/recycle/remove",
			map[string]any{"select_mode": 2, "record_list": chunk})
		if err != nil {
			return 0, err
		}
		if err := c.waitTask(ctx, task); err != nil {
			return 0, err
		}
	}
	return len(records), nil
}

// MemberInfo returns the raw membership and capacity data of the account.
func (c *Client) MemberInfo(ctx context.Context) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var out struct {
		Data json.RawMessage `json:"data"`
	}
	err := c.call(ctx, http.MethodGet, c.driveBase+"/1/clouddrive/member", url.Values{
		"fetch_subscribe": {"true"}, "_ch": {"home"}, "fetch_identity": {"true"},
	}, nil, &out)
	data := map[string]any{}
	if err == nil && json.Unmarshal(out.Data, &data) != nil {
		data = map[string]any{}
	}
	return data, err
}

// TranscodedStream is one HLS rendition Quark offers for a video.
type TranscodedStream struct {
	Resolution string `json:"resolution"`
	Label      string `json:"label"`
	URL        string `json:"url"`
	Format     string `json:"format"`
	Width      int64  `json:"width"`
	Height     int64  `json:"height"`
	Size       int64  `json:"size"`
	Duration   int64  `json:"duration"`
	Codec      string `json:"codec"`
}

var resolutions = []struct{ key, label string }{
	{"4k", "4K"}, {"2k", "2K"}, {"super", "1080P"}, {"high", "720P"}, {"normal", "480P"}, {"low", "360P"},
}

func resolutionRank(key string) int {
	for i, r := range resolutions {
		if r.key == key {
			return i
		}
	}
	return 99
}

// TranscodedStreams returns the renditions of a video, best first. Files without any
// give an empty list.
func (c *Client) TranscodedStreams(ctx context.Context, fid string) ([]TranscodedStream, error) {
	type videoInfo struct {
		URL        string  `json:"url"`
		Resolution string  `json:"resolution"`
		Format     string  `json:"format"`
		Width      flexInt `json:"width"`
		Height     flexInt `json:"height"`
		Size       flexInt `json:"size"`
		Duration   flexInt `json:"duration"`
		Codec      string  `json:"codec"`
	}
	var body struct {
		Data struct {
			VideoList []struct {
				Resolution string    `json:"resolution"`
				VideoInfo  videoInfo `json:"video_info"`
			} `json:"video_list"`
		} `json:"data"`
	}
	for _, endpoint := range []string{"/1/clouddrive/file/v2/play", "/1/clouddrive/file/v2/play/project"} {
		err := c.call(ctx, http.MethodPost, c.driveBase+endpoint, nil, map[string]any{
			"fid": fid, "resolutions": "low,normal,high,super,2k,4k", "supports": "m3u8,fmp4",
		}, &body)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil && len(body.Data.VideoList) > 0 {
			break
		}
	}
	streams := []TranscodedStream{}
	for _, v := range body.Data.VideoList {
		info := v.VideoInfo
		link := strings.TrimSpace(info.URL)
		if link == "" {
			continue
		}
		key := v.Resolution
		if key == "" {
			key = info.Resolution
		}
		key = strings.ToLower(strings.TrimSpace(key))
		label := "Stream"
		if rank := resolutionRank(key); rank < len(resolutions) {
			label = resolutions[rank].label
		} else if key != "" {
			label = strings.ToUpper(key)
		}
		if key == "" {
			key = "unknown"
		}
		streams = append(streams, TranscodedStream{
			Resolution: key, Label: label, URL: link, Format: strings.ToLower(strings.TrimSpace(info.Format)),
			Width: int64(info.Width), Height: int64(info.Height), Size: int64(info.Size),
			Duration: int64(info.Duration), Codec: info.Codec,
		})
	}
	sort.SliceStable(streams, func(i, j int) bool {
		return resolutionRank(streams[i].Resolution) < resolutionRank(streams[j].Resolution)
	})
	return streams, nil
}

// Link is a direct download link. A request for it has to send Header, which holds the
// cookie the link was issued for; the link does not work with another one.
type Link struct {
	URL    string
	Size   int64 // 0 when unknown
	Header http.Header
}

// Expires returns when the link stops working, or the zero time when it does not say.
func (l Link) Expires() time.Time {
	u, err := url.Parse(l.URL)
	if err != nil {
		return time.Time{}
	}
	q := u.Query()
	sec, err := strconv.ParseInt(cmp.Or(q.Get("Expires"), q.Get("expires")), 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// DownloadLink asks for a direct link to the content of a file.
func (c *Client) DownloadLink(ctx context.Context, fid string) (Link, error) {
	var body struct {
		Data []struct {
			DownloadURL string  `json:"download_url"`
			Size        flexInt `json:"size"`
		} `json:"data"`
	}
	cookie, err := c.callCookie(ctx, http.MethodPost, c.downloadBase+"/1/clouddrive/file/download", nil,
		map[string]any{"fids": []string{fid}}, &body)
	if err != nil {
		return Link{}, err
	}
	if len(body.Data) == 0 {
		return Link{}, &Error{Message: "Quark download API returned empty data"}
	}
	link := strings.TrimSpace(body.Data[0].DownloadURL)
	if link == "" {
		return Link{}, &Error{Message: "Quark download API did not return a download_url"}
	}
	return Link{URL: link, Size: int64(body.Data[0].Size), Header: contentHeaders(cookie)}, nil
}
