package watch

import (
	"encoding/hex"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

// Copies of the files that left by a controlled channel while a person was under special control (ТЗ 2.1, WT-04):
// written to a removable medium (channel usb) or sent to a site (channel web). Each is sealed in the storage of
// the recordings (AES-256-GCM, folder of its order), opened like the screen recordings — with a reason, in the
// journal of access — and deleted with them.

const maxShadowBytes = 25 << 20

type shadowRow struct {
	ID          string `db:"id"`
	OrderID     string `db:"order_id"`
	EndpointID  string `db:"endpoint_id"`
	Username    string `db:"username"`
	At          string `db:"at"`
	Channel     string `db:"channel"`
	Filename    string `db:"filename"`
	Destination string `db:"destination"`
	Size        int64  `db:"size"`
	Stored      int64  `db:"stored"`
	Truncated   bool   `db:"truncated"`
	Sha256      string `db:"sha256"`
	StorageKey  string `db:"storage_key"`
	Hostname    string `db:"hostname"`
}

func registerShadow(app *core.App) {
	app.Route("POST /api/v1/agents/shadow-copies", core.Agent, uploadShadow)
	app.Route("GET /api/v1/watch/orders/{order_id}/shadow-copies", core.Permission("recordings"), listShadow)
	app.Route("GET /api/v1/watch/shadow-copies/{copy_id}", core.Permission("recordings"), downloadShadow)
}

func uploadShadow(c *core.Ctx) (any, error) {
	if err := c.R.ParseMultipartForm(4 << 20); err != nil {
		return nil, core.Invalid("file", "Копия передаётся как multipart/form-data")
	}
	form := func(name string) string { return strings.TrimSpace(c.R.FormValue(name)) }
	orderID, id := strings.ToLower(form("order_id")), strings.ToLower(form("id"))
	moment, timeErr := core.ParseTime(form("at"))
	size, sizeErr := strconv.ParseInt(form("size"), 10, 64)
	var v core.Check
	v.That(core.IsUUID(orderID), "order_id", "Неверный идентификатор постановки")
	v.That(core.IsUUID(id), "id", "Неверный идентификатор копии")
	v.That(timeErr == nil, "at", "Время должно быть в формате ISO 8601 с часовым поясом")
	v.OneOf("channel", form("channel"), "usb", "web")
	v.Len("filename", form("filename"), 1, 260)
	v.Len("destination", form("destination"), 0, 300)
	v.Len("username", form("username"), 0, 200)
	v.That(sizeErr == nil && size >= 0, "size", "Неверный размер")
	if err := v.Err(); err != nil {
		return nil, err
	}
	file, _, err := c.R.FormFile("file")
	if err != nil {
		return nil, core.Invalid("file", "Нет файла")
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxShadowBytes+1))
	if err != nil {
		return nil, core.Fail(http.StatusBadRequest, "Не удалось прочитать копию")
	}
	if len(content) > maxShadowBytes {
		return nil, core.Fail(http.StatusRequestEntityTooLarge, "Копия больше 25 МиБ")
	}
	t := c.Tx
	order, err := core.Get[core.WatchOrder](t, "SELECT * FROM watch_orders WHERE id=?", orderID)
	if err != nil {
		return nil, err
	}
	at := core.Stamp(moment)
	if !acceptable(order, c.Endpoint.ID, form("username"), at) {
		return nil, orderIsOver
	}
	known, err := core.Scalar[string](t, "SELECT id FROM watch_shadow_copies WHERE id=?", id)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return core.M{"duplicate": true}, nil
	}
	key := order.ID + "/shadow/" + id + ".bin"
	if err := putRecording(key, content); err != nil {
		return nil, err
	}
	sum := cryptomod.Sum(content)
	if _, err := t.Exec("INSERT INTO watch_shadow_copies (id, order_id, endpoint_id, username, at, channel, filename, destination, size, stored, truncated, sha256, storage_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		id, order.ID, c.Endpoint.ID, core.AccountName(form("username")), at, form("channel"), core.Truncate(path.Base(strings.ReplaceAll(form("filename"), "\\", "/")), 260),
		core.Truncate(form("destination"), 300), size, len(content), form("truncated") == "1" || int64(len(content)) < size, hex.EncodeToString(sum[:]), key); err != nil {
		return nil, err
	}
	return core.M{"stored": true}, nil
}

func listShadow(c *core.Ctx) (any, error) {
	order, err := findOrder(c, c.Param("order_id"))
	if err != nil {
		return nil, err
	}
	if _, err := checkAccess(c, order.ID); err != nil {
		return nil, err
	}
	rows, err := core.Select[shadowRow](c.Tx, `SELECT s.id, s.order_id, s.endpoint_id, s.username, s.at, s.channel, s.filename, s.destination, s.size, s.stored, s.truncated, s.sha256, '' AS storage_key, x.hostname AS hostname
		FROM watch_shadow_copies s JOIN endpoints x ON x.id = s.endpoint_id WHERE s.order_id=? ORDER BY s.at DESC LIMIT 2000`, order.ID)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "at": row.At, "channel": row.Channel, "filename": row.Filename, "destination": row.Destination,
			"size": row.Size, "stored": row.Stored, "truncated": row.Truncated, "sha256": row.Sha256, "username": row.Username, "hostname": row.Hostname})
	}
	return out, nil
}

func downloadShadow(c *core.Ctx) (any, error) {
	row, err := core.Get[shadowRow](c.Tx, "SELECT s.*, '' AS hostname FROM watch_shadow_copies s WHERE s.id=?", c.Param("copy_id"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	if _, err := checkAccess(c, row.OrderID); err != nil {
		return nil, err
	}
	content, err := getRecording(row.StorageKey)
	if err != nil {
		return nil, core.Fail(http.StatusGone, "Копия недоступна: файл отсутствует или повреждён")
	}
	if err := c.Audit(c.User.Username, "watch.shadow_copy_downloaded", row.OrderID, core.M{"copy": row.ID, "filename": row.Filename, "channel": row.Channel}); err != nil {
		return nil, err
	}
	name := strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < ' ' {
			return '_'
		}
		return r
	}, row.Filename)
	return core.File(name, "application/octet-stream", content), nil
}
