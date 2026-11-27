// Package look is what the person at a computer sees of the protection, as the security officer sets it in the console:
// the window that tells about a refusal (title, text and warning in Russian and Kazakh, how long it stays) and the
// watermark over the screen (the person, the computer, its address, the date and the time; font, size, transparency,
// angle, spacing, colour) for all computers or for departments and groups. Both travel to the agents with the policies.
package look

import (
	"regexp"
	"strings"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "look", Routes: register})
	core.RegisterAgentPolicyPart(agentPart)
}

const (
	noticeKey    = "user_notice"
	watermarkKey = "watermark"
)

// Notice is the window about a refusal.
type Notice struct {
	TitleRU   string `json:"title_ru"`
	TitleKK   string `json:"title_kk"`
	TextRU    string `json:"text_ru"`
	TextKK    string `json:"text_kk"`
	WarningRU string `json:"warning_ru"`
	WarningKK string `json:"warning_kk"`
	Seconds   int    `json:"seconds"`
}

// DefaultNotice is the window of an installation the officer has not set yet.
func DefaultNotice() Notice {
	return Notice{
		TitleRU: "Действие заблокировано", TitleKK: "Әрекет бұғатталды",
		TextRU:    "Отправка данных заблокирована политикой безопасности университета.",
		TextKK:    "Деректерді жіберу университеттің қауіпсіздік саясатымен бұғатталды.",
		WarningRU: "Передача персональных и конфиденциальных данных во внешние сервисы нарушает внутренние правила университета и закон о персональных данных. Событие зарегистрировано.",
		WarningKK: "Дербес және құпия деректерді сыртқы сервистерге беру университеттің ішкі ережелерін және дербес деректер туралы заңды бұзады. Оқиға тіркелді.",
		Seconds:   15,
	}
}

// Watermark is the watermark over the screen and where it is shown.
type Watermark struct {
	Enabled  bool     `json:"enabled"`
	Text     string   `json:"text"`
	Font     string   `json:"font"`
	FontSize int      `json:"font_size"`
	Opacity  int      `json:"opacity"`
	Angle    int      `json:"angle"`
	StepX    int      `json:"step_x"`
	StepY    int      `json:"step_y"`
	Color    string   `json:"color"`
	Depts    []string `json:"departments"`
	Groups   []string `json:"groups"`
}

// DefaultWatermark is switched off until the officer switches it on.
func DefaultWatermark() Watermark {
	return Watermark{Text: "{user}\n{computer} {ip}\n{date} {time}", Font: "Segoe UI", FontSize: 16, Opacity: 12, Angle: 30, StepX: 420, StepY: 260,
		Color: "#808080", Depts: []string{}, Groups: []string{}}
}

var (
	colorShape = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
	fontShape  = regexp.MustCompile(`^[\p{L}\p{N} ._-]{1,31}$`)
)

func (n *Notice) validate() error {
	var v core.Check
	for _, field := range []struct {
		name, value string
		max         int
	}{{"title_ru", n.TitleRU, 100}, {"title_kk", n.TitleKK, 100}, {"text_ru", n.TextRU, 500}, {"text_kk", n.TextKK, 500}, {"warning_ru", n.WarningRU, 1000}, {"warning_kk", n.WarningKK, 1000}} {
		v.Len(field.name, strings.TrimSpace(field.value), 0, field.max)
	}
	v.That(strings.TrimSpace(n.TitleRU) != "" || strings.TrimSpace(n.TitleKK) != "", "title_ru", "Укажите заголовок окна")
	v.Range("seconds", n.Seconds, 3, 120)
	return v.Err()
}

func (w *Watermark) validate() error {
	var v core.Check
	w.Text = strings.ReplaceAll(strings.TrimSpace(w.Text), "\r\n", "\n")
	v.Len("text", w.Text, 1, 300)
	v.Pattern("font", w.Font, fontShape)
	v.Range("font_size", w.FontSize, 8, 72)
	v.Range("opacity", w.Opacity, 3, 80)
	v.Range("angle", w.Angle, -90, 90)
	v.Range("step_x", w.StepX, 100, 3000)
	v.Range("step_y", w.StepY, 60, 3000)
	v.Pattern("color", w.Color, colorShape)
	if w.Depts == nil {
		w.Depts = []string{}
	}
	if w.Groups == nil {
		w.Groups = []string{}
	}
	v.Max("departments", len(w.Depts), 100)
	v.Max("groups", len(w.Groups), 100)
	return v.Err()
}

func noticeOf(t *core.Tx) (Notice, error) {
	out := DefaultNotice()
	raw, found, err := core.GetSetting(t, noticeKey)
	if err != nil || !found {
		return out, err
	}
	return out, raw.Decode(&out)
}

func watermarkOf(t *core.Tx) (Watermark, error) {
	out := DefaultWatermark()
	raw, found, err := core.GetSetting(t, watermarkKey)
	if err != nil || !found {
		return out, err
	}
	err = raw.Decode(&out)
	if out.Depts == nil {
		out.Depts = []string{}
	}
	if out.Groups == nil {
		out.Groups = []string{}
	}
	return out, err
}

func register(app *core.App) {
	app.Route("GET /api/v1/settings/user-notice", core.Permission("read"), func(c *core.Ctx) (any, error) { return noticeOf(c.Tx) })
	app.Route("PUT /api/v1/settings/user-notice", core.Permission("settings"), putNotice)
	app.Route("GET /api/v1/settings/watermark", core.Permission("read"), func(c *core.Ctx) (any, error) { return watermarkOf(c.Tx) })
	app.Route("PUT /api/v1/settings/watermark", core.Permission("settings"), putWatermark)
}

func putNotice(c *core.Ctx) (any, error) {
	notice := DefaultNotice()
	if err := c.Bind(&notice); err != nil {
		return nil, err
	}
	if err := notice.validate(); err != nil {
		return nil, err
	}
	if err := core.PutSetting(c.Tx, noticeKey, notice); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "settings.user_notice_changed", "", core.M{"title_ru": notice.TitleRU, "seconds": notice.Seconds}); err != nil {
		return nil, err
	}
	return notice, nil
}

func putWatermark(c *core.Ctx) (any, error) {
	mark := DefaultWatermark()
	if err := c.Bind(&mark); err != nil {
		return nil, err
	}
	if err := mark.validate(); err != nil {
		return nil, err
	}
	if err := core.PutSetting(c.Tx, watermarkKey, mark); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "settings.watermark_changed", "", core.M{"enabled": mark.Enabled, "departments": mark.Depts, "groups": mark.Groups}); err != nil {
		return nil, err
	}
	return mark, nil
}

// For computers: on a computer of the scope (every computer when none is named) the watermark as set, elsewhere off.
func (w *Watermark) covers(endpoint *core.Endpoint) bool {
	if len(w.Depts) == 0 && len(w.Groups) == 0 {
		return true
	}
	for _, department := range w.Depts {
		if strings.EqualFold(strings.TrimSpace(department), endpoint.Department) {
			return true
		}
	}
	for _, group := range w.Groups {
		if endpoint.InGroup(strings.TrimSpace(group)) {
			return true
		}
	}
	return false
}

func agentPart(t *core.Tx, endpoint *core.Endpoint, answer core.M) error {
	notice, err := noticeOf(t)
	if err != nil {
		return err
	}
	mark, err := watermarkOf(t)
	if err != nil {
		return err
	}
	answer["user_notice"] = notice
	answer["watermark"] = core.M{"enabled": mark.Enabled && mark.covers(endpoint), "text": mark.Text, "font": mark.Font, "font_size": mark.FontSize,
		"opacity": mark.Opacity, "angle": mark.Angle, "step_x": mark.StepX, "step_y": mark.StepY, "color": mark.Color}
	return nil
}
