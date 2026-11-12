package console

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/inspect"
)

// extract runs the document parser in a short-lived child process of this same program: a parser that
// crashes or hangs on a hostile file cannot take the server with it. The child gets no secrets in its
// environment and ten seconds.
func extract(filename string, data []byte) inspect.Result {
	failed := inspect.Result{Status: "not_inspected", Reason: "Лимит времени или ошибка парсера"}
	program, err := os.Executable()
	if err != nil {
		return failed
	}
	request, _ := json.Marshal(inspect.Request{Filename: filename, Data: base64.StdEncoding.EncodeToString(data)})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, program, "inspect-worker")
	command.Stdin = bytes.NewReader(request)
	command.Env = []string{}
	for _, name := range []string{"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG"} {
		if value, set := os.LookupEnv(name); set {
			command.Env = append(command.Env, name+"="+value)
		}
	}
	output, err := command.Output()
	if err != nil {
		return failed
	}
	var result inspect.Result
	if json.Unmarshal(output, &result) != nil || result.Status == "" {
		return failed
	}
	return result
}

// inspectDocument checks an uploaded document against the published policies.
// The document and the extracted text are neither stored nor returned.
func inspectDocument(c *core.Ctx) (any, error) {
	file, header, err := c.R.FormFile("file")
	if err != nil {
		return nil, core.Invalid("file", "Поле обязательно")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil {
		return nil, core.Fail(400, "Не удалось прочитать файл")
	}
	filename := core.Truncate(header.Filename, 200)
	if len(data) > 1<<20 {
		return core.M{"status": "not_inspected", "reason": "Лимит 1 MiB", "matches": []core.M{}}, nil
	}
	result := extract(filename, data)
	// A key of an electronic signature is recognised by its bytes, whatever the file is called and although it has no text.
	keys := []any{}
	for _, kind := range core.KeyContainers(data) {
		keys = append(keys, kind)
	}
	if len(keys) > 0 && result.Status != "inspected" {
		result = inspect.Result{Status: "inspected"}
	}
	matches := []core.M{}
	if result.Status == "inspected" {
		active, err := core.ActivePolicies(c.Tx, false)
		if err != nil {
			return nil, err
		}
		for i := range active {
			evaluated := core.Evaluate(&active[i].Config, "file.inspected", core.M{"filename": filename, "text": result.Text, "key_containers": keys}, false)
			if evaluated["evaluation_status"] == "timeout" {
				result.Status, result.Reason = "not_inspected", "Лимит времени правила: "+active[i].Name
			}
			if evaluated["matched"] == true {
				matches = append(matches, core.M{"id": active[i].ID, "name": active[i].Name, "severity": active[i].Config.Severity})
			}
		}
	}
	if err := c.Audit(c.User.Username, "content.inspected", filename, core.M{"status": result.Status, "matches": len(matches)}); err != nil {
		return nil, err
	}
	out := core.M{"status": result.Status, "matches": matches, "key_containers": keys,
		"note": "Содержимое не сохраняется. Сканированные PDF без OCR могут не содержать извлекаемого текста."}
	if strings.TrimSpace(result.Reason) != "" {
		out["reason"] = result.Reason
	}
	return out, nil
}
