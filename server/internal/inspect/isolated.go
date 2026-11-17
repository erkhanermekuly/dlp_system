package inspect

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"time"
)

// Isolated runs the parser in a short-lived child process of this same program (dlp-server inspect-worker): a
// parser that crashes or hangs on a hostile file cannot take the server with it. The child gets no secrets in its
// environment and fifteen seconds (an archive holds many documents, a scan is read by OCR).
func Isolated(filename string, data []byte) Result {
	failed := Result{Status: "not_inspected", Reason: "timeout"}
	program, err := os.Executable()
	if err != nil {
		failed.Reason = "parser_failed"
		return failed
	}
	request, _ := json.Marshal(Request{Filename: filename, Data: base64.StdEncoding.EncodeToString(data)})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, program, "inspect-worker")
	command.Stdin = bytes.NewReader(request)
	command.Env = []string{}
	for _, name := range []string{"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG", "DLP_TESSERACT", "DLP_OCR_LANGUAGES", "TESSDATA_PREFIX", "LD_LIBRARY_PATH"} {
		if value, set := os.LookupEnv(name); set {
			command.Env = append(command.Env, name+"="+value)
		}
	}
	output, err := command.Output()
	if err != nil {
		if ctx.Err() == nil {
			failed.Reason = "parser_failed"
		}
		return failed
	}
	var result Result
	if json.Unmarshal(output, &result) != nil || result.Status == "" {
		failed.Reason = "parser_failed"
		return failed
	}
	return result
}
