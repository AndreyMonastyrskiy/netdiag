package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	nl       = "\n"
	useColor = true
)

func init() {
	if runtime.GOOS == "windows" {
		nl = "\r\n"
	}
}

// ---------- Конфигурация ----------

type Config struct {
	TimeoutMS    int           `json:"timeout_ms"`
	ColorEnabled bool          `json:"color_enabled"`
	Colors       ColorConfig   `json:"colors"`
	Display      DisplayConfig `json:"display"`
	Checks       []CheckConfig `json:"checks"`
}

type ColorConfig struct {
	Success string `json:"success"`
	Failure string `json:"failure"`
	Hint    string `json:"hint"` // цвет блока рекомендаций (по умолчанию yellow)
}

type DisplayConfig struct {
	ShowTarget  bool `json:"show_target"`
	ShowLatency bool `json:"show_latency"`
	ShowDetail  bool `json:"show_detail"`
	ShowPath    bool `json:"show_path"`
	ShowSummary bool `json:"show_summary"`
	Pause       bool `json:"pause"`
	AutoResize  bool `json:"auto_resize"` // растягивать окно терминала под вывод
}

type CheckConfig struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	Target         string `json:"target"`
	Port           int    `json:"port,omitempty"`
	ExpectedStatus int    `json:"expected_status,omitempty"`
	TimeoutMS      int    `json:"timeout_ms,omitempty"`
	ErrorHint      string `json:"error_hint,omitempty"`
}

type Result struct {
	Check   CheckConfig
	Success bool
	Latency time.Duration
	Detail  string
}

// ---------- Цвета ----------

var colorMap = map[string]string{
	"red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
	"blue": "\033[34m", "magenta": "\033[35m", "cyan": "\033[36m",
	"white": "\033[37m", "reset": "\033[0m",
}

func c(text, color string) string {
	if !useColor {
		return text
	}
	code, ok := colorMap[strings.ToLower(color)]
	if !ok {
		return text
	}
	return code + text + colorMap["reset"]
}

// ---------- main ----------

func main() {
	configPath := flag.String("config", "config.json", "путь к конфигу")
	noColor := flag.Bool("no-color", false, "отключить цвета")
	noResize := flag.Bool("no-resize", false, "не изменять размер окна")
	noPause := flag.Bool("no-pause", false, "не ждать Enter в конце")
	pauseFlag := flag.Bool("pause", false, "принудительная пауза в конце")
	flag.Parse()

	ansiOK := enableANSI()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка загрузки конфига: %v%s", err, nl)
		waitForExit()
		os.Exit(1)
	}

	useColor = ansiOK && cfg.ColorEnabled && !*noColor

	// Запускаем все проверки подряд, без пропусков
	results := make([]Result, 0, len(cfg.Checks))
	for _, check := range cfg.Checks {
		results = append(results, runCheck(check, cfg.TimeoutMS))
	}

	// Рендерим весь вывод в буфер — чтобы знать точное количество строк
	// и при необходимости растянуть окно терминала
	var buf bytes.Buffer
	renderOutput(&buf, results, cfg)

	if cfg.Display.AutoResize && !*noResize {
		lineCount := strings.Count(buf.String(), "\n") + 3
		resizeTerminal(lineCount, 100)
	}

	os.Stdout.Write(buf.Bytes())

	shouldPause := (*pauseFlag || cfg.Display.Pause) && !*noPause
	if shouldPause {
		waitForExit()
	}
}

// ---------- Конфиг ----------

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		TimeoutMS:    3000,
		ColorEnabled: true,
		Colors: ColorConfig{
			Success: "green",
			Failure: "red",
			Hint:    "yellow",
		},
		Display: DisplayConfig{
			ShowTarget:  true,
			ShowLatency: true,
			ShowDetail:  true,
			ShowPath:    false, // по умолчанию выключено — компактнее
			ShowSummary: true,
			Pause:       true,
			AutoResize:  true,
		},
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if cfg.TimeoutMS <= 0 {
		cfg.TimeoutMS = 3000
	}
	return cfg, nil
}

// ---------- Проверки ----------

func runCheck(check CheckConfig, defaultTimeoutMS int) Result {
	timeoutMS := check.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = defaultTimeoutMS
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond

	start := time.Now()
	var detail string
	var err error

	switch strings.ToLower(check.Type) {
	case "icmp":
		detail, err = checkICMP(check.Target, timeout)
	case "tcp":
		detail, err = checkTCP(check.Target, check.Port, timeout)
	case "http", "https":
		detail, err = checkHTTP(check.Target, check.ExpectedStatus, timeout)
	case "tls":
		detail, err = checkTLS(check.Target, check.Port, timeout)
	case "dns":
		detail, err = checkDNS(check.Target, timeout)
	default:
		err = fmt.Errorf("неизвестный тип проверки: %s", check.Type)
	}

	res := Result{
		Check:   check,
		Success: err == nil,
		Latency: time.Since(start),
		Detail:  detail,
	}
	if err != nil && detail == "" {
		res.Detail = err.Error()
	}
	return res
}

func checkICMP(host string, timeout time.Duration) (string, error) {
	ms := int(timeout.Milliseconds())
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("ping", "-n", "1", "-w", fmt.Sprint(ms), host)
	case "darwin":
		cmd = exec.Command("ping", "-c", "1", "-W", fmt.Sprint(ms), host)
	default:
		sec := int(timeout.Seconds())
		if sec < 1 {
			sec = 1
		}
		cmd = exec.Command("ping", "-c", "1", "-W", fmt.Sprint(sec), host)
	}
	if err := cmd.Run(); err != nil {
		return "нет ответа на ping", fmt.Errorf("узел не отвечает")
	}
	return "ping ok", nil
}

func checkTCP(host string, port int, timeout time.Duration) (string, error) {
	if port == 0 {
		return "", fmt.Errorf("порт не задан")
	}
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "timeout", err
	}
	conn.Close()
	return "порт открыт", nil
}

func checkHTTP(url string, expectedStatus int, timeout time.Duration) (string, error) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get(url)
	if err != nil {
		return "нет ответа", err
	}
	defer resp.Body.Close()
	detail := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if expectedStatus != 0 && resp.StatusCode != expectedStatus {
		return detail, fmt.Errorf("ожидался %d", expectedStatus)
	}
	return detail, nil
}

func checkTLS(host string, port int, timeout time.Duration) (string, error) {
	if port == 0 {
		port = 443
	}
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return "TLS не установлен", err
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "TLS ok", nil
	}
	days := int(time.Until(certs[0].NotAfter).Hours() / 24)
	if days < 0 {
		return fmt.Sprintf("сертификат истёк %d дн. назад", -days), fmt.Errorf("cert expired")
	}
	return fmt.Sprintf("TLS ok, cert %d дн.", days), nil
}

func checkDNS(host string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return "не разрешается", err
	}
	return fmt.Sprintf("%d адрес(ов)", len(addrs)), nil
}

// ---------- Рендер ----------

func renderOutput(buf *bytes.Buffer, results []Result, cfg *Config) {
	// 1. Строки проверок
	for i, r := range results {
		buf.WriteString(formatCheckLine(i, len(results), r, cfg))
		buf.WriteString(nl)
	}

	// 2. Путь (опционально)
	if cfg.Display.ShowPath {
		buf.WriteString(nl)
		buf.WriteString(renderPath(results, cfg))
	}

	// 3. Итог
	buf.WriteString(nl)
	buf.WriteString(renderSummary(results, cfg))

	// 4. Рекомендация для первого сбоя
	for _, r := range results {
		if !r.Success {
			if hint := strings.TrimSpace(r.Check.ErrorHint); hint != "" {
				buf.WriteString(nl)
				buf.WriteString(renderRecommendationBox(hint, cfg))
			}
			break
		}
	}
}

func formatCheckLine(i, total int, r Result, cfg *Config) string {
	parts := []string{fmt.Sprintf("[%d/%d]", i+1, total)}

	if r.Success {
		parts = append(parts, c("✓", cfg.Colors.Success))
	} else {
		parts = append(parts, c("✗", cfg.Colors.Failure))
	}

	parts = append(parts, padRight(truncate(r.Check.Name, 24), 24))

	if cfg.Display.ShowTarget {
		target := r.Check.Target
		if r.Check.Port > 0 {
			target = fmt.Sprintf("%s:%d", target, r.Check.Port)
		}
		parts = append(parts, padRight(truncate(target, 26), 26))
	}

	if cfg.Display.ShowLatency {
		parts = append(parts, fmt.Sprintf("%6d ms", r.Latency.Milliseconds()))
	}

	line := strings.Join(parts, " ")

	if !r.Success && cfg.Display.ShowDetail && r.Detail != "" {
		detail := r.Detail
		if idx := strings.IndexByte(detail, '\n'); idx >= 0 {
			detail = detail[:idx]
		}
		line += "  " + c(truncate(detail, 28), cfg.Colors.Failure)
	}
	return line
}

func renderPath(results []Result, cfg *Config) string {
	var sb strings.Builder
	sb.WriteString("Путь: ")
	for i, r := range results {
		if i > 0 {
			sb.WriteString(" → ")
		}
		if r.Success {
			sb.WriteString(c("✓", cfg.Colors.Success) + " " + truncate(r.Check.Name, 16))
		} else {
			sb.WriteString(c("✗", cfg.Colors.Failure) + " " + truncate(r.Check.Name, 16))
		}
	}
	sb.WriteString(nl)
	return sb.String()
}

func renderSummary(results []Result, cfg *Config) string {
	total := len(results)
	ok := 0
	firstFail := -1
	for i, r := range results {
		if r.Success {
			ok++
		} else if firstFail == -1 {
			firstFail = i
		}
	}

	var sb strings.Builder
	sb.WriteString(strings.Repeat("=", 74) + nl)

	if firstFail == -1 {
		sb.WriteString(c(fmt.Sprintf("ИТОГ: все проверки пройдены (%d/%d)  |  %s",
			ok, total, time.Now().Format("02.01.2006 15:04")), cfg.Colors.Success) + nl)
		return sb.String()
	}

	sb.WriteString(c(fmt.Sprintf("ИТОГ: пройдено %d из %d, проблем: %d  |  %s",
		ok, total, total-ok, time.Now().Format("02.01.2006 15:04")), cfg.Colors.Failure) + nl)

	var prev string
	if firstFail == 0 {
		prev = "рабочее место"
	} else {
		prev = results[firstFail-1].Check.Name
	}
	sb.WriteString(fmt.Sprintf("Первый сбой на участке: «%s» → «%s»",
		prev, results[firstFail].Check.Name) + nl)
	return sb.String()
}

func renderRecommendationBox(hint string, cfg *Config) string {
	const innerWidth = 70
	const textWidth = innerWidth - 4 // отступы "  " слева и справа

	hintColor := cfg.Colors.Hint
	if hintColor == "" {
		hintColor = "yellow"
	}

	lines := wrapText(hint, textWidth)

	var sb strings.Builder
	border := "+" + strings.Repeat("-", innerWidth) + "+"
	header := "|" + padRight("  РЕКОМЕНДАЦИЯ", innerWidth) + "|"

	sb.WriteString(c(border, hintColor) + nl)
	sb.WriteString(c(header, hintColor) + nl)
	sb.WriteString(c(border, hintColor) + nl)

	for _, line := range lines {
		content := "  " + line
		sb.WriteString("|" + padRight(content, innerWidth) + "|" + nl)
	}

	sb.WriteString(c(border, hintColor) + nl)
	return sb.String()
}

// ---------- Утилиты ----------

func padRight(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 3 {
		return string(r[:max])
	}
	return string(r[:max-3]) + "..."
}

func wrapText(text string, width int) []string {
	var result []string
	for _, para := range strings.Split(text, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			result = append(result, "")
			continue
		}
		line := ""
		for _, w := range words {
			if line == "" {
				line = w
			} else if utf8.RuneCountInString(line)+1+utf8.RuneCountInString(w) <= width {
				line += " " + w
			} else {
				result = append(result, line)
				line = w
			}
		}
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

func waitForExit() {
	fmt.Fprintf(os.Stdout, "%sНажмите Enter для выхода...%s", nl, nl)
	fmt.Scanln()
}
