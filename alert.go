package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Alert struct {
	Event   string    `json:"event"` // "caught" or "reused-login"
	Time    time.Time `json:"time"`
	Session string    `json:"session"`
	IP      string    `json:"ip"`
	Why     string    `json:"why"`
	Request string    `json:"request"`
}

// Alerter posts alerts to a webhook from one goroutine. It never slows a
// request down: if alerts pile up, extra ones are dropped and logged.
type Alerter struct {
	url   *url.URL
	queue chan Alert
	log   *slog.Logger
	gap   time.Duration
}

func NewAlerter(u *url.URL, log *slog.Logger) *Alerter {
	a := &Alerter{url: u, queue: make(chan Alert, 100), log: log, gap: time.Second}
	go a.run()
	return a
}

func (a *Alerter) Send(x Alert) {
	if a == nil {
		return
	}
	select {
	case a.queue <- x:
	default:
		a.log.Warn("alert dropped, too many waiting", "event", x.Event, "ip", x.IP)
	}
}

func (a *Alerter) run() {
	c := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for x := range a.queue {
		res, err := c.Post(a.url.String(), "application/json", bytes.NewReader(a.body(x)))
		switch {
		case err != nil:
			// The error text can contain the webhook URL, which is a secret.
			a.log.Error("alert not delivered: webhook unreachable")
		default:
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			res.Body.Close()
			if res.StatusCode >= 300 {
				a.log.Error("alert not delivered", "status", res.StatusCode)
			}
		}
		time.Sleep(a.gap)
	}
}

// body fits the message to the service. The request text is written by an
// attacker, so it must not be able to ping people or add links.
func (a *Alerter) body(x Alert) []byte {
	msg := fmt.Sprintf("neverwin caught %s (%s): %s", x.IP, x.Why, clip(x.Request, 200))
	if x.Event == "reused-login" {
		msg = fmt.Sprintf("neverwin: a fake login given to attacker %s was used by %s: %s", x.Session, x.IP, clip(x.Request, 200))
	}
	var v any
	switch host := a.url.Hostname(); {
	case host == "hooks.slack.com":
		v = map[string]any{"text": strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(msg), "unfurl_links": false}
	case host == "discord.com" || host == "discordapp.com":
		v = map[string]any{"content": msg, "allowed_mentions": map[string]any{"parse": []string{}}, "flags": 4}
	default:
		v = x
	}
	b, _ := json.Marshal(v)
	return b
}
