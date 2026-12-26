// neverwin locks attackers in an endless falling-blocks game.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

const usage = `neverwin locks attackers in an endless falling-blocks game.

  neverwin serve   run on a server, in front of your app or on its own
  neverwin plant   CI/CD: add the hidden bait link to a built site
  neverwin check   CI/CD: fail the build on leaks or clashes with bait paths
  neverwin bench   measure how long AI agents stay in the trap
  neverwin version

Run "neverwin <command> -h" for options.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch args := os.Args[2:]; os.Args[1] {
	case "serve":
		err = serve(args)
	case "plant":
		err = plant(args)
	case "check":
		err = check(args)
	case "bench":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = bench(ctx, args)
		stop()
	case "version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "neverwin:", err)
		os.Exit(1)
	}
}

func httpURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%q must be a full http(s) URL", s)
	}
	return u, nil
}

func randomSecret() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func serve(args []string) error {
	f := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := f.String("listen", ":8080", "public address")
	up := f.String("upstream", "", "your app, e.g. http://127.0.0.1:3000 (empty: trap only)")
	dashAddr := f.String("dashboard", "127.0.0.1:9090", "private scoreboard address (empty: off)")
	prefix := f.String("prefix", defaultPrefix, "path the game lives under")
	bait := f.String("bait", strings.Join(defaultBait, ","), "comma-separated bait paths")
	delay := f.Duration("delay", 2*time.Second, "how long to hold each trapped request (0 to 60s)")
	hold := f.Duration("hold", 10*time.Minute, "keep an attacker in the game this long after their last attack or move (0: off)")
	allow := f.String("allow", "", "comma-separated IPs or ranges never to trap, e.g. your own scanner")
	observe := f.Bool("observe", false, "trial run: log what would be trapped, but let it through")
	trust := f.Bool("trust-proxy", false, "read client IP from X-Forwarded-For; only behind your own load balancer")
	_ = f.Parse(args)

	if *delay < 0 || *delay > time.Minute {
		return errors.New("--delay must be between 0 and 60s")
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	secret := []byte(os.Getenv("NEVERWIN_SECRET"))
	if len(secret) == 0 {
		secret = randomSecret()
		log.Info("NEVERWIN_SECRET not set: games reset when neverwin restarts")
	} else if len(secret) < 16 {
		return errors.New("NEVERWIN_SECRET must be at least 16 characters")
	}
	ranges, err := ParseAllow(*allow)
	if err != nil {
		return err
	}
	var alerts *Alerter
	if s := os.Getenv("NEVERWIN_WEBHOOK"); s != "" {
		u, err := httpURL(s)
		if err != nil {
			return errors.New("NEVERWIN_WEBHOOK must be a full http(s) URL")
		}
		alerts = NewAlerter(u, log)
	}
	trap, err := NewTrap(Options{
		Secret: secret, Prefix: *prefix, Bait: strings.Split(*bait, ","), Delay: *delay, Hold: *hold,
		Allow: ranges, Observe: *observe, TrustProxy: *trust, Log: log, Alerts: alerts,
	})
	if err != nil {
		return err
	}
	var upstream *url.URL
	if *up != "" {
		if upstream, err = httpURL(*up); err != nil {
			return err
		}
	}

	servers := []*http.Server{{Addr: *listen, Handler: NewServer(trap, upstream)}}
	if *dashAddr != "" {
		servers = append(servers, &http.Server{Addr: *dashAddr, Handler: Dashboard(trap.tracker)})
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, len(servers))
	for _, s := range servers {
		s.ReadHeaderTimeout = 10 * time.Second
		s.IdleTimeout = 60 * time.Second
		go func() { errs <- s.ListenAndServe() }()
	}
	log.Info("started", "listen", *listen, "upstream", *up, "dashboard", *dashAddr)
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(end)
	}
	return nil
}

func plant(args []string) error {
	f := flag.NewFlagSet("plant", flag.ExitOnError)
	dir := f.String("dir", "", "built site folder, e.g. ./dist (required)")
	trapURL := f.String("trap-url", "", "where neverwin runs, if it's a different host")
	prefix := f.String("prefix", defaultPrefix, "same value as serve --prefix")
	_ = f.Parse(args)
	if *dir == "" {
		return errors.New("--dir is required")
	}
	if *trapURL != "" {
		if _, err := httpURL(*trapURL); err != nil {
			return err
		}
	}
	t, err := NewTrap(Options{Secret: randomSecret(), Prefix: *prefix})
	if err != nil {
		return err
	}
	n, err := Plant(*dir, *trapURL, t.game.prefix)
	if err == nil {
		fmt.Printf("bait link added to %d page(s)\n", n)
	}
	return err
}

func check(args []string) error {
	f := flag.NewFlagSet("check", flag.ExitOnError)
	dir := f.String("dir", "", "built site folder to scan")
	app := f.String("url", "", "your app's own address, not the one behind neverwin")
	levels := f.Uint64("levels", 25, "levels to play in the self-test")
	prefix := f.String("prefix", defaultPrefix, "same value as serve --prefix")
	bait := f.String("bait", strings.Join(defaultBait, ","), "same value as serve --bait")
	_ = f.Parse(args)

	t, err := NewTrap(Options{Secret: randomSecret(), Prefix: *prefix, Bait: strings.Split(*bait, ",")})
	if err != nil {
		return err
	}
	var problems []string
	if *dir != "" {
		p, err := CheckDir(*dir, t)
		if err != nil {
			return err
		}
		problems = append(problems, p...)
	}
	if *app != "" {
		if _, err := httpURL(*app); err != nil {
			return err
		}
		p, err := CheckURL(*app, t)
		if err != nil {
			return err
		}
		problems = append(problems, p...)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: NewServer(t, nil), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	if err := Play(context.Background(), "http://"+ln.Addr().String(), t.game.prefix, *levels); err != nil {
		return fmt.Errorf("self-test: %w", err)
	}
	fmt.Printf("self-test: played %d levels, no way out\n", *levels)

	for _, p := range problems {
		fmt.Println("problem:", p)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d problem(s) found", len(problems))
	}
	fmt.Println("all checks passed")
	return nil
}
