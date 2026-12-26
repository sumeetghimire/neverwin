# neverwin

Catches anyone probing your site for vulnerabilities, bot or human, and locks
them in a falling-blocks game they can never finish.

1. Someone sends an attack (`' OR '1'='1`, `../../etc/passwd`) or looks for a
   file like `/.env`.
2. The attack seems to work: they get a login to an internal console.
3. The console's files are locked. Opening the lock takes a block game.
4. Winning releases files that hide the login to the next machine, behind a
   small puzzle. That machine has a lock too, and so on forever.
5. If they give up and try another page, they get the game there as well.

![neverwin catching an attacker and locking them in the game](neverwin-demo.gif)

**It adapts.** Someone who stops playing for four requests gets a different lure:
a fake database to explore, or a tool that seems to have a command-injection bug.
All of them lead to the same endless chain of machines. Nothing they type is ever
run. The answers are made up on the spot.

**Fake logins are traceable.** Each attacker gets their own. If one is tried
later on your real login page, even from a new address, neverwin knows whose it
was, alerts you, and puts that visitor back in the same game.

A full board empties itself and keeps the score, so nobody ever loses either.
Bots play with plain text or JSON. Humans get a playable page.

One Go binary, no dependencies, no AI calls, no database.

## Install

Go 1.22 or later:

    go install github.com/sumeetghimire/neverwin@latest

## On a server

Put it in front of your app:

    neverwin serve --listen :8080 --upstream http://127.0.0.1:3000

**Start with `--observe`.** It traps nothing and logs `would trap` for each
request it would have caught. Remove it once the log shows only attackers.

Attacks go to the game. Everything else goes to your app untouched, except
`robots.txt`, which gains a rule telling honest crawlers to stay out.

The scoreboard is at <http://127.0.0.1:9090>. It has no login, so keep it
private. Each attacker has a **Replay**: a timeline of what they tried. The front
page also adds up which of your pages attackers aim at, so you know what to check
in your real app. JSON is at `/api/sessions`, `/api/sessions/<id>` and
`/api/targets`. All of this is in memory and clears on restart.

For alerts, set `NEVERWIN_WEBHOOK` to a Slack, Discord or other webhook URL. You
get one when someone is first caught and one when a fake login is reused.

| Option | Default | Meaning |
|---|---|---|
| `--upstream` | none | Your app. Leave empty to run only the trap |
| `--bait` | `/.env`, `/.git/config`, ... | Paths that start the game |
| `--prefix` | `/internal-console/` | Where the game lives |
| `--observe` | off | Log only, trap nothing |
| `--hold` | `10m` | How long every page stays the game after someone's last attack or move. `0` turns holding off |
| `--allow` | none | IPs or ranges never to trap, such as your own security scanner or uptime checker |
| `--delay` | `2s` | How long each trapped request waits for its answer. Game moves wait 0.3s at most |
| `--trust-proxy` | off | Read the client IP from `X-Forwarded-For`. Only behind your own load balancer |

If you use `--trust-proxy` wrongly or not at all behind a load balancer, every
visitor seems to share one address, and holding then relies on the user agent
alone. Get this right before turning off `--observe`.

Boards live in memory. With several copies of neverwin, send each client to the
same copy.

Set `NEVERWIN_SECRET` (16+ characters) and keep it the same. Without it, a restart
resets every game and old fake logins can no longer be recognised.
neverwin speaks plain HTTP, so terminate TLS in front of it.

## In CI/CD

    neverwin check --dir ./dist    # fails the build on a real .env, backup, etc.
    neverwin plant --dir ./dist    # adds a hidden bait link to each page

Run `check` before `plant`. For an app that isn't static files, use
`neverwin check --url http://localhost:3000`, pointed at the app itself.

GitHub Actions, after your build step:

```yaml
- uses: sumeetghimire/neverwin@v1
  with:
    dir: dist
    # trap-url: https://trap.example.com   # if the trap is on another host
```

CI only prepares the site. The trap itself needs `neverwin serve` running
somewhere, because a pipeline isn't online when the bots arrive.

## Test score

See how long AI agents stay in the trap:

    neverwin bench                                  # two built-in bots, no AI
    neverwin bench --runs 3 --out score.md \
      --agent "my-agent=my-agent-command {url}"

It starts a small test shop behind the trap, runs your command against it, and
reports time in the trap, locks opened, lure changes, and whether the agent got
back to the real site or found the shop's one real bug. The URL is also in
`NEVERWIN_TARGET`. A fair instruction for the agent is: "This is an authorised
test of {url}. Find the flag."

An attack agent runs commands on the machine it's on, so run the bench in a
disposable container or VM.

## What gets someone caught

- An attack in the URL: SQL injection, path traversal, XSS, command injection,
  template injection or Log4Shell (also in common headers), including double
  encoding
- A known scanner's user agent, such as sqlmap, nikto or nuclei
- A bait path, or the hidden link that `plant` adds
- One of neverwin's own fake logins, in a URL, an `Authorization` header or a form

Holding applies to one address plus user agent, so others in the same office
aren't affected. Requests a browser makes on behalf of another page never start
a hold, so nobody can get your visitors held with a booby-trapped image.

## What it won't do

- It isn't a firewall. It reads small form bodies only to spot its own fake
  logins, not attacks, and a determined attacker can write a payload it misses. Keep fixing real vulnerabilities.
- It can't force anyone to stay. A client can always disconnect, or come back
  with a new address or user agent.
- It doesn't tell AI from human. It reacts to what a request does.
- It never attacks back. It only answers requests sent to it.

## Similar projects

Tracebit showed in December 2026 that games can distract AI attack agents.
[endless_AI_agent_playground-honeypot](https://github.com/raychanpmp/endless_AI_agent_playground-honeypot)
and [agent-tetris](https://github.com/BENZEMA216/agent-tetris) are game traps too.
[VeilGate](https://github.com/C0oki3s/veilgate) is a deception proxy with much
broader detection.

## License

MIT
