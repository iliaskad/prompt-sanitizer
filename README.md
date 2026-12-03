# SafePrompt — offline prompt sanitizer

Paste a prompt → get a redacted copy to send to ChatGPT / Claude / etc. Nothing leaves your computer.
(The command-line version can also put your real values back into the AI's answer.)

## Three ways to run

| | How | Name detection |
|---|---|---|
| **Browser, just the file** | Double-click `safeprompt.html` | Built-in rules + name lists (Kyrgyz, Russian, English) |
| **Browser, with the helper** | `python safeprompt_server.py` | Rules **plus** local AI models (spaCy) |
| **Command line** | `python safeprompt_cli.py redact prompt.txt` | Rules, plus the AI models if installed |

**Browser requirements:** a current Chrome, Edge or Firefox, or Safari 16.4+ (iPhone/iPad: iOS 16.4+).

### The page doesn't open / nothing happens

- **Download it first.** Clicking `safeprompt.html` on GitHub only shows its source code. Use
  *Download raw file* (or clone the repo), make sure the name ends in **`.html`**, then double-click it.
- **Phone file previews don't run it.** The iPhone Files app / Android file viewers show pages without
  JavaScript. The page now says so; open it in a real browser on a computer instead.
- **Old browser.** If the browser is too old, a red banner at the top now says so and names the versions that work.
- If you see a red "SafePrompt could not start" banner with an error message, that message says what went wrong — include it when reporting a problem.

The page and the CLI share one detection engine (the CLI is a pattern-for-pattern Python port;
`tests/parity.js` checks they find exactly the same things). The CLI needs only Python 3.9+.

### Optional AI name detection (once, needs internet only for this step)

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt          # Windows: .venv\Scripts\pip
.venv/bin/python -m spacy download ru_core_news_sm  # Russian + Kyrgyz (Cyrillic)
.venv/bin/python -m spacy download en_core_web_sm   # English
```

After that, everything runs offline: `.venv/bin/python safeprompt_server.py` opens
http://127.0.0.1:8765, and `.venv/bin/python safeprompt_cli.py …` uses the models automatically
(`--no-ner` to skip them). Better accuracy: install the `_md`/`_lg` models — the largest installed
one is picked automatically.

## Command line

```bash
# Redact: writes prompt.redacted.txt and safeprompt-map.json
python safeprompt_cli.py redact prompt.txt

# Send prompt.redacted.txt to the AI, save its answer as answer.txt, then:
python safeprompt_cli.py restore answer.txt          # -> answer.restored.txt

# Just look: list what would be redacted (exit code 1 if anything is found — handy in scripts)
python safeprompt_cli.py scan notes.md logs/*.txt
```

Try it on the included sample (all data in it is fictional):

```bash
python safeprompt_cli.py redact examples/sample_prompt.txt --show
python safeprompt_cli.py restore examples/sample_ai_reply.txt
```

| Option | What it does |
|---|---|
| `--mode fake` | Realistic fake values instead of `[PERSON_1]` tags |
| `--show` | Print every redaction with line:column and the original value |
| `-o FILE` / `-o -` | Output file / stdout (single input). Input `-` reads stdin: `pbpaste \| python safeprompt_cli.py redact - \| pbcopy` |
| `--map FILE` | Mapping file (default `safeprompt-map.json`). Reused across runs, so the same person keeps the same tag |
| `--no-map` | One-way redaction, no mapping written |
| `--term "ORG: Acme"` / `--deny-file F` | Always redact these terms (inflected forms too) |
| `--allow TERM` / `--allow-file F` | Never redact these |
| `--enable LOCATION` / `--disable IP,ADDRESS` | Turn categories on/off (`LOCATION` is off by default) |
| `scan --json` | Machine-readable findings |

Plain-text files only (`.txt`, `.md`, code, logs, CSV, JSON…), UTF-8 or Windows-1251; output is UTF-8.
For `.docx`/`.pdf`, save as text first.

**The map file contains your real values** (that is how restore works). It is created with
owner-only permissions; keep it private and delete it when you're done, or use `--no-map`.

## What it detects

- **People** — «Асанов Айбек Талантбекович», «Асанов А.Б.», «Нурлан уулу Бакыт», «Бакыт байке»,
  Latin «Aibek Asanov», declined forms («Айбекке», «Асановой», «Жылдыз Маратовной»), and later
  bare mentions of the same person
- **One person, one tag across scripts** — «Айбек Асанов», «Aibek Asanov», «Aybek», «Айбекке» all become
  `[PERSON_1]`. The CLI's `restore` writes back the spelling that matches each line (Cyrillic in Russian/Kyrgyz text,
  Latin in English text), and fake-value mode gives Latin mentions a Latin fake name
- **Organizations** — «ОсОО «…»», ЖЧК, ИП …, `… LLC/Ltd/Inc` (+ AI model)
- **Kyrgyz IDs** — 14-digit ПИН (checks the embedded birth date), company INN, ID-card/passport
  (`ID1234567`, `AN1234567`), car plates (`01 KG 123 ABC`), birth dates next to «дата рождения/туулган күнү/DOB»
- **Contact** — +996 / 0XXX phones, international phones, emails
- **Money** — bank cards (Luhn-checked, incl. Элкарт), «р/с / эсеп» accounts, IBAN (checksum), crypto wallets (incl. USDT-TRC20)
- **Secrets** — OpenAI/Anthropic/AWS/GitHub/Google/Stripe/Telegram-bot keys, JWTs, `password=`,
  «пароль:», «Пароль от почты: …», «сырсөз:», `DB_PASSWORD=…`, connection strings, private-key blocks,
  random-looking tokens
- **Addresses** — «ул. Токтогула, д. 125, кв. 5», «мкр. Джал 12-45», «Токтогул көчөсү 125», «125 Main Street»
- **Network** — IPv4/IPv6, MAC
- **Domains** — company and private sites, including inside links and internal host names. Only the owner's part is
  hidden, so the AI still sees what kind of host it is: `api.acme-trade.kg` → `api.[DOMAIN_1]`,
  `acme.atlassian.net` → `[DOMAIN_2].atlassian.net`, `db01.acme.local` → `db01.[DOMAIN_3]`, `acme.mail.ru` → `[DOMAIN_4].mail.ru`,
  `http://acme-db01:5432` → `http://[DOMAIN_5]:5432` (fake-value mode: `api.site1.example`). Inside a link (`https://…`, `www.…`)
  any ending counts, even unusual ones like `.in` or `.name`; in plain text only real endings do, so `README.md`, `main.cc`,
  `user.name` and `logger.info` stay. Well-known public sites are left as they are: google.com, yandex.ru, mail.ru, github.com,
  t.me, en.wikipedia.org, Kyrgyz news sites, banks and mobile operators, and anything on `gov.kg`. To keep another site
  visible, add it to *Never redact* (`--allow acme.kg`)
- **Accounts in links** — `github.com/[ACCOUNT_1]/repo`, `t.me/[ACCOUNT_2]`, `linkedin.com/in/[ACCOUNT_3]`, `instagram.com/…`,
  `youtube.com/@…`, `medium.com/@…`, `stackoverflow.com/users/…`, and `/users/…`, `/profile/…`, `/@…`, `/~…` on any site.
  Google Docs/Drive file ids in share links become `[SECRET_n]`
- **Cities & places** — only with the AI model; off by default (rarely identifying)

## Using the page

- **Placeholders / Fake values** toggle (top right). The same person/number always gets the same tag.
- **Click a highlight** to keep that item visible; click again to redact it.
- **Missed something?** Select it in your prompt → *Redact selection* (every occurrence, this session).
- **Settings → Always redact / Never redact** for permanent lists. `ORG: Name` / `PERSON: Name` sets the type.
- **Copy** (or Ctrl/Cmd+Shift+C) — this also "locks" the numbering, so the same person keeps the same
  tag in your next prompts during this session.
- **What was replaced** lists each tag with the text it hides.
- **New session** forgets all mappings. Closing the tab does too — prompts are never saved.

## Privacy guarantees

- The page has a Content-Security-Policy that forbids loading or sending anything to any other site;
  there are no external fonts, scripts or images.
- The helper listens on `127.0.0.1` only, rejects requests from other websites (Host/Origin checks),
  and never logs or stores text. The CLI makes no network connections at all.

## Tests

```bash
python -m unittest discover tests      # CLI tests, standard library only
node tests/parity.js                   # page vs CLI give identical findings (needs Node + Playwright)
```

## Limits

- Detection is best-effort: always glance at the output before sending.
- Names written only in ALL CAPS, or unusual first names with no surname next to them, can be missed
  without the AI model — use *Redact selection* / `--term` / the always-redact list.
- Cyrillic↔Latin matching uses common Kyrgyz/Russian transliterations (ж = zh/j, ы = y, й = i/y, х = kh/h…);
  unusual spellings may still get a separate tag. If a person was only ever written in Cyrillic, restore
  puts the Cyrillic spelling back even in English text.
- Fake-value mode replaces inflected names with the base fake name (grammar may look off to the AI).
