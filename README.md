# SafePrompt — offline prompt sanitizer

Paste a prompt → get a redacted copy to send to ChatGPT / Claude / etc. → paste the AI's
answer back → get your real names and numbers restored. Nothing leaves your computer.

## Two ways to run

| | How | Name detection |
|---|---|---|
| **Just the file** | Double-click `safeprompt.html` | Built-in rules + name lists (Kyrgyz, Russian, English) |
| **With the helper** | `python safeprompt_server.py` | Rules **plus** local AI models (spaCy) — catches names that aren't in any list |

### Helper setup (once, needs internet only for this step)

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt          # Windows: .venv\Scripts\pip
.venv/bin/python -m spacy download ru_core_news_sm  # Russian + Kyrgyz (Cyrillic)
.venv/bin/python -m spacy download en_core_web_sm   # English
```

Then, fully offline:

```bash
.venv/bin/python safeprompt_server.py   # opens http://127.0.0.1:8765
```

Better accuracy: install `ru_core_news_md`/`lg` and `en_core_web_md`/`lg` — the helper picks the
largest installed model automatically. No internet machine-wide? Download the model wheels elsewhere
and `pip install` the `.whl` files.

## What it detects

- **People** — «Асанов Айбек Талантбекович», «Асанов А.Б.», «Нурлан уулу Бакыт», «Бакыт байке»,
  Latin «Aibek Asanov», declined forms («Айбекке», «Асановой»), and later bare mentions of the same person
- **Organizations** — «ОсОО «…»», ЖЧК, ИП …, `… LLC/Ltd/Inc` (+ AI model)
- **Kyrgyz IDs** — 14-digit ПИН (checks the embedded birth date), company INN, ID-card/passport
  (`ID1234567`, `AN1234567`), car plates (`01 KG 123 ABC`), birth dates next to «дата рождения/туулган күнү/DOB»
- **Contact** — +996 / 0XXX phones, international phones, emails
- **Money** — bank cards (Luhn-checked, incl. Элкарт), «р/с / эсеп» accounts, IBAN (checksum), crypto wallets (incl. USDT-TRC20)
- **Secrets** — OpenAI/Anthropic/AWS/GitHub/Google/Stripe/Telegram-bot keys, JWTs, `password=`/«пароль:»/«сырсөз:»,
  `DB_PASSWORD=…`, connection strings, private-key blocks, random-looking tokens
- **Addresses** — «ул. Токтогула, д. 125, кв. 5», «мкр. Джал 12-45», «Токтогул көчөсү 125», «125 Main Street»
- **Network** — IPv4/IPv6, MAC
- **Cities & places** — only with the AI helper; off by default (rarely identifying)

## Using it

- **Placeholders / Fake values** toggle (top right). Placeholders: `[PERSON_1]`, `[PHONE_1]`.
  Fake values: realistic stand-ins (Cyrillic names for Cyrillic names, `+996 700 100 001`, `user1@example.com`).
- The same person/number always gets the same tag, so the AI can still follow who is who.
- **Click a highlight** to keep that item visible; click again to redact it.
- **Missed something?** Select it in your prompt → *Redact selection* (every occurrence, this session).
- **Settings → Always redact / Never redact** for permanent lists (your company, clients, codenames;
  or public names you want left alone). `ORG: Name` / `PERSON: Name` sets the type.
- **Copy** (or Ctrl/Cmd+Shift+C) — this also "locks" the numbering so restore works later.
- **Restore** — paste the AI's reply; placeholders and fake values (even «Тимурке», `PERSON_1`
  without brackets) are swapped back.
- **New session** forgets all mappings. Closing the tab does too — prompts are never saved.
  Only your lists and toggles are remembered (untick "Remember" to disable that).

## Privacy guarantees

- The page has a Content-Security-Policy that forbids loading or sending anything to any other site;
  there are no external fonts, scripts or images.
- The helper listens on `127.0.0.1` only, rejects requests from other websites (Host/Origin checks),
  and never logs or stores text.
- Everything is two readable files: `safeprompt.html` and `safeprompt_server.py`.

## Limits

- Detection is best-effort: always glance at the highlighted output before sending.
- Names written only in ALL CAPS, or unusual names with no surname next to them, can be missed
  without the AI helper — use *Redact selection* or the Always-redact list.
- Fake-value mode replaces inflected names with the base fake name (grammar may look off to the AI).
