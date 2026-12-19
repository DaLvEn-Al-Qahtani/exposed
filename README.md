# exposed

![tests](https://github.com/DaLvEn-Al-Qahtani/exposed/actions/workflows/tests.yml/badge.svg)

Check a website for files and endpoints that are **exposed by mistake** — the low-effort, high-impact stuff that leaks source code, secrets and data:

- **Version control** — `.git/HEAD`, `.git/config`, `.svn/entries`, `.hg/`
- **Secrets / config** — `.env`, `.env.production`, `.aws/credentials`, `id_rsa`, `.npmrc`, `sftp-config.json`
- **Backups & dumps** — `config.php.bak`, `backup.zip`, `database.sql`, `dump.sql`
- **Admin / debug panels** — Spring `actuator/env` & `heapdump`, Symfony `_profiler`, Laravel `telescope`, Yii `debug`
- **Info disclosure** — `phpinfo.php`, Apache `server-status`, `.DS_Store`, `swagger.json`

> ⚠️ **Authorised testing only.** Scan sites **you own or have explicit written permission to test**. `exposed` requests a **fixed checklist** of known paths, **one at a time with a delay** between them — it does not brute-force, crawl, or follow links.

## Why it's low-noise

Every path has an expected content marker. A path only counts as a hit when the response is `200` **and** the body actually looks like the thing (e.g. `.git/config` must contain `[core]`, a SQL dump must contain `CREATE TABLE`). Paths without a marker must return non-HTML content that differs from the site's own "not found" page. This avoids the usual flood of false positives on sites that answer `200` for everything.

## Install

```bash
pip install git+https://github.com/DaLvEn-Al-Qahtani/exposed
pip install truststore   # optional, recommended on Windows
```

Python 3.10+, no required dependencies. Also `python -m exposed`.

## Usage

```bash
exposed example.com
exposed example.com -c vcs -c secrets      # only these categories
exposed example.com -H "Cookie: session=..." --delay 1.0
exposed example.com -f json --fail-on high
exposed --list                             # show the checklist
```

```
https://example.com/   probed 40 paths, 2 exposed

  [HIGH  ] .git/config  (Version control metadata)
           https://example.com/.git/config
           200 text/plain 92B - 200 and body contains expected marker
  [HIGH  ] .env  (Secrets / configuration)
           https://example.com/.env
           200 text/plain 410B - 200 and body contains expected marker
```

`--fail-on high` exits `2` when a high-severity path is exposed — drop it into CI/CD to fail a deploy that would ship a `.git` directory or `.env` file.

### Options

| Option | Description |
|---|---|
| `-c CATEGORY` | Limit to categories: `vcs secrets backup dump config panel info` (repeatable) |
| `-H 'Name: value'` | Extra header, e.g. a session cookie (repeatable) |
| `--delay SECONDS` | Delay between requests (default 0.4) |
| `--list` | Print the checklist and exit |
| `-f text\|json`, `--fail-on SEVERITY`, `--timeout`, `-k`, `--no-color` | |

## Development

```bash
python -m unittest discover -s tests -v
```

Tests run fully offline.

---

## بالعربي

**exposed** تفحص الموقع عن ملفات ومسارات **مكشوفة بالغلط** — الأشياء البسيطة اللي تسرّب الكود والأسرار والبيانات:

- **أنظمة الإصدارات:** `.git` و `.svn`
- **الأسرار والإعدادات:** `.env` و `.aws/credentials` و `id_rsa`
- **النسخ الاحتياطية وقواعد البيانات:** `backup.zip` و `database.sql`
- **لوحات الإدارة والتشخيص:** Spring actuator و Symfony profiler و Laravel telescope
- **تسريب المعلومات:** `phpinfo.php` و `server-status` و `.DS_Store`

> ⚠️ **للاستخدام المصرّح به فقط.** افحص المواقع اللي تملكها أو عندك إذن مكتوب باختبارها. الأداة تطلب **قائمة ثابتة** من المسارات المعروفة، **واحد واحد مع تأخير** بينها، وما تسوي تخمين عنيف ولا زحف على الموقع.

**قليلة الإنذارات الكاذبة:** كل مسار له علامة متوقعة في محتواه، وما يُحتسب إلا لو رجّع 200 ومحتواه فعلاً يطابق المتوقع. و`--fail-on high` يرجّع كود 2 لو انكشف مسار خطير، مفيد في CI.

```bash
python -m exposed example.com -c vcs -c secrets
```

## License

MIT
