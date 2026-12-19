"""Paths that are commonly exposed by mistake, grouped by what they leak.

Each entry: (path, category, severity, confirm). ``confirm`` is a substring (or
tuple of them) that must appear in the response body for a 200 to count as a
real hit — this filters out catch-all pages and SPAs that return 200 for
everything. When ``confirm`` is None, a 200/206 with a non-HTML content-type is
treated as a hit.
"""

from __future__ import annotations

CATEGORIES = {
    "vcs": "Version control metadata",
    "secrets": "Secrets / configuration",
    "backup": "Backup / archive",
    "dump": "Database / data dump",
    "config": "Framework / server config",
    "panel": "Admin / debug endpoint",
    "info": "Information disclosure",
}

# (path, category, severity, confirm-substring-or-None)
PATHS: tuple[tuple[str, str, str, object], ...] = (
    (".git/HEAD", "vcs", "high", "ref:"),
    (".git/config", "vcs", "high", "[core]"),
    (".gitignore", "vcs", "low", None),
    (".svn/entries", "vcs", "high", None),
    (".hg/requires", "vcs", "medium", None),
    (".env", "secrets", "high", ("=", "APP_", "DB_", "SECRET", "KEY")),
    (".env.local", "secrets", "high", "="),
    (".env.production", "secrets", "high", "="),
    ("config.php.bak", "backup", "high", "<?php"),
    ("wp-config.php.bak", "backup", "high", "DB_"),
    ("backup.zip", "backup", "medium", None),
    ("backup.sql", "dump", "high", ("CREATE TABLE", "INSERT INTO", "DROP TABLE")),
    ("database.sql", "dump", "high", ("CREATE TABLE", "INSERT INTO")),
    ("dump.sql", "dump", "high", ("CREATE TABLE", "INSERT INTO")),
    ("docker-compose.yml", "config", "medium", ("services:", "image:")),
    ("Dockerfile", "config", "low", ("FROM ", "RUN ")),
    ("phpinfo.php", "info", "high", "phpinfo()"),
    ("info.php", "info", "high", "phpinfo()"),
    ("server-status", "info", "medium", "Apache Server Status"),
    ("actuator", "panel", "medium", ("_links", "health")),
    ("actuator/env", "panel", "high", ("propertySources", "systemEnvironment")),
    ("actuator/health", "panel", "low", ("status", "UP")),
    ("actuator/heapdump", "panel", "high", None),
    ("debug/default/view", "panel", "high", "Yii"),
    ("_profiler", "panel", "medium", ("Symfony", "Profiler")),
    ("telescope/requests", "panel", "medium", "Telescope"),
    (".DS_Store", "info", "low", None),
    ("package.json", "info", "low", ("\"dependencies\"", "\"name\"")),
    ("composer.json", "info", "low", ("\"require\"", "\"name\"")),
    ("phpunit.xml", "config", "low", "<phpunit"),
    ("web.config", "config", "medium", "<configuration"),
    (".htaccess", "config", "medium", None),
    ("robots.txt", "info", "low", None),
    (".aws/credentials", "secrets", "high", ("aws_access_key", "[default]")),
    ("id_rsa", "secrets", "high", "PRIVATE KEY"),
    ("sftp-config.json", "secrets", "high", ("\"host\"", "\"password\"")),
    (".npmrc", "secrets", "medium", ("_authToken", "registry")),
    ("swagger.json", "info", "low", ("swagger", "openapi")),
    ("openapi.json", "info", "low", ("openapi", "paths")),
    (".well-known/security.txt", "info", "low", None),
)
