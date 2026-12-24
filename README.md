# RedirectAnalyzer — Вебсистема аналізу HTTP-перенаправлень (Тема № 36)

Курсова робота з дисципліни «Основи програмування захищених інформаційних систем» (ВНТУ, кафедра менеджменту та безпеки інформаційних систем).
Виконав: Дремух Андрій Миколайович, група АІ-25б, варіант 36 (розширений рівень).

## Підтримуване середовище та зафіксовані версії (звірено 24.12.2026)
- **ОС / Оболонка:** Windows 11 Pro (`amd64`), Windows PowerShell 5.1; додатково підтримується Linux/macOS (Bash)
- **Go:** `go1.25.5` (`CGO_ENABLED=0`, pure-Go SQLite `modernc.org/sqlite v1.37.0`, `golang.org/x/crypto v0.36.0`)
- **Node.js:** `v24.14.0` (вбудований `node --test` для ES-модулів фронтенду та `eslint v9.39.5` + `eslint-plugin-security v3.0.1`)
- **Python:** `3.14.3` + `selenium 4.44.0` + Google Chrome (браузерні E2E-тести та ручні DAST-перевірки)
- **Навантаження та безпека:** `k6 v2.4.0`, `gosec v2.30.0`, `govulncheck v1.10.0`, `OWASP ZAP 2.17.1`

## Конфігурація та зберігання даних
Усі параметри передаються через прапорці командного рядка або змінні середовища. Зразок без секретів наведено у файлі [`.env.example`](.env.example).

- **Переживають перезапуск (SQLite WAL, `data/redirect_analyzer.db`):** облікові записи (`users`, хеші bcrypt), активні сесії (`sessions`, TTL 24 год), звіти сканувань (`scans`), динамічний чорний список IP/CIDR і доменів (`blacklist`) та журнал аудиту (`audit_logs`, клієнтський IP зберігається як SHA-256 із сіллю `RA_AUDIT_SALT`).
- **Видаляються / не зберігаються на диску:** прострочені сесії автоматично видаляються при зверненні; лічильники частоти запитів (`RateLimit`, 60 запитів/хв) та пул HTTP-з’єднань зберігаються в оперативній пам’яті; якщо `RA_AUDIT_SALT` не задано, генерується ефемерна 32-байтна сіль через `crypto/rand`.

## Встановлення залежностей (без секретів)
```powershell
# PowerShell (Windows)
go mod download
npm ci
Copy-Item .env.example .env
```

```bash
# Bash (Linux / macOS)
go mod download
npm ci
cp .env.example .env
```

## Запуск локального стенду та перевірка готовності
### Windows PowerShell
```powershell
# Термінал 1 — локальний мок-сервер перенаправлень (зовнішній трафік відсутній)
go run ./cmd/mocktarget -addr=127.0.0.1:18081

# Термінал 2 — RedirectAnalyzer (демо-акаунти: user1/UserPass123!, user2/User2Pass123!, admin1/AdminPass123!)
go run ./cmd/server -addr=127.0.0.1:8080 -db=data/local.db -test-allow-target=127.0.0.1:18081

# Перевірка готовності (Термінал 3)
Invoke-RestMethod -Uri http://127.0.0.1:8080/health
```

### Bash (Linux / macOS)
```bash
go run ./cmd/mocktarget -addr=127.0.0.1:18081 &
go run ./cmd/server -addr=127.0.0.1:8080 -db=data/local.db -test-allow-target=127.0.0.1:18081 &
curl -s http://127.0.0.1:8080/health
```

### Контейнерне розгортання (опційно, за наявності Docker)
```bash
docker compose up -d --build
curl -s http://127.0.0.1:8080/health
```

## Контракт HTTP/REST API
Повну специфікацію описано в OpenAPI 3.0 ([`api/openapi.yaml`](api/openapi.yaml)):
- `GET /health` — перевірка готовності сервісу;
- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` — автентифікація (cookie `ra_session` з `HttpOnly; Secure; SameSite=Lax` або заголовок `Authorization: Bearer`);
- `POST /api/analyze` — покрокове трасування перенаправлень (301/302/303/307/308, `meta-refresh`, TLS-інспекція, SSRFGuard, детектор циклів, ліміт 1–15 хопів, обмеження тіла 256 КБ);
- `GET /api/history`, `GET /api/history/{id}` — перегляд власної історії та експорт JSON із контролем власника (захист від IDOR);
- `GET/POST /api/admin/blacklist`, `DELETE /api/admin/blacklist/{id}`, `GET /api/admin/audit`, `GET /api/admin/history` — адміністративні маршрути керування чорним списком IP/CIDR/доменів та перегляду журналу аудиту.

## Відтворюваний запуск усіх перевірок однією командою
```powershell
# Повний набір (gofmt + Unit Go/JS + Integration + Security Regressions + E2E Chrome + SAST + SCA + Secrets + Manual DAST)
# Позначає кожну перевірку як PASS, FAIL або NOT_APPLICABLE та зберігає artifacts/verification-summary.json
powershell -ExecutionPolicy Bypass -File scripts/run-all.ps1

# Додатково ввімкнути обмежений навантажувальний експеримент k6 та/або OWASP ZAP DAST:
powershell -ExecutionPolicy Bypass -File scripts/run-all.ps1 -IncludeLoad -IncludeZap
```

### Запуск окремих наборів перевірок
```powershell
powershell -ExecutionPolicy Bypass -File scripts/test-unit.ps1
powershell -ExecutionPolicy Bypass -File scripts/test-integration.ps1
powershell -ExecutionPolicy Bypass -File scripts/test-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts/test-load.ps1 -ConfirmLocalStand
powershell -ExecutionPolicy Bypass -File scripts/run-sast.ps1 -Phase after
python scripts/run-secrets.py --phase after
python scripts/run-authz-checks.py --phase after
powershell -ExecutionPolicy Bypass -File scripts/run-dast.ps1 -Phase after -ConfirmLocalStand
```

## Обмеження середовища Windows (`-race`) та SCA
- У локальному середовищі Windows `CGO_ENABLED=0` без компілятора GCC/MinGW, тому `go test -race` позначається у зведенні як `NOT_APPLICABLE`. Конкурентний доступ перевірено 50-потоковими інтеграційними тестами (`TestIntegration_Concurrent50Requests`, `TestStore_ScansBlacklistAuditAndConcurrency`), а запуск `CGO_ENABLED=1 go test -race ./...` налаштовано у [`.github/workflows/ci.yml`](.github/workflows/ci.yml) на Linux-раннері.
- У сторонніх Go-залежностях (`modernc.org/sqlite`, `golang.org/x/crypto`) `govulncheck` зафіксував 0 вразливостей; повідомлення щодо стандартної бібліотеки `go1.25.5` задокументовано як залишковий ризик локального тулчейну та перекрито базовим образом `golang:1.26-alpine` у `Dockerfile` та CI.
