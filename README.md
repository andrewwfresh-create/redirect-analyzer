# RedirectAnalyzer — Вебсистема аналізу HTTP-перенаправлень (Тема № 36)

Курсова робота з дисципліни «Основи програмування захищених інформаційних систем» (ВНТУ, ФІТКІ, кафедра МБІС).
Студент: Дремух Андрій М., група АІ-25б, варіант 36 (№ 4 за списком).

## Підтримуване середовище та версії
- **ОС / Оболонка:** Windows 11 (amd64), Windows PowerShell 5.1
- **Go:** `go1.25.5` (`CGO_ENABLED=0`, pure-Go SQLite `modernc.org/sqlite v1.37.0`)
- **Node.js:** `v24.14.0` (для модульних тестів pure-JS графа та `eslint-plugin-security`)
- **Python:** `3.14.3` + `selenium 4.44.0` + Google Chrome (для браузерних E2E-тестів та візуальної перевірки Canvas)
- **k6:** `v2.4.0` (локальне навантажувальне тестування)
- **SAST / SCA / DAST (ЛР №11):** `gosec v2.30.0`, `eslint v9 + eslint-plugin-security v3`, `govulncheck v1.10.0`, `OWASP ZAP 2.17.1`

## Встановлення залежностей (без секретів)
```powershell
go mod download
npm ci
```

## Запуск локального стенду вручну
```powershell
# Термінал 1 — локальний мок-сервер перенаправлень (зовнішній трафік відсутній)
go run ./cmd/mocktarget -addr=127.0.0.1:18081

# Термінал 2 — RedirectAnalyzer (демо-акаунти: user1/UserPass123!, admin1/AdminPass123!)
go run ./cmd/server -addr=127.0.0.1:8080 -db=data/local.db -test-allow-target=127.0.0.1:18081
```

## Відтворюваний запуск тестових наборів (ЛР №10)
```powershell
# 1. Модульні тести Go + покриття + бенчмарк NFR-01 + модульні тести JS
powershell -ExecutionPolicy Bypass -File scripts/test-unit.ps1

# 2. Інтеграційні тести (реальна SQLite БД + HTTP API + SSRFGuard) та повне покриття
powershell -ExecutionPolicy Bypass -File scripts/test-integration.ps1

# 3. Автоматизовані наскрізні тести у реальному браузері Chrome (Selenium)
powershell -ExecutionPolicy Bypass -File scripts/test-e2e.ps1

# 4. Обмежений навантажувальний експеримент k6 (1 пробний + 3 еквівалентні виміри по 50 VUs)
powershell -ExecutionPolicy Bypass -File scripts/test-load.ps1 -ConfirmLocalStand
```

## Розташування машинозчитуваних артефактів
- `artifacts/unit-go.json`, `artifacts/unit-js.txt`, `artifacts/bench-go.txt`, `artifacts/coverage-all-func.txt`
- `artifacts/integration-go.json`
- `artifacts/e2e-results.json`, `artifacts/e2e_canvas_graph.png`
- `artifacts/load/k6-{smoke,run1,run2,run3}.json`, `artifacts/load/load-resources.json`

## Обмеження середовища Windows (`-race`)
У поточному середовищі Windows встановлено `CGO_ENABLED=0` без компілятора GCC/MinGW, тому прапорець `go test -race` недоступний локально. Перевірку конкурентного стану виконано інтеграційним тестом на 50 паралельних горутин (`TestIntegration_Concurrent50Requests`, `TestStore_ScansBlacklistAuditAndConcurrency`), а запуск `CGO_ENABLED=1 go test -race ./...` заплановано у Linux CI-runner у Лабораторній роботі № 12.
