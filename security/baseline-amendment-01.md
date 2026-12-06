# Security Baseline Amendment 01

## Дата согласования

06.12.2026

## Причина изменения

При первоначальном формировании Security Baseline
CodeQL использовал инкрементальный анализ
(diff-informed analysis).

После перехода на полный анализ количество находок
CodeQL JavaScript увеличилось с 51 до 93.

Для обеспечения сопоставимости результатов анализа
в pull request и master отключены:

- CODEQL_ACTION_DIFF_INFORMED_QUERIES
- CODEQL_ACTION_OVERLAY_ANALYSIS

## Источник первоначального Baseline

- Pull Request: 15
- Run ID: 46356883420
- SHA256:
  4a40e12479a71afea15a76e897966e8bf9720b50fd98807b6243b1644a82b0a5

## Источник дополнения

- Pull Request: 17
- Run number: 38
- Run ID: 47529333162
- Run attempt: 1
- CodeQL version: 2.27.6
- Head SHA: 041e51241fb3419f5e6f72d9659f57b464f2b803
- Checkout SHA: d67123b06f83936aabe61be7600e0311c9e76548
- Workflow:
  https://github.com/Mironix-Boss/devsecops-diploma/actions/runs/47529333162
- JavaScript SARIF SHA256:
  9af427fe509a6d6e53c044dfb0d0acd470a30c720be452a25bbfe35a83d8d64c

## Результаты расследования

- Первоначальный анализ CodeQL: 51 находка.
- Полный анализ CodeQL: 93 находки.
- Совпадение fingerprints между PR17 и master: 93 из 93.
- Совпадение блокирующих нарушений: 31 из 31.
- Проверено затронутых файлов: 24.
- Изменено затронутых файлов: 0.

## Состав дополнения

| Severity | Findings |
| --- | ---: |
| CRITICAL | 7 |
| HIGH | 24 |
| MEDIUM | 11 |
| Total | 42 |

Дополнение ограничено находками CodeQL JavaScript.

## Изменение Baseline

| Metric | Original | Expanded |
| --- | ---: | ---: |
| Total findings | 793 | 835 |
| Unique findings | 780 | 822 |
| Duplicate findings | 13 | 13 |
| CodeQL JavaScript | 51 | 93 |

Все 780 первоначальных записей сохранены без изменений.

Метаданные source в baseline.json относятся
к первоначальному Baseline. Источник дополнительных
42 записей зафиксирован в настоящем документе.

SHA256 расширенного Baseline:

aa26fb5ba1e73e610e503da201507c6cf7f8fe6020bf7d059e04cdf885f7bede

## Результаты локальной проверки

- Baseline schema validation: PASS.
- Gitleaks: PASS, no leaks found.
- Security Gateway unit tests: 27/27 PASS.
- Original Baseline: FAIL, 31 violations.
- Expanded Baseline: PASS, 0 violations.

Локальный эксперимент выполнен на комбинированном
наборе отчетов запусков 34 и 38.

## Принятие исключений

Дополнение согласовано владельцем учебного проекта
06.12.2026.

Исключения распространяются исключительно на учебную
среду OWASP Juice Shop.

Срок действия исключений не изменен:
2026-12-09, не включая указанную дату, UTC.

Пороги Security Policy, логика Security Gateway
и правила защиты ветки master не изменены.

## Ограничения

Полный исторический анализ первоначального коммита
не проводился.

Индивидуальная оценка эксплуатируемости находок
не проводилась.

Влияние изменений зависимостей на результаты анализа
полностью не исключено.

Дополнение Baseline не является устранением
уязвимостей или признанием их ложноположительными.

Приложение не предназначено для безопасной
промышленной эксплуатации.

Публичный доступ к намеренно уязвимому приложению
должен быть ограничен.

Окончательная проверка дополнения выполняется
в последующем запуске CI/CD.
