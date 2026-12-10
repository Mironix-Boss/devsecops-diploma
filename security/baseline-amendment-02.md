# Security Baseline Amendment 02

## Дата согласования

10.12.2026

## Причина изменения

При выполнении CI Run 43 Security Gateway
заблокировал три новых обнаружения Trivy Image
с критичностью UNKNOWN.

Все три обнаружения относятся к системному
пакету libc6 версии 2.41-12+deb13u6.

Приложение использует базовый runtime-образ
gcr.io/distroless/nodejs24-debian13.

Поле Fixed Version в отчете Trivy отсутствует.

## Источник дополнения

- Pull Request: 19
- Run number: 43
- Run ID: 48488990032
- Run attempt: 1
- Event: pull_request
- Head SHA: b19aa236b744822348953fad76b725ef03b20917
- Workflow:
  https://github.com/Mironix-Boss/devsecops-diploma/actions/runs/48488990032
- Trivy Image SARIF SHA256:
  ec07ff677461ed7044a4b4776a220c564ef97f31cebf3b8bf685a9015a4e9b19
- Security Gateway result SHA256:
  9f2a047667c53b2a48aa7f08f151e6c7d0a80b31682e49cd171f49ac2af90092

## Состав дополнения

| CVE | Package | Installed version | Severity |
| --- | --- | --- | --- |
| CVE-2026-145112 | libc6 | 2.41-12+deb13u6 | UNKNOWN |
| CVE-2026-146837 | libc6 | 2.41-12+deb13u6 | UNKNOWN |
| CVE-2026-146838 | libc6 | 2.41-12+deb13u6 | UNKNOWN |

Источники для проверки статуса исправлений:

- https://security-tracker.debian.org/tracker/CVE-2026-145112
- https://security-tracker.debian.org/tracker/CVE-2026-146837
- https://security-tracker.debian.org/tracker/CVE-2026-146838

Дополнение ограничено тремя конкретными
обнаружениями Trivy Image.

Исходная критичность UNKNOWN сохранена.

## Идентификаторы обнаружений

- CVE-2026-145112:
  a27bebc27ebf93f32d810a5c640a52c9371b22aa252e0292a4612e288eab7bfe
- CVE-2026-146837:
  f165141c6224eb03958b158566e60e31e6ead02b53f7671a687362c64ed7b714
- CVE-2026-146838:
  271d4b8d4b36ce61ec5403ab3d246baac06dd55380d50a9efc4e1983c8301de9

## Изменение Baseline

| Metric | Previous | Expanded |
| --- | ---: | ---: |
| Total findings | 835 | 838 |
| Unique findings | 822 | 825 |
| Duplicate findings | 13 | 13 |
| Added findings | 0 | 3 |
| Removed findings | 0 | 0 |
| Modified existing findings | 0 | 0 |

Все 822 предыдущие записи сохранены без изменений.

Метаданные source в baseline.json относятся
к первоначальному Baseline. Источник дополнения
зафиксирован в настоящем документе.

SHA256 предыдущего Baseline:

aa26fb5ba1e73e610e503da201507c6cf7f8fe6020bf7d059e04cdf885f7bede

SHA256 расширенного Baseline:

6621990e1ef98c1a8ee3e828afe08a30b4dec8305c60de34889a12dcb83d26b5

## Результаты локальной проверки

Контрольные эксперименты выполнены на полном
наборе из 11 отчетов анализаторов CI Run 43.

Между экспериментами изменялся только Baseline.
Security Policy и логика Gateway не изменялись.

| Metric | Previous | Expanded |
| --- | ---: | ---: |
| Reports | 11 | 11 |
| Current findings | 797 | 797 |
| New | 26 | 23 |
| Existing | 758 | 761 |
| Resolved | 63 | 63 |
| Regressions | 1 | 1 |
| Violations | 3 | 0 |
| Baseline exceptions | 496 | 499 |
| Non-blocking | 286 | 286 |
| Exit code | 1 | 0 |
| Decision | FAIL | PASS |

- Baseline schema validation: PASS.
- Original findings integrity: PASS.
- CI result reproduction: PASS.
- Automated result comparison: 13/13 PASS.
- Security Gateway unit tests: 27/27 PASS.

SHA256 результата первого эксперимента:

9f2a047667c53b2a48aa7f08f151e6c7d0a80b31682e49cd171f49ac2af90092

SHA256 результата второго эксперимента:

7ec8d42d569a7b40031defb6b2ccf462b15c68cc010c46605a77832536201ce1

Результат первого эксперимента побайтово
совпадает с результатом GitHub Actions.

## Принятие исключений

Дополнение согласовано владельцем учебного проекта
10.12.2026.

Исключения распространяются исключительно на учебную
среду OWASP Juice Shop.

Причина временного принятия рисков: отсутствие
сведений об исправленной версии в отчете Trivy
и ограниченное назначение учебной среды.

Срок действия исключений:
2027-02-01, не включая указанную дату, UTC.

Блокировка новых обнаружений UNKNOWN сохранена.

Пороги Security Policy, логика Security Gateway
и правила защиты ветки master не изменены.

При появлении исправленной версии необходимо
обновить базовый образ, повторить сканирование
и пересмотреть соответствующие исключения.

## Ограничения

Фактическая эксплуатируемость уязвимостей
в приложении не проверялась.

Точная причина появления новых обнаружений
между запусками CI 42 и 43 не установлена.

Использование изменяемых тегов базовых образов
и обновляемой базы Trivy ограничивает
воспроизводимость повторного сканирования.

Дополнение Baseline не устраняет уязвимости
и не признает их ложноположительными.

Приложение не предназначено для безопасной
промышленной эксплуатации.

Окончательная проверка дополнения выполняется
в последующем запуске CI/CD.
