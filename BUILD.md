# Проверка исходников Desktop

Предварительный снимок 0.20.011 с Core 0.1.0rc5. Готовая Windows-сборка не выпускается. Испытания только на синтетических данных в отдельном окружении; не использовать существующее рабочее хранилище проектов.

## Установка для разработки

Требуется CPython 3.12 x64 (целевой профиль Windows), отдельный клон репозитория и виртуальное окружение. Верхнеуровневые версии зависимостей приведены в pyproject.toml; полный набор wheel с проверенными SHA-256 ещё не утверждён. Команды ниже предназначены для будущих испытаний исходников, а не подтверждают их выполнение. Запускать из корня клона. При ошибке не продолжать.

```powershell
$ErrorActionPreference = 'Stop'
python -m venv .venv
if ($LASTEXITCODE -ne 0) { throw 'Не создано окружение' }
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -e .
if ($LASTEXITCODE -ne 0) { throw 'Не установлены зависимости' }
& $py -m pip install pytest==9.2.0
if ($LASTEXITCODE -ne 0) { throw 'Не установлен pytest' }
& $py scripts/check_tracked_safety.py
if ($LASTEXITCODE -ne 0) { throw 'Проверка состава не пройдена' }
& $py scripts/verify_engine_snapshot.py
if ($LASTEXITCODE -ne 0) { throw 'Проверка снимка Core не пройдена' }
& $py tests/engine28/samples/make_samples.py
if ($LASTEXITCODE -ne 0) { throw 'Не созданы синтетические образцы' }
$env:QT_QPA_PLATFORM = 'offscreen'
# Каждый набор регрессий запускается отдельно.
# Одноимённые вспомогательные MCP-модули не должны смешиваться.
$regression = (Get-Content docs/ENGINE_SNAPSHOT.json -Raw -Encoding UTF8 | ConvertFrom-Json).regression
foreach ($entry in $regression.PSObject.Properties) {
    if ($entry.Name -match '(_git_blob_sha|_sha256|_bytes)$') { continue }
    if ($entry.Value -notmatch '(^|/)test_.*\.py$') { continue }
    & $py -m pytest -q $entry.Value
    if ($LASTEXITCODE -ne 0) { throw "Набор регрессий не пройден: $($entry.Name)" }
}
& $py -m pytest -q tests/test_core.py tests/test_gui.py tests/test_source_preview_identity.py
if ($LASTEXITCODE -ne 0) { throw 'Базовые проверки не пройдены' }
& $py scripts/run_gui_ci.py
if ($LASTEXITCODE -ne 0) { throw 'Регрессии GUI не пройдены' }
```

Скрипт run_gui_ci.py включает тесты test_v*.py, в том числе test_v2_core.py. Синтетические образцы создаются локально в каталоге tests/engine28/samples; не добавлять сгенерированные документы и результаты испытаний в Git. Проверки нативных метаданных и настоящего EXE относятся к бинарному этапу. Тесты исходников не равны испытаниям упакованного EXE.

## Бинарная поставка

Перед отдельным выпуском Windows обязательны: утверждённый хешированный список wheel, чистая установка, полный прогон Core/GUI, проверка старых проектов, PyInstaller onedir, нативная проверка иконки и VERSIONINFO, самопроверка настоящего EXE, README.pdf из README.md той же ревизии, инвентаризация всех вложенных объектов и SBOM, лицензионные тексты и соответствующие исходники, проверка заменяемости Qt-библиотек при применимости LGPL и независимая приёмка. Не публиковать непроверенные пакеты или EXE.

## Кандидат исправления

Проверка person_review включена в tests/test_source_preview_identity.py. Не изменять привязку проекта и не восстанавливать прежние открытые идентификаторы. Профиль обновлённых зависимостей для Windows 3.12.10 x64 требует отдельной побайтовой проверки wheel, повторной проверки OSV и полного прогона тестов. До утверждения кандидата не выпускать EXE.

Изолированный offline-набор запускает Python с -I: установите проверяемый пакет в виртуальное окружение, PYTHONPATH для этих процессов недостаточен. Не отключайте изоляцию и audit hook. Smoke и исторические регрессии не заменяют полный сквозной GUI-тест.

Перед приёмкой подтвердить точную привязку к опубликованному Core из docs/ENGINE_SNAPSHOT.json, выполнить pip check после установки и импорт MainWindow с Python -I. Полный набор тестов запускать без временных диагностических алиасов и на синтетических данных.
