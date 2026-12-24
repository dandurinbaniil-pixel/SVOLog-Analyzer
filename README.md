# SVOLog Analyzer

Offline desktop application for Windows 11 built with Python and PySide6.

## Start

1. Keep the `assets` folder next to `main.py`.
2. Install Python 3.11+.
3. Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

4. Start the application:

```powershell
python main.py
```

## Visual assets

- `assets/airport_background.svg` — local airport background illustration.
- `assets/svolog_logo.svg` — vector application icon and brand mark.
- The interface includes dark and light themes, a redesigned navigation sidebar, equipment cards, statistics cards, and updated tables.

## Important

The app is offline. The airport artwork is stored locally in the repository; no external image or web request is needed at runtime.

The currently implemented analysis workflow is XCT: baggage identity linking, status extraction, event history, raw source lines, error aggregation and basic EVALUATION detection. RCC and СТ are interface placeholders pending representative log samples and confirmed parsing rules. EDTS, EDX, XCT100100T, ASVL C and ASVL B are menu entries only until their log formats are supplied. SVO AI is an optional integration point; the `svolog_ai.py` module is not included in this repository yet.


Текущая версия приложения: **1.3.6**. Тёмная аэропортовая тема, адаптивное окно авторизации, векторные иконки оборудования, кэширование фоновой графики, корректное извлечение статусов из BER-кода и поиск связанной причины отказа и фильтрация багажа по тексту ошибки, корректные цвета статусов багажа, прогресс анализа, переключатель видимости пароля, безопасная первоначальная настройка администратора и регрессионные тесты.


## Run regression tests

```powershell
python -m unittest discover -s tests -v
```

The Windows GitHub Actions workflow runs the same parser regression tests on pushes and pull requests.


## First launch and administrator security

On a new database, the application opens a first-run setup dialog and asks you to create a personal administrator account. The application no longer creates a public, hard-coded default password. Existing user databases are preserved; do not delete `svolog.db` when updating.


For installations upgraded from older releases, existing accounts are intentionally left unchanged. If an administrator password was never changed from an earlier default, update it in **Пользователи** after signing in.
