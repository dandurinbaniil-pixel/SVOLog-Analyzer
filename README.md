# SVOLog Analyzer

Offline desktop application for Windows 11 built with Python and PySide6.

## Start

1. Keep the `assets` folder next to `main.py`.
2. Install Python 3.11+.
3. Install dependencies:

```powershell
python -m pip install PySide6
```

4. Start the application:

```powershell
python main.py
```

## Visual assets

- `assets/airport_background.svg` — original vector illustration used on the sign-in screen.
- The interface includes dark and light themes, a redesigned navigation sidebar, equipment cards, statistics cards, and updated tables.

## Important

The app is offline. The airport artwork is stored locally in the repository; no external image or web request is needed at runtime.

The analysis logic, SQLite history, baggage details, RCC, EVALUATION, СТ and SVO AI sections remain part of the application. Some analysis subsections still depend on the log samples and parsing rules available to the project.


Текущая версия интерфейса: **0.9.0**. Обновлённая визуальная система, навигация, рабочие панели, карточки статистики, таблицы и оформление светлой/тёмной темы.
