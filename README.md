# Decky Speedhack

Плагин для **Decky Loader** (Steam Deck / SteamOS) с функционалом **speedhack по аналогии с Cheat Engine**, поддерживающий **Proton/Wine (Windows-игры) и нативные Linux-игры** как **64-bit (`x86_64`)**, так и **32-bit (`i386`)** — без смены версии Proton и без ручного редактирования Launch Options.

## Возможности
- **Однокнопочное включение** (переключатель в Quick Access Menu).
- **Поддержка 32-bit и 64-bit:** автоматическое определение разрядности целевого процесса (`ELF32` / `ELF64`) и инжект соответствующей библиотеки (`libdecky_speedhack32.so` / `libdecky_speedhack64.so`) единым 64-битным инжектором `decky_injector`.
- **Автоопределение процесса игры** с эвристикой (`SteamAppId`, путь `steamapps/common`, потребление RAM, штраф за `launcher`/`updater`/`crash` и фильтр служебных процессов Wine).
- **Ручной выбор процесса** в выпадающем списке с отображением типа (`Proton` / `Linux`), разрядности (`32-bit` / `64-bit`), PID и RAM.
- **Плавное изменение скорости** (`0.1x` – `10.0x` слайдером с debounce + пресеты `0.5x / 1x / 1.5x / 2x / 3x / 5x`) на чистой целочисленной 64-битной арифметике (без зависимости от FPU/SSE-режима игры и без скачков времени назад).
- **Безопасный режим по умолчанию:** `CLOCK_REALTIME` / `gettimeofday` не масштабируются без явного включения опции, чтобы не ломать таймеры сети и Steam IPC.
- **Безопасный `ptrace`-инжект:** поиск существующего `syscall` / `int 0x80` гаджета без модификации кода игры (с fallback), сохранение/восстановление FPU/XMM-регистров, корректный `orig_rax = -1` и работа внутри Steam Linux Runtime (`bwrap`) через `/proc/<pid>/root/tmp/`.

## Сборка (Windows)
1. **Фронтенд:**
   ```powershell
   pnpm.cmd install
   pnpm.cmd run build
   ```
2. **Нативный бэкенд (Linux `x86_64` + `i386` `.so` и `ptrace`-инжектор через Zig):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\build_backend.ps1
   ```
3. **Упаковка в `.zip` для установки в Decky Loader:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\package_plugin.ps1
   ```

## Сборка (Linux)
```bash
pnpm install && pnpm run build
make -C backend
mkdir -p bin && cp backend/out/* bin/
```

## Установка на Steam Deck
1. Включите **Developer Mode** в настройках Decky Loader.
2. Перейдите во вкладку **Developer → Install Plugin from ZIP File**.
3. Выберите `out/decky-speedhack-v0.1.0.zip`.

> **Важно:** Используйте только в одиночных играх. Инжект в игры с античитами (EasyAntiCheat, BattlEye и др.) может привести к блокировке аккаунта.
