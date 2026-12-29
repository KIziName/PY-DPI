import datetime
import json
import os
import queue
import re
import socket
import sys
import threading
import time
import tkinter as tk
import webbrowser
from dataclasses import replace
from tkinter import filedialog, messagebox, scrolledtext, ttk

from bypass import DpiBypass, _ip_is_local, pydivert
from config import (
    APP_AUTHOR,
    APP_GITHUB,
    APP_TITLE,
    APP_VERSION,
    APPDATA_DIR_NAME,
    AUTO_TEST_CDN_DOMAINS,
    AUTO_TEST_CRITICAL_HOSTS,
    AUTO_TEST_HOST,
    AUTO_TEST_INIT_DELAY,
    AUTO_TEST_MODES,
    AUTO_TEST_SWITCH_DELAY,
    AUTO_TEST_TIMEOUT,
    AUTO_TEST_TTLS,
    CONFIG,
    DEFAULT_DOMAINS,
    DNS_CHECK_DOMAINS,
    DOCS_SECTIONS,
    DOMAIN_GROUPS,
    DOMAIN_MAX_LEN,
    DOMAIN_MIN_LEN,
    DOMAIN_REGEX,
    DOMAINS_FILENAME,
    FAKE_REPEATS_MAX,
    FAKE_REPEATS_MIN,
    MODES,
    MODES_SPLIT,
    RT,
    SETTINGS_FILENAME,
    THEMES,
    TTL_MAX,
    TTL_MIN,
    UI,
)
from helpers import is_admin, on_ui

# Точные паттерны для авто-определения уровня лога.
_ERROR_RE = re.compile(r"(❌|\bошибка\b|\berror\b|^!!)", re.IGNORECASE)
_WARN_RE = re.compile(r"(⚠|\bне\s+удалось\b|\bне\s+завершил)", re.IGNORECASE)
_SUCCESS_RE = re.compile(
    r"(\bок\b|\bготов\b|\bзапущен\b|\bда\b|\bзавершён\b)", re.IGNORECASE)


def _guess_level(msg: str):
    """Эвристика для log() без явного level. Возвращает tag или None."""
    if _ERROR_RE.search(msg):
        return "error"
    if _WARN_RE.search(msg):
        return "warning"
    if _SUCCESS_RE.search(msg):
        return "success"
    return None


class App:
    """Главный класс графического интерфейса программы."""
    
    def __init__(self, root):
        """Инициализация окна, виджетов и внутренних переменных."""
        self.root = root
        root.title(APP_TITLE)
        root.geometry(UI.window_size)
        root.minsize(*UI.window_min_size)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._controls_enabled = True
        self._test_running = False

        # ── Верхняя панель ──────────────────────────────────────────────
        top = ttk.Frame(root, padding=8)
        top.pack(fill=tk.X)

        # 1. Левая часть (Режим и TTL)
        ttk.Label(top, text="Режим:").pack(side=tk.LEFT)
        self.mode_var = tk.StringVar(value=UI.default_mode)
        self.mode_combo = ttk.Combobox(
            top, textvariable=self.mode_var,
            values=MODES, state="readonly", width=UI.mode_combo_width)
        self.mode_combo.pack(side=tk.LEFT, padx=5)

        ttk.Label(top, text="TTL фейка:").pack(side=tk.LEFT, padx=(10, 0))
        self.ttl_var = tk.StringVar(value=str(CONFIG.fake_ttl))
        self.ttl_entry = ttk.Entry(top, textvariable=self.ttl_var, width=4)
        self.ttl_entry.pack(side=tk.LEFT, padx=5)

        # 2. Правая часть 
        right_frame = ttk.Frame(top)
        right_frame.pack(side=tk.RIGHT)

        # Верхний ряд правой части 
        btn_row = ttk.Frame(right_frame)
        btn_row.pack(fill=tk.X, pady=(0, 2))

        # Добавляем кнопки справа налево 
        self.start_btn = ttk.Button(btn_row, text="▶ Старт", command=self.toggle)
        self.start_btn.pack(side=tk.RIGHT)

        ttk.Button(btn_row, text="Сохранить лог", command=self._save_log_to_file
                ).pack(side=tk.RIGHT, padx=5)

        ttk.Button(btn_row, text="Сбросить лог", command=self.clear_log
                ).pack(side=tk.RIGHT, padx=5)

        ttk.Button(btn_row, text="Документация", command=self.show_docs
                ).pack(side=tk.RIGHT)

        # Нижний ряд правой части (Тема)
        theme_row = ttk.Frame(right_frame)
        theme_row.pack(fill=tk.X)

        self.theme_var = tk.StringVar(value="Светлая")
        self.theme_combo = ttk.Combobox(
            theme_row, textvariable=self.theme_var,
            values=("Светлая", "Темная"), state="readonly", width=8)
        self.theme_combo.pack(side=tk.RIGHT)
        self.theme_combo.bind("<<ComboboxSelected>>", self._apply_theme)

        # Текст "Тема:" ставим левее комбобокса
        ttk.Label(theme_row, text="Тема:").pack(side=tk.RIGHT, padx=(0, 5))

        # ── Панель параметров обхода ───────────────────────────────────
        opts = ttk.Frame(root, padding=(8, 0, 8, 8))
        opts.pack(fill=tk.X)

        ttk.Label(opts, text="Split:").pack(side=tk.LEFT)
        self.split_var = tk.StringVar(value=UI.default_split)
        self.split_combo = ttk.Combobox(
            opts, textvariable=self.split_var,
            values=MODES_SPLIT, state="readonly", width=8)
        self.split_combo.pack(side=tk.LEFT, padx=5)

        ttk.Label(opts, text="Fake-повторы:").pack(side=tk.LEFT, padx=(10, 0))
        self.repeats_var = tk.StringVar(value=str(CONFIG.fake_repeats))
        self.repeats_spin = ttk.Spinbox(
            opts, from_=FAKE_REPEATS_MIN, to=FAKE_REPEATS_MAX, width=3,
            textvariable=self.repeats_var)
        self.repeats_spin.pack(side=tk.LEFT, padx=5)

        self.badsum_var = tk.BooleanVar(value=CONFIG.fake_badsum)
        self.badsum_chk = ttk.Checkbutton(
            opts, text="битая сумма фейка", variable=self.badsum_var)
        self.badsum_chk.pack(side=tk.LEFT, padx=(10, 0))

        self.bypass_all_var = tk.BooleanVar(value=False)
        self.bypass_all_chk = ttk.Checkbutton(
            opts, text="обход всего",
            variable=self.bypass_all_var,
            command=self._on_bypass_all_toggle)
        self.bypass_all_chk.pack(side=tk.LEFT, padx=(10, 0))

        # ── Домены ─────────────────────────────────────────────────────
        mid = ttk.LabelFrame(root, text="Домены", padding=5)
        mid.pack(fill=tk.X, padx=8, pady=5)
        
        # Создаем один общий фрейм для всех трех кнопок
        btn_row = ttk.Frame(mid)
        btn_row.pack(fill=tk.X, pady=2, padx=2)
        
        # Кнопка управления доменами
        self.dom_btn = ttk.Button(btn_row, text="⚙ Управление списком доменов", 
                                command=self._open_domains_window)
        self.dom_btn.pack(side=tk.LEFT)

        self.auto_btn = ttk.Button(btn_row, text="⚡Авто-подбор", command=self.run_auto_test)
        self.auto_btn.pack(side=tk.RIGHT,)

        self.diag_btn = ttk.Button(btn_row, text="🩺 Диагностика", command=self.run_diagnostics)
        self.diag_btn.pack(side=tk.RIGHT,)

        # Переменная, где будет храниться актуальный список доменов
        self.current_domains = []
        self.enabled_domains = set()
        self.expanded_domain_groups = set()

        # ── Лог ────────────────────────────────────────────────────────
        bot = ttk.LabelFrame(root, padding=5)
        bot.pack(fill=tk.BOTH, expand=True, padx=8, pady=5)

        log_header = ttk.Frame(bot)
        log_header.pack(fill=tk.X, pady=(0, 5))

        ttk.Label(log_header, text="Лог").pack(side=tk.LEFT)

        self.log_count_var = tk.StringVar(value="Строк: 0")
        self._log_line_count = 0 
        ttk.Label(
            log_header,
            textvariable=self.log_count_var
        ).pack(side=tk.RIGHT)

        self.log_text = scrolledtext.ScrolledText(
            bot,
            height=UI.log_text_height,
            state=tk.DISABLED,
            font=UI.log_font
        )

        self.log_text.pack(fill=tk.BOTH, expand=True)

        # Настройка цветов для лога
        self.log_text.tag_config("error", foreground="#e74c3c")   # Красный
        self.log_text.tag_config("warning", foreground="#f39c12") # Оранжевый
        self.log_text.tag_config("success", foreground="#2ecc71") # Зеленый

        self.status = tk.StringVar(value="Готов")
        ttk.Label(root, textvariable=self.status, relief=tk.SUNKEN,
                anchor="w").pack(fill=tk.X, side=tk.BOTTOM)

        self.stats_line = tk.StringVar(value="")
        ttk.Label(root, textvariable=self.stats_line, relief=tk.SUNKEN,
                anchor="w", font=UI.log_font).pack(fill=tk.X, side=tk.BOTTOM)

        # Очереди для межпоточного взаимодействия: log_queue — сообщения
        # для лога, ui_queue — вызовы методов в UI-потоке.
        self.log_queue = queue.Queue()
        self.ui_queue = queue.Queue()
        self.bypass = None
        self.thread = None
        # Номер поколения: защищает от «поздних» колбэков завершившегося
        # движка, если пользователь уже нажал Старт снова.
        self._bypass_gen = 0
        self._watchdog_id = None
        self._stop_timed_out = False

        self.mode_var.trace_add("write", lambda *_: self._sync_mode_state())

        # Периодические поллеры для UI. Сами перезапускаются в finally.
        self.root.after(UI.log_poll_ms, self._pump_all)
        self.root.after(UI.stats_poll_ms, self._update_stats)

        about_frame = ttk.Frame(root, padding=(8, 0, 8, 8))
        about_frame.pack(fill=tk.X, side=tk.BOTTOM)
        ttk.Button(about_frame, text="О программе", command=self.show_about
                ).pack(side=tk.RIGHT)


        self.log(f"Python: {sys.version.split()[0]}")

        self._load_domains()
        self._load_settings()
        self._sync_mode_state()
        self._apply_theme()

    # ── Окна документации / о программе ───────────────────────────────

    def _center_window(self, win):
        """Центрирует дочернее окно относительно главного окна."""
        win.update_idletasks() # Обновляем размеры, чтобы узнать реальную ширину/высоту
        
        # Получаем координаты и размеры главного окна
        root_x = self.root.winfo_rootx()
        root_y = self.root.winfo_rooty()
        root_w = self.root.winfo_width()
        root_h = self.root.winfo_height()
        
        # Получаем размеры дочернего окна
        win_w = win.winfo_width()
        win_h = win.winfo_height()
        
        # Вычисляем позицию для центрирования
        px = root_x + (root_w - win_w) // 2
        py = root_y + (root_h - win_h) // 2
        
        # Применяем координаты (max(0, ...) защищает от вылета за край экрана)
        win.geometry(f"+{max(px, 0)}+{max(py, 0)}")

    def show_docs(self):
        """Открывает окно с документацией (текст берется из config.py)."""
        win = tk.Toplevel(self.root)
        win.title("Документация")
        win.transient(self.root)
        win.geometry(UI.docs_window_size)
        win.minsize(500, 400)
        self._center_window(win)

        frame = ttk.Frame(win, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)

        txt = scrolledtext.ScrolledText(
            frame, wrap="word", font=("Segoe UI", 9),
            state=tk.NORMAL, bg="#fafafa", relief=tk.FLAT,
            padx=10, pady=8,
        )
        txt.pack(fill=tk.BOTH, expand=True)

        txt.tag_configure("h1", font=("Segoe UI", 13, "bold"),
                        spacing1=10, spacing3=6)
        txt.tag_configure("h2", font=("Segoe UI", 10, "bold"),
                        spacing1=8, spacing3=3)
        txt.tag_configure("p", font=("Segoe UI", 9),
                        lmargin1=8, lmargin2=8, spacing3=2)
        txt.tag_configure("warn", font=("Segoe UI", 9),
                        foreground="#a04000",
                        lmargin1=8, lmargin2=8, spacing3=2)

        for kind, text in DOCS_SECTIONS:
            txt.insert(tk.END, text + "\n", kind)

        txt.config(state=tk.DISABLED)

        btn_row = ttk.Frame(win, padding=(0, 0, 10, 10))
        btn_row.pack(fill=tk.X)
        ttk.Button(btn_row, text="Закрыть", command=win.destroy
                ).pack(side=tk.RIGHT)

        win.bind("<Escape>", lambda e: win.destroy())

    def show_about(self):
        """Открывает окно 'О программе' с версией и ссылкой на GitHub."""
        win = tk.Toplevel(self.root)
        win.title("О программе")
        win.transient(self.root)
        win.resizable(False, False)
        win.grab_set()

        frame = ttk.Frame(win, padding=16)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text=f"Версия: {APP_VERSION}"
                ).pack(anchor="w")

        ttk.Label(frame, text=f"Автор: {APP_AUTHOR}"
                ).pack(anchor="w")

        link_row = ttk.Frame(frame)
        link_row.pack(anchor="w", pady=(10, 0))
        ttk.Label(link_row, text="GitHub: ").pack(side=tk.LEFT)

        link = tk.Label(
            link_row, text=APP_GITHUB,
            fg=UI.link_fg, cursor="hand2",
            font=UI.about_link_font,
        )
        link.pack(side=tk.LEFT)

        def _open(_event=None):
            try:
                webbrowser.open(APP_GITHUB)
            except Exception as e:
                messagebox.showerror(
                    "Ошибка", f"Не удалось открыть ссылку:\n{e}")

        link.bind("<Button-1>", _open)
        link.bind("<Enter>", lambda e: link.config(fg=UI.link_fg_hover))
        link.bind("<Leave>", lambda e: link.config(fg=UI.link_fg))

        ttk.Separator(frame, orient="horizontal").pack(
            fill=tk.X, pady=12)

        ttk.Button(frame, text="Закрыть", command=win.destroy
                ).pack(anchor="e")

        self._center_window(win)

        win.bind("<Escape>", lambda e: win.destroy())

    def _get_settings_path(self):
        """Возвращает путь к файлу настроек в AppData."""
        appdata = os.environ.get('APPDATA')
        if appdata:
            base_dir = os.path.join(appdata, APPDATA_DIR_NAME)
        else:
            base_dir = os.path.join(os.path.expanduser('~'), '.config',
                                    APPDATA_DIR_NAME)
        os.makedirs(base_dir, exist_ok=True)
        return os.path.join(base_dir, SETTINGS_FILENAME)

    
    def _load_settings(self):
        """Загружает настройки из JSON при запуске."""
        path = self._get_settings_path()

        if not os.path.exists(path):
            return

        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)

            if not isinstance(data, dict):
                raise TypeError("Корень JSON должен быть объектом")  

            # Тема
            theme = data.get("theme")
            if isinstance(theme, str) and theme in ("Светлая", "Темная"):
                self.theme_var.set(theme)

            # Режим обхода
            mode = data.get("mode")
            if isinstance(mode, str) and mode in MODES:
                self.mode_var.set(mode)

            # TTL
            ttl = data.get("ttl")
            if isinstance(ttl, int) and not isinstance(ttl, bool):  # noqa: SIM102
                if TTL_MIN <= ttl <= TTL_MAX:
                    self.ttl_var.set(str(ttl))

            # Split
            split_pos = data.get("split")
            if isinstance(split_pos, str) and split_pos in MODES_SPLIT:
                self.split_var.set(split_pos)

            # Повторы
            repeats = data.get("repeats")
            if isinstance(repeats, int) and not isinstance(repeats, bool):  # noqa: SIM102
                if FAKE_REPEATS_MIN <= repeats <= FAKE_REPEATS_MAX:
                    self.repeats_var.set(str(repeats))

            # Булевы параметры
            badsum = data.get("badsum")
            if isinstance(badsum, bool):
                self.badsum_var.set(badsum)

            bypass_all = data.get("bypass_all")
            if isinstance(bypass_all, bool):
                self.bypass_all_var.set(bypass_all)

            # Если параметр отсутствует (старый settings.json), включаем все.
            enabled_domains = data.get("enabled_domains")
            if isinstance(enabled_domains, list):
                self.enabled_domains = {
                    domain
                    for domain in enabled_domains
                    if isinstance(domain, str)
                    and domain in self.current_domains
                }
                # Домены, добавленные в config.py после предыдущего запуска,
                # включаются по умолчанию, не меняя сохранённые настройки.
                self.enabled_domains.update(self._new_default_domains)

            expanded_groups = data.get("expanded_domain_groups")
            if isinstance(expanded_groups, list):
                self.expanded_domain_groups = {
                    name
                    for name in expanded_groups
                    if isinstance(name, str) and name in DOMAIN_GROUPS
                }

        except (OSError, json.JSONDecodeError, ValueError, TypeError) as e:
            self.log(f"⚠ Ошибка загрузки настроек: {e}")

    def _save_settings(self):
        """Сохраняет текущие настройки в JSON (с валидацией)."""
        path = self._get_settings_path()
        temp_path = path + ".tmp"

        # Валидация TTL
        try:
            ttl = int(self.ttl_var.get())
            if not TTL_MIN <= ttl <= TTL_MAX:
                ttl = CONFIG.fake_ttl
        except (ValueError, TypeError):
            ttl = CONFIG.fake_ttl

        # Валидация повторов
        try:
            repeats = int(self.repeats_var.get())
            if not FAKE_REPEATS_MIN <= repeats <= FAKE_REPEATS_MAX:
                repeats = CONFIG.fake_repeats
        except (ValueError, TypeError):
            repeats = CONFIG.fake_repeats

        # Валидация Split
        split_pos = self.split_var.get()
        if split_pos not in MODES_SPLIT:
            split_pos = CONFIG.split_pos

        # Валидация темы и режима
        theme = self.theme_var.get()
        if theme not in ("Светлая", "Темная"):
            theme = "Светлая"

        mode = self.mode_var.get()
        if mode not in MODES:
            mode = UI.default_mode

        data = {
            "theme": theme,
            "mode": mode,
            "ttl": ttl,
            "split": split_pos,
            "repeats": repeats,
            "badsum": self.badsum_var.get(),
            "bypass_all": self.bypass_all_var.get(),
            "enabled_domains": sorted(self.enabled_domains),
            "expanded_domain_groups": sorted(
                self.expanded_domain_groups
            ),
        }

        try:
            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())

            os.replace(temp_path, path)

        except (OSError, TypeError, ValueError) as e:
            self.log(f"❌ Ошибка сохранения настроек: {e}")

            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except OSError:
                pass


    def _get_domains_path(self):
        """Возвращает путь к файлу доменов в папке AppData."""
        appdata = os.environ.get('APPDATA')
        if appdata:
            base_dir = os.path.join(appdata, APPDATA_DIR_NAME)
        else:
            base_dir = os.path.join(os.path.expanduser('~'), '.config',
                                    APPDATA_DIR_NAME)
        os.makedirs(base_dir, exist_ok=True)
        return os.path.join(base_dir, DOMAINS_FILENAME)

    
    def _load_domains(self):
        """Загружает пользовательские домены и добавляет новые из config.py."""
        path = self._get_domains_path()
        self._new_default_domains = set()

        if not os.path.exists(path):
            self.current_domains = list(DEFAULT_DOMAINS)
            self._save_domains_to_file()
            self.enabled_domains = set(self.current_domains)
            return

        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = [line.strip() for line in f if line.strip()]

            # Удаляем дубликаты, сохраняя исходный порядок.
            self.current_domains = list(dict.fromkeys(lines))

            # Подхватываем домены, добавленные в DOMAIN_GROUPS после
            # предыдущего запуска. Пользовательские домены сохраняются.
            existing_domains = set(self.current_domains)
            self._new_default_domains = {
                domain for domain in DEFAULT_DOMAINS
                if domain not in existing_domains
            }
            if self._new_default_domains:
                self.current_domains.extend(
                    domain for domain in DEFAULT_DOMAINS
                    if domain in self._new_default_domains
                )
                self._save_domains_to_file()

            # Восстанавливаем стандартный список, если файл был пустым.
            if not self.current_domains:
                self.current_domains = list(DEFAULT_DOMAINS)
                self.enabled_domains = set(self.current_domains)
                self._save_domains_to_file()
                return

        except (OSError, UnicodeError) as e:
            self.log(f"⚠ Ошибка чтения доменов: {e}")
            self.current_domains = list(DEFAULT_DOMAINS)
            self.enabled_domains = set(self.current_domains)
            return

        # При первом запуске все домены включены.
        self.enabled_domains = set(self.current_domains)

    def _save_domains_to_file(self):
        """Атомарно сохраняет текущий список доменов в AppData."""
        path = self._get_domains_path()
        temp_path = path + ".tmp"

        try:
            with open(temp_path, "w", encoding="utf-8") as f:
                f.write("\n".join(self.current_domains))
                f.flush()
                os.fsync(f.fileno())

            os.replace(temp_path, path)

        except (OSError, UnicodeError, TypeError) as e:
            self.log(f"❌ Ошибка сохранения доменов: {e}")

            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except OSError:
                pass

    def _clean_domain(self, raw_domain):
        """Максимально строгая очистка и валидация домена (только латиница)."""
        if not raw_domain:
            return None
            
        # 1. Убираем все невидимые символы (пробелы, табы, переносы) по краям
        d = raw_domain.strip().lower()
        if not d:
            return None
        
        # 2. Убираем протоколы (http://, https://) и www.
        d = re.sub(r'^https?://', '', d)
        d = re.sub(r'^www\.', '', d)
        
        # 3. Отрезаем пути, порты и якоря (всё, что после /, :, ?)
        d = re.split(r'[/:?#]', d, maxsplit=1)[0]
        
        # 4. Проверка длины (стандарт DNS)
        if len(d) > DOMAIN_MAX_LEN or len(d) < DOMAIN_MIN_LEN:
            return None

        # 5. Строгая проверка регуляркой
        if re.match(DOMAIN_REGEX, d):
            return d
            
        return None

    def _open_domains_window(self):
        """Открывает окно управления группами и отдельными доменами."""
        win = tk.Toplevel(self.root)
        win.title("Управление доменами")
        win.geometry(UI.dom_window_size)
        self._center_window(win)
        win.transient(self.root)
        win.grab_set()

        frame = ttk.Frame(win, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(
            frame,
            text=(
                "Включайте обход для целых групп или отдельных доменов. "
                "Группы можно раскрывать."
            ),
        ).pack(anchor="w")

        list_frame = ttk.Frame(frame)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=(4, 8))

        columns = ("state", "domain")
        domain_tree = ttk.Treeview(
            list_frame,
            columns=columns,
            show="tree headings",
            selectmode="extended",
        )
        domain_tree.heading("#0", text="Сервис")
        domain_tree.heading("state", text="Обход")
        domain_tree.heading("domain", text="Домен")
        domain_tree.column("#0", width=180, minwidth=130, stretch=False)
        domain_tree.column("state", width=90, minwidth=90, stretch=False)
        domain_tree.column("domain", width=260, minwidth=160, stretch=True)

        scrollbar = ttk.Scrollbar(
            list_frame,
            orient=tk.VERTICAL,
            command=domain_tree.yview,
        )
        domain_tree.configure(yscrollcommand=scrollbar.set)
        domain_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Локальная копия: изменения применяются только после сохранения.
        enabled_domains = set(self.enabled_domains)

        group_roots = DOMAIN_GROUPS

        def get_group(domain):
            """Возвращает точную группу домена из config.py."""
            for group_name, domains in group_roots.items():
                if domain in domains:
                    return group_name
            return "Остальные"

        def domains_by_group():
            """Группирует текущие домены по конфигурации."""
            grouped = {name: [] for name in group_roots}
            grouped["Остальные"] = []

            for domain in sorted(current_domains):
                grouped[get_group(domain)].append(domain)

            return {
                name: domains
                for name, domains in grouped.items()
                if domains
            }

        current_domains = list(self.current_domains)
        group_iids = {}

        def refresh_tree():
            """Перестраивает дерево, сохраняя раскрытие и выделение."""
            selected_items = set(domain_tree.selection())
            focused_item = domain_tree.focus()

            for group_iid in group_iids:
                group_name = group_iid[len("group:"):]
                if domain_tree.item(group_iid, "open"):
                    self.expanded_domain_groups.add(group_name)
                else:
                    self.expanded_domain_groups.discard(group_name)

            existing_items = domain_tree.get_children()
            if existing_items:
                domain_tree.delete(*existing_items)
            group_iids.clear()

            for group_name, domains in domains_by_group().items():
                group_iid = "group:" + group_name
                group_iids[group_iid] = domains
                enabled_count = sum(
                    domain in enabled_domains for domain in domains
                )
                if enabled_count == len(domains):
                    state = "Включён"
                elif enabled_count == 0:
                    state = "Отключён"
                else:
                    state = "Частично"

                domain_tree.insert(
                    "",
                    tk.END,
                    iid=group_iid,
                    text=f"{group_name} ({len(domains)})",
                    values=(state, ""),
                    open=group_name in self.expanded_domain_groups,
                )

                for domain in domains:
                    domain_tree.insert(
                        group_iid,
                        tk.END,
                        iid="domain:" + domain,
                        text="",
                        values=(
                            "Включён" if domain in enabled_domains
                            else "Отключён",
                            domain,
                        ),
                    )

            valid_items = [
                item_id
                for item_id in selected_items
                if domain_tree.exists(item_id)
            ]
            if valid_items:
                domain_tree.selection_set(valid_items)

            if focused_item and domain_tree.exists(focused_item):
                domain_tree.focus(focused_item)
                domain_tree.see(focused_item)

        def selected_domains():
            """Возвращает домены, соответствующие выделенным строкам."""
            result = set()
            for item_id in domain_tree.selection():
                if item_id in group_iids:
                    result.update(group_iids[item_id])
                elif item_id.startswith("domain:"):
                    result.add(item_id[len("domain:"):])
            return result

        def set_selected_state(enabled):
            """Включает или отключает выбранные группы и домены."""
            selected = selected_domains()
            if not selected:
                return

            if enabled:
                enabled_domains.update(selected)
            else:
                enabled_domains.difference_update(selected)

            refresh_tree()

        def remember_group_state(event=None):
            """Запоминает раскрытие после обработки события Treeview."""
            def sync_state():
                for group_iid in group_iids:
                    group_name = group_iid[len("group:"):]
                    if domain_tree.item(group_iid, "open"):
                        self.expanded_domain_groups.add(group_name)
                    else:
                        self.expanded_domain_groups.discard(group_name)

            win.after_idle(sync_state)

        def remember_all_group_states(event=None):
            """Синхронизирует состояние всех групп перед закрытием окна."""
            for group_iid in group_iids:
                group_name = group_iid[len("group:"):]
                if domain_tree.item(group_iid, "open"):
                    self.expanded_domain_groups.add(group_name)
                else:
                    self.expanded_domain_groups.discard(group_name)

        domain_tree.bind("<<TreeviewOpen>>", remember_group_state)
        domain_tree.bind("<<TreeviewClose>>", remember_group_state)

        refresh_tree()

        def paste_text(event=None):
            """Вставляет текст из системного буфера обмена."""
            try:
                input_text.insert(tk.INSERT, win.clipboard_get())
            except tk.TclError:
                pass
            return "break"

        def select_all(event=None):
            """Выделяет весь текст в поле массового ввода."""
            input_text.tag_add(tk.SEL, "1.0", tk.END)
            input_text.mark_set(tk.INSERT, "1.0")
            input_text.see(tk.INSERT)
            return "break"

        ttk.Label(
            frame,
            text="Добавить домены (каждый с новой строки):",
        ).pack(anchor="w")

        text_frame = ttk.Frame(frame)
        text_frame.pack(fill=tk.BOTH, expand=True, pady=(2, 5))

        text_scroll = ttk.Scrollbar(text_frame)
        text_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        input_text = tk.Text(
            text_frame,
            height=5,
            font=("Consolas", 9),
            yscrollcommand=text_scroll.set,
            wrap="none",
        )
        input_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        text_scroll.config(command=input_text.yview)

        context_menu = tk.Menu(input_text, tearoff=0)
        context_menu.add_command(label="Вставить", command=paste_text)
        context_menu.add_command(label="Выделить всё", command=select_all)

        def show_context_menu(event):
            context_menu.post(event.x_root, event.y_root)

        input_text.bind("<Button-3>", show_context_menu)
        input_text.bind("<Control-v>", paste_text)
        input_text.bind("<Control-V>", paste_text)
        input_text.bind("<Control-a>", select_all)
        input_text.bind("<Control-A>", select_all)

        def add_domains():
            """Добавляет корректные домены и включает их по умолчанию."""
            added_count = 0
            skipped_count = 0

            for line in input_text.get("1.0", tk.END).splitlines():
                if not line.strip():
                    continue

                domain = self._clean_domain(line)
                if domain is None:
                    skipped_count += 1
                    continue

                if domain in current_domains:
                    continue

                current_domains.append(domain)
                enabled_domains.add(domain)
                added_count += 1

            input_text.delete("1.0", tk.END)
            refresh_tree()

            if added_count or skipped_count:
                self.log(
                    f"Добавлено: {added_count} | "
                    f"Некорректных строк: {skipped_count}"
                )
            else:
                self.log("Нет новых доменов для добавления.")

        def remove_selected():
            """Удаляет выбранные группы или отдельные домены."""
            selected = selected_domains()
            if not selected:
                return

            current_domains[:] = [
                domain for domain in current_domains
                if domain not in selected
            ]
            enabled_domains.difference_update(selected)
            refresh_tree()

        def save_and_close():
            """Сохраняет список доменов и выбранные для обхода домены."""
            self.current_domains = list(current_domains)
            self.enabled_domains = enabled_domains.intersection(
                self.current_domains
            )
            remember_all_group_states()
            self._save_domains_to_file()
            self._save_settings()
            win.destroy()

            self.log(
                "Список доменов сохранён: "
                f"{len(self.current_domains)} всего, "
                f"{len(self.enabled_domains)} включено для обхода."
            )

        state_buttons = ttk.Frame(frame)
        state_buttons.pack(fill=tk.X, pady=(0, 5))

        ttk.Button(
            state_buttons,
            text="Включить выбранные",
            command=lambda: set_selected_state(True),
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 3))

        ttk.Button(
            state_buttons,
            text="Отключить выбранные",
            command=lambda: set_selected_state(False),
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(3, 0))

        edit_buttons = ttk.Frame(frame)
        edit_buttons.pack(fill=tk.X, pady=(0, 8))

        ttk.Button(
            edit_buttons,
            text="Добавить в список",
            command=add_domains,
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 3))

        ttk.Button(
            edit_buttons,
            text="Удалить выбранные",
            command=remove_selected,
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(3, 0))

        ttk.Button(
            frame,
            text="Сохранить и закрыть",
            command=save_and_close,
        ).pack(fill=tk.X, ipady=5)


    def _apply_theme(self, event=None):
        """Применяет выбранную тему (Светлая/Темная) ко всем виджетам."""
        theme_name = self.theme_var.get()
        colors = THEMES.get(theme_name, THEMES["Светлая"]) # Берем цвета из конфига
        
        # Настраиваем базовую тему (clam лучше всего перекрашивается)
        style = ttk.Style()
        style.theme_use("clam")
        
        # 1. Настраиваем стили ttk (кнопки, рамки, комбобоксы)
        style.configure(".", background=colors["bg"], foreground=colors["fg"])
        style.configure("TFrame", background=colors["bg"])
        style.configure("TLabelframe", background=colors["bg"], bordercolor=colors["border"])
        style.configure("TLabelframe.Label", background=colors["bg"], foreground=colors["fg"])
        style.configure("TLabel", background=colors["bg"], foreground=colors["fg"])
        
        style.configure("TButton", background=colors["btn_bg"], foreground=colors["fg"], bordercolor=colors["border"])
        style.map("TButton", background=[("active", colors["border"])])
        
        style.configure("TEntry", fieldbackground=colors["field_bg"], foreground=colors["fg"], bordercolor=colors["border"])
        style.configure("TCombobox", fieldbackground=colors["field_bg"], foreground=colors["fg"], bordercolor=colors["border"])
        style.configure("TSpinbox", fieldbackground=colors["field_bg"], foreground=colors["fg"], bordercolor=colors["border"])
        
        style.configure("TCheckbutton", background=colors["bg"], foreground=colors["fg"])
        style.map("TCheckbutton", background=[("active", colors["bg"])])

        # 2. Красим главное окно
        self.root.configure(bg=colors["bg"])

        # 3. Красим текстовое поле лога
        self.log_text.configure(bg=colors["field_bg"], fg=colors["fg"], insertbackground=colors["fg"])

        # 4. Обновляем цвета тегов в логе
        self.log_text.tag_config("error", foreground=colors["log_err"])
        self.log_text.tag_config("warning", foreground=colors["log_warn"])
        self.log_text.tag_config("success", foreground=colors["log_ok"])

    # ── Блокировка контролов ──────────────────────────────────────────

    def _set_controls_enabled(self, enabled):
        """Включает или выключает элементы управления (во время работы)."""
        self._controls_enabled = enabled
        self.mode_combo.config(state="readonly" if enabled else tk.DISABLED)
        self.dom_btn.config(state=tk.NORMAL if enabled else tk.DISABLED)
        self.auto_btn.config(state=tk.NORMAL if enabled else tk.DISABLED) 
        self.split_combo.config(state="readonly" if enabled else tk.DISABLED)
        self.bypass_all_chk.config(state=tk.NORMAL if enabled else tk.DISABLED)
        self._sync_mode_state()
        self.diag_btn.config(state=tk.NORMAL if enabled else tk.DISABLED)

    def _sync_mode_state(self):
        """Блокирует поля TTL/повторов/badsum, если выбран режим без fake."""
        if not self._controls_enabled:
            self.ttl_entry.config(state=tk.DISABLED)
            self.badsum_chk.config(state=tk.DISABLED)
            self.repeats_spin.config(state=tk.DISABLED)
            self.bypass_all_chk.config(state=tk.DISABLED)
            return

        mode = self.mode_var.get()
        fake = mode.startswith("fake")

        self.ttl_entry.config(state=tk.NORMAL if fake else tk.DISABLED)
        self.badsum_chk.config(state=tk.NORMAL if fake else tk.DISABLED)
        self.repeats_spin.config(state=tk.NORMAL if fake else tk.DISABLED)
        self.bypass_all_chk.config(state=tk.NORMAL)

    def _on_bypass_all_toggle(self):
        """Показывает предупреждение при включении 'Обхода всего'."""
        if not self.bypass_all_var.get():
            return
        ok = messagebox.askyesno(
            "Обход всего",
            "ВНИМАНИЕ!\n\n"
            "В этом режиме PY-DPI будет обходить любое соединение, "
            "а не только домены из списка.\n\n"
            "Это может:\n"
            "  • ломать соединения отдельных сайтов\n"
            "  • вызывать проблемы с приложениями\n"
            "  • замедлять трафик\n\n"
            "Включить обход всего?"
        )
        if not ok:
            self.bypass_all_var.set(False)

    # ── Закрытие окна ─────────────────────────────────────────────────

    def _on_close(self):
        """Корректное завершение работы: остановка потоков, очистка, выход."""
        self._save_settings()
        self._test_running = False

        # Отменяем watchdog, если он ещё висит — прибираемся до destroy().
        if self._watchdog_id is not None:
            try:
                self.root.after_cancel(self._watchdog_id)
            except tk.TclError:
                pass
            self._watchdog_id = None

        b = self.bypass
        t = self.thread

        if b is not None:
            try:
                b.stop()
            except Exception:
                pass

        if (t is not None and t.is_alive()
                and t is not threading.current_thread()):
            t.join(timeout=RT.close_join_timeout_s)

        # Чистим накопившиеся UI-вызовы — они уже никому не нужны.
        while True:
            try:
                self.ui_queue.get_nowait()
            except queue.Empty:
                break

        try:
            self.root.destroy()
        except Exception:
            pass


    def log(self, msg, level=None):

        self.log_queue.put((str(msg), level))

    def _save_log_to_file(self):
        """Сохраняет текущий лог в текстовый файл."""
        if self._log_line_count == 0:
            messagebox.showinfo("Лог", "Лог пуст, нечего сохранять.")
            return
        # Генерируем имя файла с текущей датой и временем
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        default_name = f"PY-DPI_log_{timestamp}.txt"
        
        # Открываем проводник, чтобы пользователь сам выбрал папку
        filepath = filedialog.asksaveasfilename(
            initialfile=default_name,
            defaultextension=".txt",
            filetypes=[("Текстовые файлы", "*.txt"), ("Все файлы", "*.*")],
            title="Сохранить лог"
        )
        
        # Если пользователь нажал «Отмена», выходим
        if not filepath:
            return
            
        try:
            log_content = self.log_text.get("1.0", tk.END)
            
            # Записываем в файл (UTF-8, чтобы русские буквы не ломались)
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(log_content)
                
            self.log(f"💾 Лог успешно сохранен: {filepath}")
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось сохранить лог:\n{e}")

    def clear_log(self):
        """Очищает окно лога после подтверждения."""
        if not messagebox.askyesno(
            "Очистка лога",
            "Ты действительно хочешь очистить весь лог?"
        ):
            return

        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)
        self._log_line_count = 0
        self.log_count_var.set("Строк: 0")

    #------- обработка лога-----------

    def _pump_all(self):
        """Обрабатывает обе очереди (лог + UI-колбэки) за один тик."""
        # 1. Лог
        try:
            batch = []
            while True:
                try:
                    batch.append(self.log_queue.get_nowait())
                except queue.Empty:
                    break

            if batch:
                at_bottom = self.log_text.yview()[1] >= 0.99

                self.log_text.config(state=tk.NORMAL)
                try:
                    # Группируем подряд идущие сообщения с одинаковым тегом,
                    # чтобы вставлять их в Text одним вызовом insert().
                    grouped = []
                    current_tag = None
                    current_text = []
                    current_time = time.strftime('%H:%M:%S')

                    for msg, level in batch:
                        tag = level if level is not None else _guess_level(msg)
                        
                        text = f"[{current_time}] {msg}\n"
                        
                        if tag == current_tag:
                            # Продолжаем накапливать текст для текущего тега
                            current_text.append(text)
                        else:
                            # Тег изменился — сохраняем предыдущую группу
                            if current_text:
                                grouped.append(("".join(current_text), current_tag))
                            current_tag = tag
                            current_text = [text]
                    
                    # Не забываем сохранить последнюю группу
                    if current_text:
                        grouped.append(("".join(current_text), current_tag))

                    # Вставляем сгруппированный текст
                    for text_to_insert, tag_to_use in grouped:
                        self.log_text.insert(tk.END, text_to_insert, tag_to_use)

                    # Просто прибавляем к счётчику, сколько вставили
                    self._log_line_count += len(batch)

                    if self._log_line_count > UI.max_log_lines + 50:
                        to_delete = self._log_line_count - UI.max_log_lines
                        self.log_text.delete("1.0", f"{to_delete + 1}.0")
                        self._log_line_count = UI.max_log_lines

                    self.log_count_var.set(f"Строк: {self._log_line_count}")

                    if at_bottom:
                        self.log_text.see(tk.END)
                finally:
                    self.log_text.config(state=tk.DISABLED)
        except Exception:
            pass  # не даём логу сломать UI-очередь

        # 2. UI-колбэки
        try:
            while True:
                try:
                    func, args, kwargs = self.ui_queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    func(self, *args, **kwargs)
                except Exception as exc:
                    try:
                        self.log(
                            f"Ошибка UI-колбэка ({func.__name__}): {exc}",
                            "error"
                        )
                    except Exception:
                        pass
        except Exception:
            pass

        # Перезапуск
        try:
            self.root.after(UI.log_poll_ms, self._pump_all)
        except tk.TclError:
            pass

    # ── Строка статистики ─────────────────────────────────────────────

    def _update_stats(self):
        """Обновляет нижнюю строку со статистикой скорости и пакетов."""
        try:
            b = self.bypass
            if b is not None and b.running:
                s = b.get_stats()

                total = s["bytes"]
                if total >= 1024 * 1024:
                    total_str = f"{total / 1024 / 1024:.1f} МБ"
                elif total >= 1024:
                    total_str = f"{total / 1024:.1f} КБ"
                else:
                    total_str = f"{total} Б"

                bw = s["bw_bps"]
                if bw >= 1024 * 1024:
                    bw_str = f"{bw / 1024 / 1024:.1f} МБ/с"
                elif bw >= 1024:
                    bw_str = f"{bw / 1024:.1f} КБ/с"
                else:
                    bw_str = f"{bw:.0f} Б/с"

                self.stats_line.set(
                    f"обойдено: {s['bypassed']:,} пак. / {total_str} | "
                    f"{bw_str} | "
                    f"QUIC: {s['quic_dropped']:,} | "
                    f"pending: {s['pending_pkts']}/{s['pending_conn']} пак/соед"
                )
            else:
                self.stats_line.set("")
        finally:
            try:
                self.root.after(UI.stats_poll_ms, self._update_stats)
            except tk.TclError:
                pass

    # ── Старт / стоп обхода ───────────────────────────────────────────

    def toggle(self):
        """Обработчик кнопки Старт/Стоп (запуск и остановка движка)."""
        if self.thread is not None:
            self._stop_bypass()
            return


        if not is_admin():
            messagebox.showerror(
                "Ошибка",
                "Нужны права администратора.\n\n"
                "Запусти PY-DPI от имени администратора "
                "(ПКМ по ярлыку → «Запуск от имени администратора»).",
            )
            return

        if self._test_running:
            messagebox.showinfo("Старт", "Дождись окончания теста.")
            return

        if pydivert is None:
            messagebox.showerror("Ошибка", "pip install pydivert")
            return

        bypass_all = self.bypass_all_var.get()

        # БЕРЕМ ДОМЕНЫ ИЗ НАШЕГО НОВОГО СПИСКА 
        domains = [
            domain for domain in self.current_domains
            if domain in self.enabled_domains
        ]
        
        if not domains and not bypass_all:
            messagebox.showerror("Ошибка", "Список доменов пуст. Добавь домены или включи 'обход всего'.")
            return

        mode = self.mode_var.get()

        # Валидация числовых полей; вне fake-режимов — мягкий фолбэк.
        try:
            ttl = int(self.ttl_var.get())
            if not TTL_MIN <= ttl <= TTL_MAX:
                raise ValueError
        except ValueError:
            if mode.startswith("fake"):
                messagebox.showerror(
                    "Ошибка", f"TTL должен быть числом {TTL_MIN}..{TTL_MAX}")
                return
            ttl = CONFIG.fake_ttl

        # Предупреждение при высоком TTL в fake-режимах
        if ttl > 6 and mode.startswith("fake"):
            ok = messagebox.askyesno(
                "Высокий TTL",
                f"TTL = {ttl} (> 6).\n\n"
                "Это допустимо, только если и DPI, и сервер находятся "
                "далеко.\n\n"
                "Если сервер близко (CDN, VPN, локальный кэш "
                "провайдера) — фейк-пакет долетит до сервера и может "
                "сломать соединение. Спасает только битая сумма фейка "
                "(badsum), но и она не гарантия на 100%.\n\n"
                f"Продолжить с TTL = {ttl}?")
            if not ok:
                return

        split_pos = self.split_var.get()

        if split_pos not in MODES_SPLIT:
            split_pos = CONFIG.split_pos

        try:
            repeats = int(self.repeats_var.get())
            if not FAKE_REPEATS_MIN <= repeats <= FAKE_REPEATS_MAX:
                raise ValueError
        except ValueError:
            if mode.startswith("fake"):
                messagebox.showerror(
                    "Ошибка",
                    f"Fake-повторов должно быть "
                    f"{FAKE_REPEATS_MIN}..{FAKE_REPEATS_MAX}")
                return
            repeats = CONFIG.fake_repeats

        # Предупреждение при большом числе Fake-повторов
        if repeats > 3 and mode.startswith("fake"):
            ok = messagebox.askyesno(
                "Много повторов",
                f"Fake-повторы = {repeats} (> 3).\n\n"
                "Много фейков подряд на одно соединение нагружает сеть "
                "и делает трафик заметнее для DPI.\n\n"
                "Уникальные SNI помогают от дедупликации, но не спасают "
                "от эвристик, если обход и так работает — лучше поставить 2–3.\n\n"
                f"Продолжить с Fake-повторами = {repeats}?")
            if not ok:
                return

        cfg = replace(
            CONFIG,
            fake_ttl=ttl,
            fake_badsum=bool(self.badsum_var.get()),
            split_pos=split_pos,
            fake_repeats=repeats,
        )

        self._save_settings()

        self.status.set("Запускаю…")
        self.start_btn.config(text="■ Стоп")

        # Новое поколение: колбэк старого движка (если он ещё не отстрелил)
        # не должен влиять на новый UI.
        self._bypass_gen += 1
        gen = self._bypass_gen

        self.bypass = DpiBypass(
            domains=domains,
            mode=mode,
            log_cb=self.log,
            done_cb=lambda g=gen: self._on_bypass_done(g),
            config=cfg,
            bypass_all=bypass_all,
        )

        self.thread = threading.Thread(
            target=self.bypass.run,
            daemon=True
        )
        self.thread.start()

        self._set_controls_enabled(False)
        if bypass_all:
            self.log("⚠ РЕЖИМ: обход всего включён")
            self.status.set(f"Работаю — режим {mode} (обход всего)")
        else:
            self.status.set(f"Работаю — режим {mode}")

    def _reset_ui(self):
        """Сбрасывает интерфейс в исходное состояние (после остановки)."""
        self.stats_line.set("")
        self.start_btn.config(text="▶ Старт", state=tk.NORMAL)
        self.status.set("Остановлено")
        self._set_controls_enabled(True)

    
    def _stop_bypass(self):
        """Инициирует остановку движка с защитным таймером (watchdog)."""
        b = self.bypass
        if b is None:
            return

        self.status.set("Останавливаю…")
        self.start_btn.config(state=tk.DISABLED)

        gen = self._bypass_gen

        def _watchdog():
            """Проверяет, завершился ли поток движка после тайм-аута."""
            self._watchdog_id = None

            if self._bypass_gen != gen:
                return

            thread = self.thread
            if thread is None:
                return

            if thread.is_alive():
                self._stop_timed_out = True
                self.status.set("Движок не остановился — требуется перезапуск")

                self.log("⚠ Движок не остановился за отведённое время. Требуется перезапуск PY-DPI.")

                messagebox.showwarning(
                    "Требуется перезапуск",
                    "Не удалось остановить движок за отведённое время.\n\n"
                    "Закройте PY-DPI и запустите программу заново."
                )
                return

            self._on_bypass_done(gen)

        if self._watchdog_id is not None:
            try:
                self.root.after_cancel(self._watchdog_id)
            except tk.TclError:
                pass
            self._watchdog_id = None

        self._watchdog_id = self.root.after(
            RT.stop_watchdog_ms,
            _watchdog
        )

        b.stop()

    @on_ui
    def _on_bypass_done(self, gen):
        """Колбэк от движка: вызывается, когда поток обхода полностью завершен."""
        if gen != self._bypass_gen:
            return

        # После тайм-аута GUI остаётся заблокированным до перезапуска.
        if self._stop_timed_out:
            return

        thread = self.thread
        if thread is not None and thread.is_alive():
            return

        if self._watchdog_id is not None:
            try:
                self.root.after_cancel(self._watchdog_id)
            except tk.TclError:
                pass
            self._watchdog_id = None

        self.bypass = None
        self.thread = None
        self._reset_ui()

    def _run_test(self, title, geometry, worker):
        """Общая инфраструктура окна и запуска фонового теста."""
        if self._test_running:
            messagebox.showinfo("Тест", "Другой тест уже выполняется.")
            return

        if self.thread is not None:
            messagebox.showinfo("Тест", "Сначала остановите обход.")
            return

        state = {"is_closed": False}
        win = tk.Toplevel(self.root)
        win.title(title)
        win.geometry(geometry)
        self._center_window(win)
        win.transient(self.root)
        win.grab_set()
        win.configure(bg=self.root.cget("bg"))

        frame = ttk.Frame(win, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)

        txt = scrolledtext.ScrolledText(
            frame, wrap=tk.WORD, font=UI.log_font, state=tk.DISABLED
        )
        txt.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        txt.tag_config("ok", foreground="#2ecc71")
        txt.tag_config("err", foreground="#e74c3c")
        txt.tag_config("warn", foreground="#f39c12")
        txt.tag_config("info", foreground="#3498db")

        def on_close():
            state["is_closed"] = True
            try:
                win.destroy()
            except tk.TclError:
                pass

        win.protocol("WM_DELETE_WINDOW", on_close)

        def log(msg, tag=None):
            if state["is_closed"]:
                return
            try:
                win.after(0, lambda: insert_log(msg, tag))
            except tk.TclError:
                pass

        def insert_log(msg, tag):
            if state["is_closed"]:
                return
            try:
                txt.config(state=tk.NORMAL)
                txt.insert(tk.END, msg + "\n", tag or ())
                txt.see(tk.END)
                txt.config(state=tk.DISABLED)
            except tk.TclError:
                pass

        btn_close = ttk.Button(
            frame, text="Пожалуйста, подождите...", state=tk.DISABLED
        )
        btn_close.pack()

        self._test_running = True
        self.start_btn.config(state=tk.DISABLED)

        def finish_test():
            # Состояние сбрасывается даже если окно уже закрыто.
            self._test_running = False
            if not state["is_closed"]:
                try:
                    btn_close.config(
                        state=tk.NORMAL, text="Закрыть", command=on_close
                    )
                except tk.TclError:
                    pass
            if self.thread is None:
                try:
                    self.start_btn.config(state=tk.NORMAL)
                except tk.TclError:
                    pass

        def run_worker():
            child_thread = None
            try:
                child_thread = worker(log, state, win)
            except Exception as exc:
                log(f"❌ Ошибка выполнения теста: {exc}", "err")

            def wait_for_child():
                if child_thread is not None and child_thread.is_alive():
                    try:
                        self.root.after(250, wait_for_child)
                    except tk.TclError:
                        # Не разблокируем повторный запуск, пока дочерний поток жив.
                        return
                    return
                finish_test()

            try:
                self.root.after(0, wait_for_child)
            except tk.TclError:
                # Главное окно уничтожено; состояние GUI больше не актуально.
                self._test_running = False

        threading.Thread(target=run_worker, daemon=True).start()

    def run_diagnostics(self):
        """Запускает диагностику. Кнопка остаётся отдельной."""
        self._run_test(
            "Диагностика PY-DPI", UI.diag_window_size, self._diagnostics_worker
        )

    def run_auto_test(self):
        """Запускает авто-подбор. Кнопка остаётся отдельной."""
        if not is_admin():
            messagebox.showerror("Ошибка", "Нужны права администратора.")
            return
        self._run_test(
            "Авто-подбор режима", UI.auto_window_size, self._auto_test_worker
        )

    def _diagnostics_worker(self, log, state, win):
        import subprocess

        log("=== Запуск диагностики ===", "info")

        # Шаг 1: Права
        log("Шаг 1: Проверка прав администратора...")
        if state["is_closed"]: return
        if is_admin():
            log("✅ Права администратора: ДА", "ok")
        else:
            log("❌ Права администратора: НЕТ", "err")
            log("   Запустите программу от имени администратора!", "warn")
            return

        # Шаг 2: pydivert
        log("\nШаг 2: Проверка библиотеки pydivert...")
        if state["is_closed"]: return
        if pydivert is None:
            log("❌ pydivert НЕ УСТАНОВЛЕН", "err")
            log("   Выполните: pip install pydivert", "warn")
            return
        
        log("✅ pydivert: OK", "ok")

        # Шаг 3: DNS
        log("\nШаг 3: Проверка подмены DNS...")
        if state["is_closed"]: return
        bad_dns = []
        resolved = 0
        for d in DNS_CHECK_DOMAINS:
            if state["is_closed"]: return
            try:
                ip = socket.gethostbyname(d)
                resolved += 1
                if _ip_is_local(ip, True):
                    bad_dns.append((d, ip))
            except Exception:
                pass

        if bad_dns:
            for d, ip in bad_dns:
                log(f"⚠ {d} -> {ip} (похоже на подмену DNS)", "warn")
            log("⚠ Смените DNS на 8.8.8.8 или 1.1.1.1", "warn")
        elif resolved == 0:
            log("⚠ Не удалось разрешить ни один домен (проверьте интернет)", "warn")
        else:
            log(f"✅ DNS работает нормально ({resolved}/{len(DNS_CHECK_DOMAINS)})", "ok")

        log("\nШаг 3.5: Проверка брандмауэра Windows...")
        if state["is_closed"]: return
        try:
            # Вызываем системную утилиту netsh и читаем ответ
            res = subprocess.run(
                ['netsh', 'advfirewall', 'show', 'allprofiles'],
                capture_output=True,
                text=True,
                encoding='cp866',
                errors='ignore',
                creationflags=subprocess.CREATE_NO_WINDOW,
                check=False,
            )    

            out = res.stdout.upper()

            # Проверяем, есть ли в ответе "ON" (англ) или "ВКЛ" (рус)
            if "ON" in out or "ВКЛ" in out:
                log("⚠ Брандмауэр Windows включен.", "warn")
                log("   Если обход не работает, разрешите Python и PY-DPI в брандмауэре.", "info")
            else:
                log("✅ Брандмауэр Windows выключен (или не блокирует).", "ok")
        except Exception as e:
            log(f"ℹ Не удалось проверить брандмауэр: {e}", "info")

        # Шаг 4: WinDivert
        log(f"\nШаг 4: Тест драйвера WinDivert ({CONFIG.test_duration_s} сек)...")
        if state["is_closed"]: return

        stop_ev = threading.Event()

        def check_closed():
            if state["is_closed"]:
                stop_ev.set()
            else:
                try: win.after(100, check_closed)
                except tk.TclError: pass

        win.after(100, check_closed)

        w = None
        recv_q = queue.Queue(maxsize=RT.packet_queue_maxsize)
        n = 0

        try:
            w = pydivert.WinDivert(CONFIG.windivert_test_filter)
            w.open()
        except Exception as e:
            log(f"❌ Ошибка открытия WinDivert: {e}", "err")
            return

        log("Драйвер открыт. Пересылаю пакеты...", "info")

        def receiver():
            while not stop_ev.is_set():
                try:
                    p = w.recv()
                except OSError:
                    return

                try:
                    recv_q.put(p, timeout=0.3)
                except queue.Full:
                    try:
                        w.send(p)
                    except OSError:
                        return

        rt = threading.Thread(target=receiver, daemon=True)
        rt.start()

        try:
            t0 = time.time()
            while (
                time.time() - t0 < CONFIG.test_duration_s
                and not stop_ev.is_set()
            ):
                try:
                    p = recv_q.get(timeout=0.2)
                    w.send(p)
                    n += 1
                except queue.Empty:
                    continue
                except OSError:
                    break

            # Дренаж очереди
            while True:
                try:
                    p = recv_q.get_nowait()
                except queue.Empty:
                    break

                try:
                    w.send(p)
                    n += 1
                except OSError:
                    break

        finally:
            stop_ev.set()

            try:
                w.close()
            except OSError as e:
                log(f"Не удалось закрыть соединение: {e}", "warn")

            rt.join(timeout=2)

        if rt.is_alive():
            log("⚠ Поток приёма пакетов ещё не завершился.", "warn")

        if not state["is_closed"]:
            if n > 0:
                log(f"✅ Тест пройден: успешно переслано {n} пакетов", "ok")
            else:
                log("⚠ Тест завершен, но переслано 0 пакетов. Нет трафика?", "warn")
            log("\n=== Диагностика завершена ===", "info")

        return rt

    def _auto_test_worker(self, log, state, win):
        import ssl

        log("=== Запуск авто-подбора ===", "info")
        log("⚠ Не используйте браузер во время теста\n", "warn")

        modes_to_test = AUTO_TEST_MODES
        results = {}
        target_host = AUTO_TEST_HOST
        test_domains = [AUTO_TEST_HOST] + AUTO_TEST_CDN_DOMAINS

        start_mode = modes_to_test[0]
        cfg = replace(CONFIG, split_pos=self.split_var.get())
        engine = DpiBypass(
            domains=test_domains, 
            mode=start_mode, 
            log_cb=lambda x: None, # Отключаем логи движка
            config=cfg
        )

        t = threading.Thread(target=engine.run, daemon=True)
        t.start()

        log("Инициализация драйвера WinDivert...")
        time.sleep(AUTO_TEST_INIT_DELAY)

        ttls_to_test = AUTO_TEST_TTLS

        try:
            for mode in modes_to_test:
                if state["is_closed"]:
                    break

                engine.mode = mode
                is_fake = mode.startswith("fake")
                ttls = ttls_to_test if is_fake else (None,)

                for ttl in ttls:
                    if state["is_closed"]:
                        break

                    if ttl is not None:
                        engine.cfg = replace(engine.cfg, fake_ttl=ttl)
                        log(f"\nТестирую: {mode} (TTL={ttl})...")
                    else:
                        log(f"\nТестирую: {mode}...")

                    time.sleep(AUTO_TEST_SWITCH_DELAY)

                    success = True
                    elapsed = 0.0

                    for host in AUTO_TEST_CRITICAL_HOSTS:
                        try:
                            t0 = time.time()
                            context = ssl.create_default_context()
                            with socket.create_connection(  # noqa: SIM117
                                (host, 443), timeout=AUTO_TEST_TIMEOUT
                            ) as sock:
                                with context.wrap_socket(
                                    sock, server_hostname=host
                                ):
                                    elapsed += time.time() - t0
                        except Exception:
                            success = False
                            break

                    if success:
                        key = (mode, ttl)
                        log(f"✅ {mode}"
                            + (f" TTL={ttl}" if ttl is not None else "")
                            + f" работает! ({elapsed:.2f} сек)", "ok")
                        results[key] = elapsed
                        if is_fake:
                            break  # нашли рабочий TTL — не гоняем остальные
                    else:
                        log("❌ не сработал.", "err")

        finally:
            engine.stop()
            t.join(timeout=2)
            if t.is_alive():
                log("⚠ Поток движка ещё не завершился. Повторный тест будет заблокирован.", "warn")

        # Выбор победителя
        if not state["is_closed"]:
            if not results:
                log("\n⚠ Ни один режим не смог подключиться.", "warn")
                msg = "Не удалось подобрать режим.\nВозможно, нет интернета или включен VPN."
                win.after(0, lambda: messagebox.showerror("Авто-тест", msg))
            else:
                best_key = min(results, key=results.get)
                best_mode, best_ttl = best_key
                best_time = results[best_key]

                suffix = f" (TTL={best_ttl})" if best_ttl is not None else ""
                log(f"\n🏆 Лучший режим: {best_mode}{suffix} ({best_time:.2f} сек)", "ok")

                def apply_best():
                    self.mode_var.set(best_mode)
                    if best_ttl is not None:
                        self.ttl_var.set(str(best_ttl))
                    self._sync_mode_state()

                self.root.after(0, apply_best)

        return t