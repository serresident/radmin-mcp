"""Prepare file batches and open Radmin's native File Transfer mode.

Run with Python 3 on Windows. No third-party packages are required.
This prototype does not automate authentication, copying, or overwrite prompts.
"""

import ipaddress
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path


DEFAULT_VIEWER = Path(r"C:\Program Files (x86)\Radmin Viewer 3\Radmin.exe")


def connection_command(viewer, host, port):
    viewer = Path(viewer)
    if not viewer.is_file() or viewer.name.lower() != "radmin.exe":
        raise ValueError("Укажите существующий Radmin.exe.")
    host = host.strip()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.rstrip(".").split(".")
        if (not host or len(host) > 253 or all(c in "0123456789." for c in host)
                or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                       for label in labels)):
            raise ValueError("Введите IPv4-адрес или DNS-имя компьютера.")
    else:
        if address.version != 4:
            raise ValueError("Поддержка IPv6 в CLI Radmin не проверена. Используйте IPv4 или DNS.")
    if not re.fullmatch(r"[0-9]{1,5}", str(port)) or not 1 <= int(port) <= 65535:
        raise ValueError("Порт должен быть числом от 1 до 65535.")
    return [str(viewer), f"/connect:{host}:{int(port)}", "/file"]


def validate_files(paths):
    files = []
    names = set()
    for value in paths:
        path = Path(value).resolve(strict=True)
        if not path.is_file():
            raise ValueError(f"Это не обычный файл: {path}")
        if path.name.casefold() in names:
            raise ValueError(f"Одинаковые имена в очереди: {path.name}. Удалите дубликат.")
        names.add(path.name.casefold())
        files.append(path)
    if not files:
        raise ValueError("Добавьте файлы в очередь.")
    return files


def prepare_batch(paths, root, progress=None):
    """Make independent copies; failed batches are removed, originals never changed."""
    files = validate_files(paths)
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    total = sum(path.stat().st_size for path in files)
    if shutil.disk_usage(root).free < total:
        raise ValueError("Недостаточно места для копии файлов очереди.")
    batch = Path(tempfile.mkdtemp(prefix="send-", dir=root))
    try:
        for index, path in enumerate(files, 1):
            before = path.stat()
            shutil.copy2(path, batch / path.name)
            after = path.stat()
            copied = (batch / path.name).stat()
            if ((before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns)
                    or copied.st_size != before.st_size):
                raise ValueError(f"Файл изменился при подготовке: {path.name}. Повторите подготовку.")
            if progress:
                progress(index, len(files), path.name)
    except BaseException:
        shutil.rmtree(batch)
        raise
    return batch


def main():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("Radmin · Быстрая отправка")
    root.geometry("920x680")
    root.minsize(720, 590)
    root.columnconfigure(0, weight=1)
    root.rowconfigure(0, weight=1)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TLabel", font=("Segoe UI", 10))
    style.configure("TButton", font=("Segoe UI", 10), padding=7)
    style.configure("Heading.TLabel", font=("Segoe UI", 20, "bold"))
    style.configure("Treeview", font=("Segoe UI", 10), rowheight=28)

    frame = ttk.Frame(root, padding=20)
    frame.grid(sticky="nsew")
    frame.columnconfigure(1, weight=1)
    frame.rowconfigure(5, weight=1)
    ttk.Label(frame, text="Быстрая отправка через Radmin", style="Heading.TLabel").grid(
        row=0, column=0, columnspan=3, sticky="w", pady=(0, 5))
    ttk.Label(frame, text="Подготовка очереди. Передача и подтверждения остаются в Radmin.").grid(
        row=1, column=0, columnspan=3, sticky="w", pady=(0, 16))

    viewer = tk.StringVar(value=str(DEFAULT_VIEWER))
    host = tk.StringVar()
    port = tk.StringVar(value="4899")
    status = tk.StringVar(value="Добавьте файлы, подготовьте пакет и откройте подключение.")
    batch_path = tk.StringVar()
    paths = []
    events = queue.Queue()
    state = {"busy": False, "batch": None}
    storage = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "RadminShell" / "batches"

    ttk.Label(frame, text="Radmin Viewer").grid(row=2, column=0, sticky="w", padx=(0, 12))
    ttk.Entry(frame, textvariable=viewer).grid(row=2, column=1, sticky="ew")

    def choose_viewer():
        selected = filedialog.askopenfilename(title="Выберите Radmin.exe", filetypes=[("Radmin Viewer", "Radmin.exe")])
        if selected:
            viewer.set(selected)

    ttk.Button(frame, text="Обзор", command=choose_viewer).grid(row=2, column=2, padx=(8, 0))
    ttk.Label(frame, text="Компьютер").grid(row=3, column=0, sticky="w", pady=10)
    destination = ttk.Frame(frame)
    destination.grid(row=3, column=1, columnspan=2, sticky="ew")
    destination.columnconfigure(0, weight=1)
    ttk.Entry(destination, textvariable=host).grid(row=0, column=0, sticky="ew")
    ttk.Label(destination, text="Порт").grid(row=0, column=1, padx=8)
    ttk.Entry(destination, textvariable=port, width=7).grid(row=0, column=2)

    toolbar = ttk.Frame(frame)
    toolbar.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(8, 8))
    table_frame = ttk.Frame(frame)
    table_frame.grid(row=5, column=0, columnspan=3, sticky="nsew")
    table_frame.columnconfigure(0, weight=1)
    table_frame.rowconfigure(0, weight=1)
    table = ttk.Treeview(table_frame, columns=("name", "size", "folder"), show="headings", selectmode="extended")
    for name, title, width in (("name", "Файл", 220), ("size", "Размер, байт", 110), ("folder", "Исходная папка", 400)):
        table.heading(name, text=title)
        table.column(name, width=width)
    table.grid(row=0, column=0, sticky="nsew")
    scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=table.yview)
    scrollbar.grid(row=0, column=1, sticky="ns")
    table.configure(yscrollcommand=scrollbar.set)

    def invalidate():
        state["batch"] = None
        batch_path.set("")
        status.set("Очередь изменена. Подготовьте новый пакет.")
        open_button.configure(state="disabled")
        path_button.configure(state="disabled")

    def refresh():
        table.delete(*table.get_children())
        for index, path in enumerate(paths):
            try:
                size = f"{path.stat().st_size:,}"
            except OSError:
                size = "Недоступен"
            table.insert("", "end", iid=str(index), values=(path.name, size, str(path.parent)))

    def add_files():
        if state["busy"]:
            return
        selected = filedialog.askopenfilenames(title="Файлы для отправки")
        if not selected:
            return
        try:
            additions = [Path(path).resolve(strict=True) for path in selected]
            combined = list(dict.fromkeys(paths + additions))
            validate_files(combined)
        except (ValueError, OSError) as error:
            messagebox.showerror("Очередь", str(error), parent=root)
            return
        paths[:] = combined
        invalidate()
        refresh()

    def remove_files():
        if state["busy"]:
            return
        for index in sorted((int(item) for item in table.selection()), reverse=True):
            del paths[index]
        invalidate()
        refresh()

    add_button = ttk.Button(toolbar, text="Добавить файлы", command=add_files)
    add_button.pack(side="left")
    remove_button = ttk.Button(toolbar, text="Убрать выбранные", command=remove_files)
    remove_button.pack(side="left", padx=8)

    ttk.Label(frame, text="Папка подготовленного пакета").grid(row=6, column=0, columnspan=3, sticky="w", pady=(12, 4))
    ttk.Entry(frame, textvariable=batch_path, state="readonly").grid(row=7, column=0, columnspan=2, sticky="ew")

    def copy_path():
        if state["batch"]:
            root.clipboard_clear()
            root.clipboard_append(str(state["batch"]))
            status.set("Путь скопирован. В левой панели Radmin: Shift+F7, Ctrl+V, Enter.")

    path_button = ttk.Button(frame, text="Копировать путь", command=copy_path, state="disabled")
    path_button.grid(row=7, column=2, padx=(8, 0))
    actions = ttk.Frame(frame)
    actions.grid(row=8, column=0, columnspan=3, sticky="ew", pady=12)

    def prepare():
        if state["busy"]:
            return
        try:
            files = validate_files(paths)
        except (OSError, ValueError) as error:
            messagebox.showerror("Подготовка", str(error), parent=root)
            return
        invalidate()
        state["busy"] = True
        for button in (add_button, remove_button, prepare_button):
            button.configure(state="disabled")
        status.set("Создание независимых копий файлов. Оригиналы не изменяются.")

        def work():
            try:
                batch = prepare_batch(files, storage, lambda i, n, name: events.put(("progress", f"Подготовка {i}/{n}: {name}")))
                events.put(("ready", batch))
            except Exception as error:
                events.put(("error", str(error)))

        threading.Thread(target=work, daemon=True).start()

    def open_radmin():
        try:
            command = connection_command(viewer.get(), host.get(), port.get())
            if not state["batch"] or not state["batch"].is_dir():
                raise ValueError("Сначала подготовьте пакет файлов.")
            subprocess.Popen(command, shell=False, cwd=str(Path(command[0]).parent))
            copy_path()
            status.set("Radmin запущен. Авторизуйтесь, выберите удалённую папку и выполните копирование вручную.")
        except (OSError, ValueError) as error:
            messagebox.showerror("Подключение", str(error), parent=root)

    prepare_button = ttk.Button(actions, text="1. Подготовить пакет", command=prepare)
    prepare_button.pack(side="left")
    open_button = ttk.Button(actions, text="2. Открыть передачу Radmin", command=open_radmin, state="disabled")
    open_button.pack(side="left", padx=8)
    ttk.Label(frame, text=("В Radmin: авторизация → правая панель: папка назначения → левая панель: Shift+F7,\n"
                           "вставьте путь пакета → Enter → Esc → Ctrl+A → F5. Проверьте направление копирования.\n"
                           "Пакеты сохраняются на диске до ручного удаления. Доставка этим приложением не проверяется."),
              justify="left").grid(row=9, column=0, columnspan=3, sticky="w")
    ttk.Label(frame, textvariable=status, wraplength=840, foreground="#175c76").grid(
        row=10, column=0, columnspan=3, sticky="w", pady=(12, 0))

    def consume():
        try:
            while True:
                kind, value = events.get_nowait()
                if kind == "progress":
                    status.set(value)
                    continue
                state["busy"] = False
                for button in (add_button, remove_button, prepare_button):
                    button.configure(state="normal")
                if kind == "ready":
                    state["batch"] = value
                    batch_path.set(str(value))
                    open_button.configure(state="normal")
                    path_button.configure(state="normal")
                    status.set("Пакет готов локально. Файлы ещё не переданы. Откройте Radmin.")
                else:
                    status.set("Подготовка не выполнена.")
                    messagebox.showerror("Подготовка", value, parent=root)
        except queue.Empty:
            pass
        root.after(100, consume)

    def close():
        if state["busy"]:
            messagebox.showinfo("Подготовка", "Дождитесь окончания подготовки перед закрытием.", parent=root)
            return
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", close)
    root.after(100, consume)
    root.mainloop()


if __name__ == "__main__":
    main()
