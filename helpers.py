import ctypes
import functools


def is_admin():
    """Проверяет наличие прав администратора в Windows."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        
        return False


def on_ui(func):
    """Перенаправляет вызов метода в очередь UI-потока."""
    @functools.wraps(func)
    def wrapper(self, *args, **kwargs):
        try:
            self.ui_queue.put_nowait((func, args, kwargs))
        except Exception:
            pass

    return wrapper
