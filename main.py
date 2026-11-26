"""Entry point for Badger."""
import multiprocessing
import os
import sys


def main() -> None:
    os.environ.setdefault("QT_ENABLE_HIGHDPI_SCALING", "1")
    if sys.platform == "win32":
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Badger.security")
        except Exception:
            pass

    from PySide6.QtWidgets import QApplication

    from gui import App

    app = QApplication(sys.argv)
    app.setApplicationName("Badger")
    app.setApplicationDisplayName("Badger · Android 安全调试")
    app.setOrganizationName("Badger")
    app.setStyle("Fusion")
    window = App()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
