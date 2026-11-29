"""Entry point for Badger."""
import multiprocessing
import os
import sys


def _mcp_main(argv: list[str]) -> int:
    from src.app_paths import ensure_runtime_assets
    from src.mcp_server import main as mcp_main

    ensure_runtime_assets()
    return mcp_main(argv)


def _setup_android_main(argv: list[str]) -> int:
    from src.android_setup import main as setup_main

    return setup_main(argv)


def _cli_main(argv: list[str]) -> int:
    from src.app_paths import ensure_runtime_assets
    from src.mcp_cli import main as cli_main

    ensure_runtime_assets()
    return cli_main(argv)


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        return _cli_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "--mcp":
        return _mcp_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "--setup-android":
        return _setup_android_main(sys.argv[2:])

    os.environ.setdefault("QT_ENABLE_HIGHDPI_SCALING", "1")
    if sys.platform == "win32":
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Badger.security")
        except Exception:
            pass

    from PySide6.QtWidgets import QApplication

    from gui import App, load_config
    from src.i18n import install as install_i18n
    from src.i18n import set_language, tr

    app = QApplication(sys.argv)
    install_i18n()
    set_language(str(load_config().get("language", "zh")))
    app.setApplicationName("Badger")
    app.setApplicationDisplayName(tr("Badger · Android 安全调试"))
    app.setOrganizationName("Badger")
    app.setStyle("Fusion")
    window = App()
    window.show()
    return app.exec()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
