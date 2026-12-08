"""PhishLens Streamlit dashboard entry point."""

from ui.dashboard import configure_app


def main() -> None:
    configure_app()


if __name__ == "__main__":
    main()
