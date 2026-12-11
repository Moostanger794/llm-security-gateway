"""Start the loopback dashboard with Streamlit network discovery disabled."""

from streamlit import net_util
from streamlit.web import cli

from ai_security_gateway.dashboard.backend import ROOT


def _no_network_discovery() -> None:
    return None


def main() -> None:
    # Streamlit tries automatic IP discovery when checking an unknown WebSocket origin.
    # This process has a fixed loopback address, so it only needs the static origin checks.
    net_util.get_internal_ip = _no_network_discovery
    net_util.get_external_ip = _no_network_discovery
    cli.main(
        args=[
            "run",
            str(ROOT / "src/ai_security_gateway/dashboard/app.py"),
            "--server.address",
            "127.0.0.1",
            "--server.port",
            "8501",
            "--server.headless",
            "true",
            "--server.enableCORS",
            "true",
            "--server.enableXsrfProtection",
            "true",
            "--browser.gatherUsageStats",
            "false",
        ]
    )


if __name__ == "__main__":
    main()
