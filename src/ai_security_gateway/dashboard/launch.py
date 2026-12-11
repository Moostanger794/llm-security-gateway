"""Start the local or Compose dashboard with network discovery disabled."""

from streamlit import net_util
from streamlit.web import cli

from ai_security_gateway.dashboard.backend import ROOT, in_compose


def _no_network_discovery() -> None:
    return None


def main() -> None:
    # Streamlit tries automatic IP discovery when checking an unknown WebSocket origin.
    # Both deployments expose the dashboard to the host on loopback.
    net_util.get_internal_ip = _no_network_discovery
    net_util.get_external_ip = _no_network_discovery
    cli.main(
        args=[
            "run",
            str(ROOT / "src/ai_security_gateway/dashboard/app.py"),
            "--server.address",
            "0.0.0.0" if in_compose() else "127.0.0.1",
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
