# ruff: noqa
# EXPECT: CWE-489


def start_server(app) -> None:
    app.run(host="0.0.0.0", port=5000, debug=True)
