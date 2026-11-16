"""Legacy Flask preview server. The production application is served by ../server.js."""

from pathlib import Path
import os

from flask import Flask, abort, send_from_directory

PUBLIC_DIR = Path(__file__).resolve().parent
app = Flask(__name__, static_folder=None)


@app.get("/")
def ana_sayfa():
    # Match the Express landing route: visitors see the public service directory first.
    return send_from_directory(PUBLIC_DIR, "hizmetler.html")


@app.get("/<path:filename>")
def public_dosya(filename):
    # Keep source files and environment/config files out of the public web root.
    if filename.endswith((".py", ".env")) or filename.startswith("."):
        abort(404)
    return send_from_directory(PUBLIC_DIR, filename)


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
