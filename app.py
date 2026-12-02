import hmac

from flask import Flask, redirect, render_template, request, url_for

app = Flask(__name__)

SITE_PASSWORD = "sitedev32" #If you found this it's ok to acess the site, this is just so people dont mistakenley access the site while its under construction


def is_allowed():
    if request.remote_addr in ("127.0.0.1", "::1") and "CF-Connecting-IP" not in request.headers:
        return True
    return request.cookies.get("unlocked") == "1"


@app.before_request
def gate():
    if request.endpoint in ("static", "unlock") or is_allowed():
        return None
    return render_template("construction.html", error=False)


@app.post("/unlock")
def unlock():
    guess = request.form.get("password", "")
    if hmac.compare_digest(guess.encode(), SITE_PASSWORD.encode()):
        resp = redirect(url_for("home"))
        resp.set_cookie("unlocked", "1", max_age=60 * 60 * 24 * 30)
        return resp
    return render_template("construction.html", error=True)


@app.route("/")
def home():
    return render_template("index.html")


if __name__ == "__main__":
    app.run()