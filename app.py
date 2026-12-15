import os
from urllib.parse import unquote
from flask import Flask, request, jsonify
import requests

app = Flask(__name__)

# Security setting: False karne par sirf ALLOWED_USERS hi API chala payenge
ALLOW_ALL_USERS = True
ALLOWED_USERS = ["5647194983", "7793257011"]


def parse_params(req):
    """URL aur user_id ko safely nikalta hai, chahe URL encoded ho ya unencoded."""
    raw_qs = req.query_string.decode("utf-8", errors="ignore")
    if "url=" in raw_qs and "&user_id=" in raw_qs:
        left_part, right_part = raw_qs.rsplit("&user_id=", 1)
        user_id = unquote(right_part.split("&")[0]).strip()
        raw_url = unquote(left_part.split("url=", 1)[1]).strip()
        return raw_url, user_id

    raw_url = unquote(req.args.get("url", "")).strip()
    user_id = req.args.get("user_id", "").strip()
    return raw_url, user_id


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "online",
        "message": "API live chal rahi hai!",
        "endpoint": "/extract_keys?url={url}@bots_updatee&user_id={user_id}"
    }), 200


@app.route("/extract_keys", methods=["GET"])
def extract_keys():
    raw_url, user_id = parse_params(request)

    if not raw_url or not user_id:
        return jsonify({
            "status": "error",
            "message": "url aur user_id dono parameters bhejna zaroori hai."
        }), 400

    if not ALLOW_ALL_USERS and user_id not in ALLOWED_USERS:
        return jsonify({
            "status": "unauthorized",
            "message": f"User ID {user_id} ko access permission nahi hai."
        }), 403

    # '@bots_updatee' tag aur asli URL ko alag karna
    if "@" in raw_url:
        clean_url, bot_tag = raw_url.rsplit("@", 1)
    else:
        clean_url, bot_tag = raw_url, "default"

    if not clean_url.startswith(("http://", "https://")):
        return jsonify({
            "status": "error",
            "message": "Valid http ya https URL bhejein."
        }), 400

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        resp = requests.get(
            clean_url,
            headers=headers,
            timeout=10,
            stream=True,
            allow_redirects=True
        )
        content_type = resp.headers.get("Content-Type", "unknown")
        content_length = resp.headers.get("Content-Length", "0")
        final_url = resp.url
        status_code = resp.status_code
        resp.close()

        return jsonify({
            "status": "success",
            "user_id": user_id,
            "source_tag": bot_tag,
            "data": {
                "original_url": clean_url,
                "final_url": final_url,
                "http_code": status_code,
                "content_type": content_type,
                "size_bytes": content_length
            }
        }), 200

    except requests.exceptions.RequestException as err:
        return jsonify({
            "status": "error",
            "message": f"Target URL fetch nahi ho paya: {str(err)}"
        }), 502


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
