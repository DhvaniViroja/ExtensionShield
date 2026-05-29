import json
import os

DANGEROUS_PERMISSIONS = [

    "tabs",
    "cookies",
    "history",
    "webRequest",
    "webRequestBlocking",
    "clipboardRead",
    "downloads",
    "nativeMessaging",
    "browsingData",
    "debugger",
    "privacy",
    "geolocation",
    "management",
    "notifications",
    "bookmarks",
    "topSites",
    "scripting",
    "userScripts",
    "offscreen",
    "storage",
    "activeTab",
    "declarativeNetRequest"
]

PERMISSION_DESCRIPTIONS = {

    "cookies": "Can access browser cookies and session data.",

    "history": "Can monitor browsing history.",

    "webRequest": "Can intercept network requests.",

    "webRequestBlocking": "Can block or modify network traffic.",

    "tabs": "Can access browser tabs and browsing activity.",

    "debugger": "Can access browser debugging interface.",

    "nativeMessaging": "Can communicate with installed applications.",

    "clipboardRead": "Can read clipboard data.",

    "downloads": "Can access downloaded files.",

    "scripting": "Can inject scripts into webpages.",

    "userScripts": "Can execute custom scripts.",

    "activeTab": "Can temporarily access current tab.",

    "storage": "Can store extension data.",

    "offscreen": "Can run hidden background tasks.",

    "declarativeNetRequest": "Can modify/filter network requests."
}


def find_manifest(root_path):

    for dirpath, dirnames, filenames in os.walk(root_path):

        for filename in filenames:

            if filename == "manifest.json":

                return os.path.join(dirpath, filename)

    return None


def analyze_manifest(extension_path):

    manifest_path = find_manifest(extension_path)

    if not manifest_path:

        return {

            "name": "Unknown",

            "description": "manifest.json not found",

            "permissions": [],

            "risky_permissions": [],

            "descriptions": {}
        }

    with open(manifest_path, "r", encoding="utf-8") as f:

        data = json.load(f)

    permissions = data.get("permissions", [])

    risky = []

    for permission in permissions:

        if permission in DANGEROUS_PERMISSIONS:

            risky.append(permission)

    raw_name = data.get("name", "Unknown")

    if raw_name.startswith("__MSG_"):

        name = data.get(
            "short_name",
            raw_name.replace("__MSG_", "").replace("__", "")
        )

    else:

        name = raw_name

    descriptions = {}

    for permission in risky:

        descriptions[permission] = PERMISSION_DESCRIPTIONS.get(
            permission,
            "No description available."
        )

    return {

        "name": name,

        "description": data.get("description", ""),

        "permissions": permissions,

        "risky_permissions": risky,

        "descriptions": descriptions
    }